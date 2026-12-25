package findings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/nits"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/testutil"
)

func strPtr(s string) *string { return &s }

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
	if err := os.WriteFile(filepath.Join(repo, ".gitkeep"), []byte(""), 0o644); err != nil {
		t.Fatalf("write .gitkeep: %v", err)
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

func readFileText(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", p, err)
	}
	return string(b)
}

func writeUserConfigForTest(t *testing.T, home string, configure func(*config.UserConfigInitOptions)) {
	t.Helper()
	userPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("UserConfigPath: %v", err)
	}
	opts := config.DefaultUserConfigInitOptions()
	opts.Force = true
	if configure != nil {
		configure(&opts)
	}
	if _, err := config.WriteUserConfig(userPath, opts); err != nil {
		t.Fatalf("WriteUserConfig: %v", err)
	}
}

func newTempHome(t *testing.T) (string, string) {
	t.Helper()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	return tmp, home
}

func newFindingsTestRepo(t *testing.T, ctx context.Context, parent, name string, opts installer.InitOptions) string {
	t.Helper()
	repo := filepath.Join(parent, name)
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := installer.InitRepo(ctx, repo, opts); err != nil {
		t.Fatalf("InitRepo(%s): %v", name, err)
	}
	return repo
}

func withSimulatedJunction(t *testing.T, targetPath string, fn func()) {
	t.Helper()
	resolved, err := fsutil.ResolvePathStrictCycles(targetPath)
	if err != nil {
		t.Fatal(err)
	}
	origLinkFn := isSymlinkOrJunction
	isSymlinkOrJunction = func(p string) (bool, error) {
		if equalCleanPath(p, resolved) {
			return true, nil
		}
		return origLinkFn(p)
	}
	defer func() { isSymlinkOrJunction = origLinkFn }()
	fn()
}

func replaceFindingsWithSymlink(t *testing.T, repo, outsidePath, outsideContent string) string {
	t.Helper()
	if err := os.WriteFile(outsidePath, []byte(outsideContent), 0o644); err != nil {
		t.Fatal(err)
	}
	findingsFile := filepath.Join(repo, "docs", "findings.md")
	if err := os.Remove(findingsFile); err != nil {
		t.Fatal(err)
	}
	createSymlinkOrSkip(t, outsidePath, findingsFile)
	return findingsFile
}

func newExternalStateHome(t *testing.T, tmp, name string) (string, string) {
	t.Helper()
	symHome := filepath.Join(tmp, name)
	if err := os.MkdirAll(symHome, 0o755); err != nil {
		t.Fatal(err)
	}
	writeUserConfigForTest(t, symHome, func(o *config.UserConfigInitOptions) {
		o.StateMode = "external"
	})
	base, err := config.ExternalStateBase(config.ResolveOptions{HomeDir: symHome})
	if err != nil {
		t.Fatal(err)
	}
	return symHome, base
}

func setupSymlinkedExternalStateAncestor(t *testing.T, tmp, repoName, outsideName, homeName string) (string, string, string) {
	t.Helper()
	repoDir := filepath.Join(tmp, repoName)
	outsideDir := filepath.Join(tmp, outsideName)
	for _, d := range []string{repoDir, outsideDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	symHome, base := newExternalStateHome(t, tmp, homeName)
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	createSymlinkOrSkip(t, outsideDir, filepath.Join(base, "stewardkit"))
	return repoDir, outsideDir, symHome
}

func TestFindingsRecordAndDropSingleFilePreservesDroppedAndEscapesGFM(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 12, 5, 13, 0, 0, time.UTC)

	tmp, home := newTempHome(t)
	repo := newFindingsTestRepo(t, ctx, tmp, "repo", installer.InitOptions{
		Timezone:     strPtr("America/Chicago"),
		ClockFormat:  strPtr("12h"),
		ScaffoldDocs: false,
	})
	initGitRepo(t, repo, "feat/ledger-cli")

	// 1. Auto-scaffolds docs/findings.md, replaces placeholder row, escapes pipes/backticks/newlines.
	rec1, err := RecordFinding(ctx, repo, RecordOptions{
		FindingID:    "F1|a`b",
		Status:       "Open",
		Summary:      "Handle a|b\r\nand c\\|d safely",
		BranchStatus: "In Review (Round 1)",
		Step:         "Round 1 Review",
		HomeDir:      home,
		Now:          &fixedNow,
	})
	if err != nil {
		t.Fatalf("RecordFinding 1: %v", err)
	}
	if !rec1.CreatedFile || rec1.UpdatedExisting || !rec1.Written || rec1.File != "docs/findings.md" {
		t.Fatalf("unexpected rec1: %+v", rec1)
	}

	findingsPath := filepath.Join(repo, "docs", "findings.md")
	text1 := readFileText(t, findingsPath)
	if strings.Contains(text1, "| \u2014 | \u2014 | None yet |") {
		t.Fatalf("placeholder row not removed:\n%s", text1)
	}
	for _, want := range []string{
		"``F1\\|a`b``",
		"Handle a\\|b and c\\|d safely",
		"In Review (Round 1)",
		"- **Round 1 Review (Dec 11, 2026, 11:13 PM CST):** Handle a|b and c\\|d safely",
	} {
		if !strings.Contains(text1, want) {
			t.Fatalf("expected %q in:\n%s", want, text1)
		}
	}

	// 2. Updating existing finding ID edits row in place rather than duplicating it.
	rec1Update, err := RecordFinding(ctx, repo, RecordOptions{
		FindingID: "F1|a`b",
		Status:    "Resolved (Round 1 Fix)",
		Summary:   "Fixed pipe|handling across parser",
		HomeDir:   home,
		Now:       &fixedNow,
	})
	if err != nil {
		t.Fatalf("RecordFinding update: %v", err)
	}
	if !rec1Update.UpdatedExisting {
		t.Fatalf("expected UpdatedExisting=true")
	}
	text2 := readFileText(t, findingsPath)
	if got := strings.Count(text2, "``F1\\|a`b``"); got != 1 {
		t.Fatalf("expected 1 occurrence of ID, got %d:\n%s", got, text2)
	}
	if !strings.Contains(text2, "Resolved (Round 1 Fix)") {
		t.Fatalf("expected updated status in:\n%s", text2)
	}

	// 3. Dropping an existing finding and a new finding preserves both rows with reasons & timestamps.
	rec2, err := RecordFinding(ctx, repo, RecordOptions{
		FindingID: "F2",
		Status:    "Open",
		Summary:   "Hypothetical edge case",
		HomeDir:   home,
		Now:       &fixedNow,
	})
	if err != nil || rec2.UpdatedExisting {
		t.Fatalf("RecordFinding F2: err=%v updated=%v", err, rec2 != nil && rec2.UpdatedExisting)
	}

	droppedExisting, err := DropFinding(ctx, repo, DropOptions{
		FindingID: "F2",
		Reason:    "Outside Bar | no real instance",
		HomeDir:   home,
		Now:       &fixedNow,
	})
	if err != nil {
		t.Fatalf("DropFinding F2: %v", err)
	}
	if !droppedExisting.UpdatedExisting || droppedExisting.Status != "Dropped" {
		t.Fatalf("unexpected droppedExisting: %+v", droppedExisting)
	}

	droppedNew, err := DropFinding(ctx, repo, DropOptions{
		FindingID: "F3",
		Reason:    "Style-only nit moved to nits/",
		Summary:   "Naming polish",
		HomeDir:   home,
		Now:       &fixedNow,
	})
	if err != nil {
		t.Fatalf("DropFinding F3: %v", err)
	}
	if droppedNew.UpdatedExisting || droppedNew.Status != "Dropped" {
		t.Fatalf("unexpected droppedNew: %+v", droppedNew)
	}

	text3 := readFileText(t, findingsPath)
	wantF2 := "`F2` | Dropped | Hypothetical edge case \u2014 Dropped: Outside Bar \\| no real instance (Dec 11, 2026, 11:13 PM CST)"
	wantF3 := "`F3` | Dropped | Naming polish \u2014 Dropped: Style-only nit moved to nits/ (Dec 11, 2026, 11:13 PM CST)"
	if !strings.Contains(text3, wantF2) {
		t.Fatalf("missing F2 drop row %q in:\n%s", wantF2, text3)
	}
	if !strings.Contains(text3, wantF3) {
		t.Fatalf("missing F3 drop row %q in:\n%s", wantF3, text3)
	}

	// 4. 5-column table layout (`| ID | Triage | Bar | Status | Summary |`) is preserved cleanly.
	fiveColContent := "# Findings & Sweep Log\n\n" +
		"## Current Branch Overview\n\n" +
		"| Branch | Started (CT) | Status | Next Gate |\n" +
		"| --- | --- | --- | --- |\n" +
		"| `feat/ledger-cli` | Dec 11, 2026, 9:00 PM CST | Active | Review |\n\n" +
		"## Active Branch Steps & Kept Findings\n\n" +
		"| ID | Triage | Bar | Status | Summary |\n" +
		"| --- | --- | --- | --- | --- |\n" +
		"| \u2014 | \u2014 | \u2014 | \u2014 | None yet |\n"
	if err := os.WriteFile(findingsPath, []byte(fiveColContent), 0o644); err != nil {
		t.Fatal(err)
	}

	fiveRec, err := RecordFinding(ctx, repo, RecordOptions{
		FindingID: "R1-1",
		Status:    "Resolved",
		Triage:    "Keep",
		Bar:       "Bug",
		Summary:   "Pinned bug fix",
		HomeDir:   home,
		Now:       &fixedNow,
	})
	if err != nil {
		t.Fatalf("RecordFinding 5-col: %v", err)
	}
	if !strings.Contains(readFileText(t, findingsPath), "| `R1-1` | Keep | Bug | Resolved | Pinned bug fix |") {
		t.Fatalf("5-col row missing; rendered=%q", fiveRec.RenderedMarkdown)
	}

	// Updating R1-1 without specifying triage/bar preserves existing triage & bar columns.
	if _, err := RecordFinding(ctx, repo, RecordOptions{
		FindingID: "R1-1",
		Status:    "Verified",
		Summary:   "Re-verified fix",
		HomeDir:   home,
		Now:       &fixedNow,
	}); err != nil {
		t.Fatalf("RecordFinding 5-col update: %v", err)
	}
	if !strings.Contains(readFileText(t, findingsPath), "| `R1-1` | Keep | Bug | Verified | Re-verified fix |") {
		t.Fatalf("5-col triage/bar not preserved:\n%s", readFileText(t, findingsPath))
	}

	// 5. Refuses deletion statuses (including backtick-wrapped) and empty drop reason.
	for _, badStatus := range []string{"delete", "DELETED", "remove", "`removed`"} {
		_, err := RecordFinding(ctx, repo, RecordOptions{
			FindingID: "R1-1",
			Status:    badStatus,
			Summary:   "nope",
			HomeDir:   home,
		})
		var fe *FindingsError
		if !errors.As(err, &fe) || !strings.Contains(err.Error(), "never deleted") {
			t.Fatalf("expected FindingsError(never deleted) for status %q, got %v", badStatus, err)
		}
	}
	_, err = DropFinding(ctx, repo, DropOptions{
		FindingID: "R1-1",
		Reason:    "   ",
		HomeDir:   home,
	})
	var fe *FindingsError
	if !errors.As(err, &fe) || !strings.Contains(err.Error(), "reason") {
		t.Fatalf("expected FindingsError(reason), got %v", err)
	}

	// 6. Control / Unicode line-break / BiDi chars in summary, reason, and step never split rows or inject headings.
	ctrlRec, err := RecordFinding(ctx, repo, RecordOptions{
		FindingID: "R1-CTRL",
		Status:    "Open",
		Summary:   "Alpha\x1c## Injected\x1eBeta\u2028Gamma\u202e\x07",
		Step:      "Step\x1cOne\u202e\x1eCheck",
		HomeDir:   home,
		Now:       &fixedNow,
	})
	if err != nil {
		t.Fatalf("ctrl RecordFinding: %v", err)
	}
	for _, bad := range []string{"\x1c", "\x1e", "\u2028", "\u202e", "\x07", "\n"} {
		if strings.Contains(ctrlRec.RenderedMarkdown, bad) {
			t.Fatalf("control char %q leaked into rendered_markdown: %q", bad, ctrlRec.RenderedMarkdown)
		}
	}

	ctrlDrop, err := DropFinding(ctx, repo, DropOptions{
		FindingID: "R1-CTRL-DROP",
		Reason:    "Reason\x1c## Fake\x1eEnd\u202e",
		HomeDir:   home,
		Now:       &fixedNow,
	})
	if err != nil {
		t.Fatalf("ctrl DropFinding: %v", err)
	}
	for _, bad := range []string{"\x1c", "\x1e", "\u202e"} {
		if strings.Contains(ctrlDrop.RenderedMarkdown, bad) {
			t.Fatalf("control char %q leaked into drop rendered_markdown: %q", bad, ctrlDrop.RenderedMarkdown)
		}
	}
	ctrlText := readFileText(t, findingsPath)
	if strings.Contains(ctrlText, "\n## Injected") || strings.Contains(ctrlText, "\n## Fake") {
		t.Fatalf("injected heading found in:\n%s", ctrlText)
	}
	if !strings.Contains(ctrlText, "- **Step One Check (") {
		t.Fatalf("sanitized step missing in:\n%s", ctrlText)
	}

	// 7. Linear-time H2 section scanning sanity check (zero ReDoS on long whitespace runs).
	longH2 := "## a" + strings.Repeat(" ", 20_000) + "b"
	start := time.Now()
	secs := findSections([]string{longH2})
	elapsed := time.Since(start)
	if len(secs) != 1 {
		t.Fatalf("findSections did not match longH2: got %+v", secs)
	}
	if elapsed > testutil.LinearBudget(3*time.Second) {
		t.Fatalf("findSections took %v (expected <= %v)", elapsed, testutil.LinearBudget(3*time.Second))
	}
	if emptySecs := findSections([]string{"##    "}); len(emptySecs) != 0 {
		t.Fatalf("findSections must not match whitespace-only heading: got %+v", emptySecs)
	}
}

func TestFindingsCompleteAndArchiveSingleFileWithKeepRecent(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := installer.InitRepo(ctx, repo, installer.InitOptions{
		Timezone:     strPtr("America/Chicago"),
		ClockFormat:  strPtr("24h"),
		ScaffoldDocs: false,
	}); err != nil {
		t.Fatalf("InitRepo: %v", err)
	}
	initGitRepo(t, repo, "feat/alpha")

	t1 := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 12, 12, 5, 13, 0, 0, time.UTC)

	// Record a dropped finding first to verify completion & archiving NEVER delete Dropped rows.
	if _, err := DropFinding(ctx, repo, DropOptions{
		FindingID: "D-1",
		Reason:    "Intentional design choice",
		HomeDir:   home,
		Now:       &t1,
	}); err != nil {
		t.Fatalf("DropFinding D-1: %v", err)
	}

	comp1, err := CompleteBranch(ctx, repo, CompleteOptions{
		Branch:      strPtr("feat/first"),
		MergeCommit: "1111111",
		Summary:     "First branch | pipe",
		HomeDir:     home,
		Now:         &t1,
	})
	if err != nil {
		t.Fatalf("CompleteBranch 1: %v", err)
	}
	if !comp1.Written || comp1.Timestamp != "Dec 10, 2026, 12:00 CST" {
		t.Fatalf("unexpected comp1: %+v", comp1)
	}

	comp2, err := CompleteBranch(ctx, repo, CompleteOptions{
		Branch:      strPtr("feat/second"),
		MergeCommit: "2222222",
		Summary:     "Second branch",
		HomeDir:     home,
		Now:         &t2,
	})
	if err != nil || !comp2.Written {
		t.Fatalf("CompleteBranch 2: err=%v res=%+v", err, comp2)
	}

	comp3, err := CompleteBranch(ctx, repo, CompleteOptions{
		Branch:      strPtr("feat/third"),
		MergeCommit: "abcdef1234",
		Summary:     "Third branch",
		HomeDir:     home,
		Now:         &t3,
	})
	if err != nil || !comp3.Written {
		t.Fatalf("CompleteBranch 3: err=%v res=%+v", err, comp3)
	}

	findingsPath := filepath.Join(repo, "docs", "findings.md")
	beforeArch := readFileText(t, findingsPath)
	if !strings.Contains(beforeArch, "## Completed Branches") || !strings.Contains(beforeArch, "Completed (Dec 11, 2026, 23:13 CST)") {
		t.Fatalf("missing Completed Branches content:\n%s", beforeArch)
	}
	// Newest completed branch is prepended first.
	i3 := strings.Index(beforeArch, "`feat/third`")
	i2 := strings.Index(beforeArch, "`feat/second`")
	i1 := strings.Index(beforeArch, "`feat/first`")
	if !(i3 >= 0 && i3 < i2 && i2 < i1) {
		t.Fatalf("unexpected order in Completed Branches: i3=%d i2=%d i1=%d", i3, i2, i1)
	}

	// Dry-run archive with KeepRecent=1 touches nothing.
	dryArch, err := ArchiveFindings(ctx, repo, ArchiveOptions{
		KeepRecent: 1,
		DryRun:     true,
		HomeDir:    home,
	})
	if err != nil {
		t.Fatalf("dry ArchiveFindings: %v", err)
	}
	if dryArch.ArchivedCount != 2 || dryArch.Written {
		t.Fatalf("unexpected dryArch: %+v", dryArch)
	}
	archivePath := filepath.Join(repo, "docs", "findings-archive.md")
	if _, err := os.Stat(archivePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run should not create archive file")
	}

	// Real archive with KeepRecent=1 moves the 2 older rows to docs/findings-archive.md.
	archRes, err := ArchiveFindings(ctx, repo, ArchiveOptions{
		KeepRecent: 1,
		HomeDir:    home,
	})
	if err != nil {
		t.Fatalf("ArchiveFindings: %v", err)
	}
	if archRes.ArchivedCount != 2 || archRes.ArchiveFile != "docs/findings-archive.md" || !archRes.Written {
		t.Fatalf("unexpected archRes: %+v", archRes)
	}

	mainAfter := readFileText(t, findingsPath)
	archiveText := readFileText(t, archivePath)
	if !strings.Contains(mainAfter, "`feat/third`") || strings.Contains(mainAfter, "`feat/second`") || strings.Contains(mainAfter, "`feat/first`") {
		t.Fatalf("unexpected mainAfter:\n%s", mainAfter)
	}
	if !strings.Contains(mainAfter, "`D-1`") || !strings.Contains(mainAfter, "Dropped") {
		t.Fatalf("Dropped finding removed from mainAfter:\n%s", mainAfter)
	}
	if !strings.Contains(archiveText, "`feat/second`") || !strings.Contains(archiveText, "`feat/first`") || !strings.Contains(archiveText, "First branch \\| pipe") {
		t.Fatalf("unexpected archiveText:\n%s", archiveText)
	}

	// Re-completing same row and archiving again deduplicates exact lines in archive.
	if _, err := CompleteBranch(ctx, repo, CompleteOptions{
		Branch:      strPtr("feat/second"),
		MergeCommit: "2222222",
		Summary:     "Second branch",
		HomeDir:     home,
		Now:         &t2,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ArchiveFindings(ctx, repo, ArchiveOptions{KeepRecent: 0, HomeDir: home}); err != nil {
		t.Fatal(err)
	}
	archiveText2 := readFileText(t, archivePath)
	if got := strings.Count(archiveText2, "`feat/second`"); got != 1 {
		t.Fatalf("expected deduplicated archive count 1, got %d:\n%s", got, archiveText2)
	}

	// Branch switch updates `Started (CT)` instead of reusing prior branch's Started timestamp.
	switchFixture := "# Findings & Sweep Log\n\n" +
		"## Current Branch Overview\n\n" +
		"| Branch | Started (CT) | Status | Next Gate |\n" +
		"| --- | --- | --- | --- |\n" +
		"| `feat/branch-a` | Dec 10, 2026, 12:00 CST | Active | Sweep |\n\n" +
		"## Active Branch Steps & Kept Findings\n\n" +
		"| ID | Status | Summary |\n" +
		"| --- | --- | --- |\n" +
		"| \u2014 | \u2014 | None yet |\n\n" +
		"## Completed Branches\n\n" +
		"| Branch | Started | Completed | Merge Commit | Summary |\n" +
		"| --- | --- | --- | --- | --- |\n" +
		"| \u2014 | \u2014 | \u2014 | \u2014 | None yet |\n"
	if err := os.WriteFile(findingsPath, []byte(switchFixture), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := RecordFinding(ctx, repo, RecordOptions{
		FindingID:    "SW-1",
		Status:       "Open",
		Summary:      "Switch test",
		Branch:       strPtr("feat/branch-b"),
		BranchStatus: "In Review",
		HomeDir:      home,
		Now:          &t2,
	}); err != nil {
		t.Fatal(err)
	}
	afterSwitch := readFileText(t, findingsPath)
	if !strings.Contains(afterSwitch, "| `feat/branch-b` | Dec 11, 2026, 12:00 CST | In Review | Sweep |") {
		t.Fatalf("branch switch did not update Started:\n%s", afterSwitch)
	}

	// Completing a different branch-c sets Started to `—` (never copies branch-b's Started).
	if _, err := CompleteBranch(ctx, repo, CompleteOptions{
		Branch:      strPtr("feat/branch-c"),
		Summary:     "Completed branch C",
		MergeCommit: "3333333",
		Force:       true,
		HomeDir:     home,
		Now:         &t3,
	}); err != nil {
		t.Fatal(err)
	}
	afterCompC := readFileText(t, findingsPath)
	if !strings.Contains(afterCompC, "| `feat/branch-c` | \u2014 | Completed (Dec 11, 2026, 23:13 CST) | Completed branch C |") {
		t.Fatalf("branch-c overview row wrong:\n%s", afterCompC)
	}
	if !strings.Contains(afterCompC, "| `feat/branch-c` | \u2014 | Dec 11, 2026, 23:13 CST | `3333333` | Completed branch C |") {
		t.Fatalf("branch-c completed row wrong:\n%s", afterCompC)
	}

	// Pre-existing findings-archive.md with mismatched column count reconciles cleanly.
	narrowArchive := "# Archived Completed Branches\n\n" +
		"| Branch | Completed | Summary |\n" +
		"| --- | --- | --- |\n" +
		"| `feat/old` | Dec 9, 2026, 10:00 CST | Prior archived row |\n"
	if err := os.WriteFile(archivePath, []byte(narrowArchive), 0o644); err != nil {
		t.Fatal(err)
	}
	archNarrow, err := ArchiveFindings(ctx, repo, ArchiveOptions{KeepRecent: 0, HomeDir: home})
	if err != nil || archNarrow.ArchivedCount != 1 {
		t.Fatalf("archNarrow failed: err=%v res=%+v", err, archNarrow)
	}
	if !strings.Contains(readFileText(t, archivePath), "| `feat/branch-c` | Dec 11, 2026, 23:13 CST | Completed branch C |") {
		t.Fatalf("reconciled narrow row missing:\n%s", readFileText(t, archivePath))
	}

	// Self-overwrite guard: docs.findings named findings-archive.md fails closed without overwriting.
	selfRepo := filepath.Join(tmp, "self_archive_repo")
	if err := os.MkdirAll(selfRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := installer.InitRepo(ctx, selfRepo, installer.InitOptions{
		DocsFindings: strPtr("docs/findings-archive.md"),
		ScaffoldDocs: false,
	}); err != nil {
		t.Fatal(err)
	}
	initGitRepo(t, selfRepo, "feat/self")
	if _, err := CompleteBranch(ctx, selfRepo, CompleteOptions{
		Branch:  strPtr("feat/self"),
		Summary: "Keep intact",
		HomeDir: home,
		Now:     &t3,
	}); err != nil {
		t.Fatal(err)
	}
	selfFile := filepath.Join(selfRepo, "docs", "findings-archive.md")
	beforeSelf := readFileText(t, selfFile)
	_, err = ArchiveFindings(ctx, selfRepo, ArchiveOptions{KeepRecent: 0, HomeDir: home})
	var fe *FindingsError
	if !errors.As(err, &fe) || !strings.Contains(err.Error(), "into itself") {
		t.Fatalf("expected FindingsError(into itself), got %v", err)
	}
	if readFileText(t, selfFile) != beforeSelf {
		t.Fatalf("self-archive modified file on error")
	}

	// Linear-time column reconciliation (no O(R * C_src * C_dst) blowup on wide mismatched headers).
	wideSrc := make([]string, 500)
	wideDst := make([]string, 500)
	for i := 0; i < 500; i++ {
		wideSrc[i] = fmt.Sprintf("SrcCol%d", i)
		wideDst[i] = fmt.Sprintf("DstCol%d", i)
	}
	wideRows := make([][]string, 20)
	for r := 0; r < 20; r++ {
		row := make([]string, 500)
		for c := 0; c < 500; c++ {
			row[c] = fmt.Sprintf("v%d_%d", r, c)
		}
		wideRows[r] = row
	}
	tStart := time.Now()
	colMapInfo := buildArchiveColMap(wideSrc, wideDst)
	if colMapInfo.matchedAny {
		t.Fatalf("expected matchedAny=false for disjoint headers")
	}
	for _, wr := range wideRows {
		got := reconcileArchiveRow(wr, wideSrc, wideDst, &colMapInfo)
		if !reflect.DeepEqual(got, wr) {
			t.Fatalf("wide positional reconcile mismatch")
		}
	}
	if !reflect.DeepEqual(reconcileArchiveRow(wideRows[0], wideSrc, wideDst, nil), wideRows[0]) {
		t.Fatalf("direct reconcileArchiveRow mismatch")
	}
	if elapsed := time.Since(tStart); elapsed > testutil.LinearBudget(5*time.Second) {
		t.Fatalf("wide reconciliation took %v (expected <= %v)", elapsed, testutil.LinearBudget(5*time.Second))
	}

	// Positional overflow fallback and semantic/exact mapping invariants preserved.
	if got := reconcileArchiveRow([]string{"a", "b", "c"}, []string{"SrcX", "SrcY", "SrcZ"}, []string{"DstP", "DstQ"}, nil); !reflect.DeepEqual(got, []string{"a", "b; c"}) {
		t.Fatalf("positional overflow got %v", got)
	}
	if got := reconcileArchiveRow(
		[]string{"`feat/x`", "t0", "t1", "`abc1234`", "ok"},
		[]string{"Branch", "Started (CT)", "Completed (CT)", "Merge Commit", "Summary"},
		[]string{"SHA", "Started", "Branch", "Notes"},
		nil,
	); !reflect.DeepEqual(got, []string{"`abc1234`", "t0", "`feat/x`", "ok"}) {
		t.Fatalf("semantic mapping got %v", got)
	}
}

func TestFindingsPerBranchDirectoryLifecycleArchiveAndDelete(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 12, 5, 13, 0, 0, time.UTC)

	tmp, home := newTempHome(t)
	// Trailing slash on docs.findings ("docs/findings/") must work identically to "docs/findings".
	repo := newFindingsTestRepo(t, ctx, tmp, "team_repo", installer.InitOptions{
		DocsFindings: strPtr("docs/findings/"),
		Timezone:     strPtr("UTC"),
		ClockFormat:  strPtr("24h"),
		ScaffoldDocs: true,
	})
	initGitRepo(t, repo, "feat/billing/retries_v2")

	slug, err := SlugifyBranchName("feat/billing/retries_v2")
	if err != nil || slug != "feat-billing-retries_v2" {
		t.Fatalf("SlugifyBranchName got %q, %v", slug, err)
	}
	for _, bad := range []string{"README", "archive", "   ", "///", strings.Repeat("a", 121)} {
		if _, err := SlugifyBranchName(bad); err == nil {
			t.Fatalf("expected SlugifyBranchName(%q) to fail", bad)
		}
	}

	// 1. Record & drop in per-branch file.
	rec, err := RecordFinding(ctx, repo, RecordOptions{
		FindingID: "B1",
		Status:    "Open",
		Summary:   "Retry backoff off by one",
		HomeDir:   home,
		Now:       &fixedNow,
	})
	if err != nil {
		t.Fatalf("RecordFinding per-branch: %v", err)
	}
	if rec.StorageMode != "per_branch_dir" || rec.File != "docs/findings/feat-billing-retries_v2.md" {
		t.Fatalf("unexpected per-branch rec: %+v", rec)
	}
	branchFile := filepath.Join(repo, "docs", "findings", "feat-billing-retries_v2.md")
	if _, err := os.Stat(branchFile); err != nil {
		t.Fatalf("expected branch file to exist: %v", err)
	}

	drp, err := DropFinding(ctx, repo, DropOptions{
		FindingID: "B2",
		Reason:    "Covered by unit test",
		HomeDir:   home,
		Now:       &fixedNow,
	})
	if err != nil || drp.File != rec.File {
		t.Fatalf("DropFinding per-branch: err=%v drp=%+v", err, drp)
	}
	text := readFileText(t, branchFile)
	if !strings.Contains(text, "## Dropped Findings") ||
		!strings.Contains(text, "`B2` | Dropped | Covered by unit test (Dec 12, 2026, 05:13 UTC)") {
		t.Fatalf("unexpected per-branch drop text:\n%s", text)
	}

	// 2. Complete branch updates top status table without removing Dropped Findings.
	comp, err := CompleteBranch(ctx, repo, CompleteOptions{
		Summary:     "All checks green",
		MergeCommit: "deadbeef",
		Force:       true,
		HomeDir:     home,
		Now:         &fixedNow,
	})
	if err != nil || comp.StorageMode != "per_branch_dir" {
		t.Fatalf("CompleteBranch per-branch: err=%v comp=%+v", err, comp)
	}
	textAfterComp := readFileText(t, branchFile)
	for _, want := range []string{"Completed (Dec 12, 2026, 05:13 UTC)", "`deadbeef`", "`B2`"} {
		if !strings.Contains(textAfterComp, want) {
			t.Fatalf("expected %q in:\n%s", want, textAfterComp)
		}
	}

	// 3. Archive moves file atomically into docs/findings/archive/<slug>.md.
	arch, err := ArchiveFindings(ctx, repo, ArchiveOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("ArchiveFindings per-branch: %v", err)
	}
	if arch.ArchivedCount != 1 || arch.Deleted || arch.ArchiveFile != "docs/findings/archive/feat-billing-retries_v2.md" {
		t.Fatalf("unexpected arch: %+v", arch)
	}
	if _, err := os.Stat(branchFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected source branch file to be moved")
	}
	archivedPath := filepath.Join(repo, "docs", "findings", "archive", "feat-billing-retries_v2.md")
	if _, err := os.Stat(archivedPath); err != nil {
		t.Fatalf("expected archived file to exist: %v", err)
	}

	// 4. Explicit Delete honors DryRun first, then deletes branch file.
	if _, err := RecordFinding(ctx, repo, RecordOptions{
		FindingID: "B3",
		Status:    "Resolved",
		Summary:   "Second branch item",
		Branch:    strPtr("chore/cleanup"),
		HomeDir:   home,
		Now:       &fixedNow,
	}); err != nil {
		t.Fatal(err)
	}
	cleanupFile := filepath.Join(repo, "docs", "findings", "chore-cleanup.md")
	if _, err := os.Stat(cleanupFile); err != nil {
		t.Fatal(err)
	}

	dryDel, err := ArchiveFindings(ctx, repo, ArchiveOptions{
		Branch:  strPtr("chore/cleanup"),
		Delete:  true,
		DryRun:  true,
		HomeDir: home,
	})
	if err != nil || !dryDel.Deleted || dryDel.Written {
		t.Fatalf("unexpected dryDel: err=%v res=%+v", err, dryDel)
	}
	if _, err := os.Stat(cleanupFile); err != nil {
		t.Fatalf("dry-run delete should not remove file")
	}

	realDel, err := ArchiveFindings(ctx, repo, ArchiveOptions{
		Branch:  strPtr("chore/cleanup"),
		Delete:  true,
		HomeDir: home,
	})
	if err != nil || !realDel.Deleted || !realDel.Written {
		t.Fatalf("unexpected realDel: err=%v res=%+v", err, realDel)
	}
	if _, err := os.Stat(cleanupFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected cleanup file to be deleted")
	}
	// README.md is never touched or targetable.
	if _, err := os.Stat(filepath.Join(repo, "docs", "findings", "README.md")); err != nil {
		t.Fatalf("expected README.md to remain intact: %v", err)
	}
}

func TestFindingsGlobalModesLightProfileDisabledAndSecurityGuards(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 12, 5, 13, 0, 0, time.UTC)

	tmp, home := newTempHome(t)

	// 1. Global Mode (chat): zero files written inside repo; returns rendered Markdown.
	chatRepo := filepath.Join(tmp, "global_chat_repo")
	if err := os.MkdirAll(chatRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	chatRec, err := RecordFinding(ctx, chatRepo, RecordOptions{
		FindingID:    "G1",
		Status:       "Open",
		Summary:      "Chat-only finding",
		Triage:       "Keep",
		Bar:          "Bug",
		Branch:       strPtr("feat/chat"),
		BranchStatus: "In Review",
		Step:         "Round 1",
		HomeDir:      home,
		Now:          &fixedNow,
	})
	if err != nil {
		t.Fatalf("chat RecordFinding: %v", err)
	}
	if chatRec.Mode != "global" || chatRec.StateMode != "chat" || chatRec.StorageMode != "chat" || chatRec.Written || chatRec.File != "" {
		t.Fatalf("unexpected chatRec: %+v", chatRec)
	}
	if !strings.Contains(chatRec.RenderedMarkdown, "`G1`") || !strings.Contains(chatRec.RenderedMarkdown, "Branch status: In Review") {
		t.Fatalf("unexpected chat rendered markdown: %q", chatRec.RenderedMarkdown)
	}
	entries, _ := os.ReadDir(chatRepo)
	if len(entries) != 0 {
		t.Fatalf("chat mode wrote files to repo: %v", entries)
	}

	chatDrop, err := DropFinding(ctx, chatRepo, DropOptions{
		FindingID: "G2",
		Reason:    "Out of bar",
		Branch:    strPtr("feat/chat"),
		HomeDir:   home,
		Now:       &fixedNow,
	})
	if err != nil || chatDrop.Written || !strings.Contains(chatDrop.RenderedMarkdown, "Dropped") {
		t.Fatalf("unexpected chatDrop: err=%v res=%+v", err, chatDrop)
	}

	chatComp, err := CompleteBranch(ctx, chatRepo, CompleteOptions{
		Summary:     "Done in chat",
		Branch:      strPtr("feat/chat"),
		MergeCommit: "1234567",
		HomeDir:     home,
		Now:         &fixedNow,
	})
	if err != nil || chatComp.Written || !strings.Contains(chatComp.RenderedMarkdown, "`1234567`") {
		t.Fatalf("unexpected chatComp: err=%v res=%+v", err, chatComp)
	}

	chatArch, err := ArchiveFindings(ctx, chatRepo, ArchiveOptions{HomeDir: home})
	if err != nil || chatArch.Written {
		t.Fatalf("unexpected chatArch: err=%v res=%+v", err, chatArch)
	}
	entries, _ = os.ReadDir(chatRepo)
	if len(entries) != 0 {
		t.Fatalf("chat mode left files in repo: %v", entries)
	}

	// 2. Global Mode (external): writes strictly inside ExternalStateDir(repo)/findings.md and findings-archive.md.
	extHome := filepath.Join(tmp, "ext_home")
	if err := os.MkdirAll(extHome, 0o755); err != nil {
		t.Fatal(err)
	}
	writeUserConfigForTest(t, extHome, func(o *config.UserConfigInitOptions) {
		o.StateMode = "external"
		o.Timezone = "UTC"
		o.ClockFormat = "24h"
	})
	extRec, err := RecordFinding(ctx, chatRepo, RecordOptions{
		FindingID: "E1",
		Status:    "Open",
		Summary:   "External finding",
		Branch:    strPtr("feat/ext"),
		HomeDir:   extHome,
		Now:       &fixedNow,
	})
	if err != nil {
		t.Fatalf("external RecordFinding: %v", err)
	}
	if extRec.Mode != "global" || extRec.StateMode != "external" || !extRec.Written {
		t.Fatalf("unexpected extRec: %+v", extRec)
	}
	extDir, err := config.ExternalStateDir(chatRepo, config.ResolveOptions{HomeDir: extHome})
	if err != nil {
		t.Fatal(err)
	}
	expectedExtFile := filepath.Join(extDir, "findings.md")
	if !equalCleanPath(extRec.File, expectedExtFile) {
		t.Fatalf("extRec.File=%q, want %q", extRec.File, expectedExtFile)
	}
	if _, err := os.Stat(expectedExtFile); err != nil {
		t.Fatalf("expected external findings.md to exist: %v", err)
	}
	if _, err := CompleteBranch(ctx, chatRepo, CompleteOptions{
		Summary:     "External done",
		Branch:      strPtr("feat/ext"),
		MergeCommit: "abcdef0",
		Force:       true,
		HomeDir:     extHome,
		Now:         &fixedNow,
	}); err != nil {
		t.Fatalf("external CompleteBranch: %v", err)
	}
	extArch, err := ArchiveFindings(ctx, chatRepo, ArchiveOptions{KeepRecent: 0, HomeDir: extHome})
	if err != nil || extArch.ArchivedCount != 1 || !extArch.Written {
		t.Fatalf("external ArchiveFindings failed: err=%v res=%+v", err, extArch)
	}
	if _, err := os.Stat(filepath.Join(extDir, "findings-archive.md")); err != nil {
		t.Fatalf("expected external findings-archive.md to exist: %v", err)
	}
	if _, err := DropFinding(ctx, chatRepo, DropOptions{
		FindingID: "E-DROP",
		Reason:    "Out of bar external",
		Branch:    strPtr("feat/ext"),
		HomeDir:   extHome,
		Now:       &fixedNow,
	}); err != nil {
		t.Fatalf("external DropFinding: %v", err)
	}
	if runtime.GOOS != "windows" {
		stateBase, err := config.ExternalStateBase(config.ResolveOptions{HomeDir: extHome})
		if err != nil {
			t.Fatalf("ExternalStateBase: %v", err)
		}
		for _, dirPath := range []string{
			stateBase,
			filepath.Join(stateBase, "stewardkit"),
			filepath.Join(stateBase, "stewardkit", "repos"),
			extDir,
		} {
			info, statErr := os.Stat(dirPath)
			if statErr != nil {
				t.Fatalf("stat external findings dir %s: %v", dirPath, statErr)
			}
			perm := info.Mode().Perm()
			if perm&0o077 != 0 || perm != 0o700 {
				t.Errorf("external findings dir %s perm = %04o, want 0700 (owner-only)", dirPath, perm)
			}
		}
		for _, filePath := range []string{
			expectedExtFile,
			filepath.Join(extDir, "findings-archive.md"),
		} {
			info, statErr := os.Stat(filePath)
			if statErr != nil {
				t.Fatalf("stat external findings file %s: %v", filePath, statErr)
			}
			perm := info.Mode().Perm()
			if perm&0o077 != 0 || perm != 0o600 {
				t.Errorf("external findings file %s perm = %04o, want 0600 (owner-only)", filePath, perm)
			}
		}
	}
	entries, _ = os.ReadDir(chatRepo)
	if len(entries) != 0 {
		t.Fatalf("external mode touched repo dir: %v", entries)
	}

	// 3. Excluded mode fails closed with FindingsError.
	exclHome := filepath.Join(tmp, "excl_home")
	if err := os.MkdirAll(exclHome, 0o755); err != nil {
		t.Fatal(err)
	}
	writeUserConfigForTest(t, exclHome, func(o *config.UserConfigInitOptions) {
		o.ExcludePaths = []string{chatRepo}
	})
	_, err = RecordFinding(ctx, chatRepo, RecordOptions{
		FindingID: "X1",
		Status:    "Open",
		Summary:   "No",
		HomeDir:   exclHome,
	})
	var fe *FindingsError
	if !errors.As(err, &fe) || !strings.Contains(err.Error(), "excluded") {
		t.Fatalf("expected excluded FindingsError, got %v", err)
	}

	// 4. Light profile with docs.findings enabled works, while disabled docs.findings = "" fails closed.
	lightRepo := filepath.Join(tmp, "light_repo")
	if err := os.MkdirAll(lightRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := installer.InitRepo(ctx, lightRepo, installer.InitOptions{
		Profile:      strPtr("light"),
		ScaffoldDocs: false,
	}); err != nil {
		t.Fatal(err)
	}
	lightRec, err := RecordFinding(ctx, lightRepo, RecordOptions{
		FindingID: "L1",
		Status:    "Open",
		Summary:   "Light profile record",
		Branch:    strPtr("feat/light"),
		HomeDir:   home,
		Now:       &fixedNow,
	})
	if err != nil || !lightRec.Written {
		t.Fatalf("light profile record failed: err=%v res=%+v", err, lightRec)
	}
	if runtime.GOOS != "windows" {
		projInfo, statErr := os.Stat(filepath.Join(lightRepo, "docs", "findings.md"))
		if statErr != nil {
			t.Fatalf("stat project findings.md: %v", statErr)
		}
		if got := projInfo.Mode().Perm(); got != 0o644 {
			t.Errorf("project findings.md perm = %04o, want 0644", got)
		}
	}

	disabledRepo := filepath.Join(tmp, "disabled_repo")
	if err := os.MkdirAll(disabledRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := installer.InitRepo(ctx, disabledRepo, installer.InitOptions{
		Profile:      strPtr("light"),
		DocsFindings: strPtr(""),
		ScaffoldDocs: false,
	}); err != nil {
		t.Fatal(err)
	}
	_, err = RecordFinding(ctx, disabledRepo, RecordOptions{
		FindingID: "X1",
		Status:    "Open",
		Summary:   "No",
		HomeDir:   home,
	})
	if !errors.As(err, &fe) || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("expected disabled FindingsError, got %v", err)
	}

	// 5. Security guards: invalid merge-commit SHA, --delete in single-file mode, negative --keep-recent.
	secRepo := filepath.Join(tmp, "sec_repo")
	if err := os.MkdirAll(secRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := installer.InitRepo(ctx, secRepo, installer.InitOptions{ScaffoldDocs: true}); err != nil {
		t.Fatal(err)
	}
	initGitRepo(t, secRepo, "feat/sec")

	for _, badSHA := range []string{"abc123", "zzzzzzz", "deadbeef;rm -rf /", strings.Repeat("a", 65)} {
		_, err := CompleteBranch(ctx, secRepo, CompleteOptions{
			Summary:     "Done",
			MergeCommit: badSHA,
			HomeDir:     home,
		})
		if !errors.As(err, &fe) || !strings.Contains(err.Error(), "merge commit SHA") {
			t.Fatalf("expected merge commit SHA FindingsError for %q, got %v", badSHA, err)
		}
	}

	_, err = ArchiveFindings(ctx, secRepo, ArchiveOptions{Delete: true, HomeDir: home})
	if !errors.As(err, &fe) || !strings.Contains(err.Error(), "--delete is not allowed") {
		t.Fatalf("expected --delete FindingsError, got %v", err)
	}

	_, err = ArchiveFindings(ctx, secRepo, ArchiveOptions{KeepRecent: -1, HomeDir: home})
	if !errors.As(err, &fe) || !strings.Contains(err.Error(), "--keep-recent") {
		t.Fatalf("expected --keep-recent FindingsError, got %v", err)
	}

	// 6. Windows reserved DOS device stems rejected as branch slug.
	for _, badStem := range []string{"con", "CON", "nul", "prn", "aux", "com1", "com9", "lpt1", "lpt9"} {
		_, err := SlugifyBranchName(badStem)
		if !errors.As(err, &fe) || !strings.Contains(err.Error(), "reserved") {
			t.Fatalf("expected reserved FindingsError for %q, got %v", badStem, err)
		}
	}

	// 7. Auto-detected git branch containing Unicode line separator is sanitized.
	origHook := detectGitBranchHook
	detectGitBranchHook = func(_ context.Context, _ string) string {
		return "feat/auto\u2028branch\u202ename"
	}
	defer func() { detectGitBranchHook = origHook }()

	autoComp, err := CompleteBranch(ctx, chatRepo, CompleteOptions{
		Summary: "Sanitized auto branch",
		HomeDir: home,
		Now:     &fixedNow,
	})
	detectGitBranchHook = origHook
	if err != nil {
		t.Fatalf("autoComp failed: %v", err)
	}
	if autoComp.Branch != "feat/auto branchname" || strings.Contains(autoComp.RenderedMarkdown, "\n") {
		t.Fatalf("auto branch not sanitized cleanly: branch=%q md=%q", autoComp.Branch, autoComp.RenderedMarkdown)
	}
}

func TestFindingsSymlinkAndJunctionGuards(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 12, 5, 13, 0, 0, time.UTC)

	tmp, home := newTempHome(t)

	// 1. Simulated junction rejection (works on all OSes including Windows without admin).
	juncRepo := newFindingsTestRepo(t, ctx, tmp, "junc_repo", installer.InitOptions{ScaffoldDocs: true})
	var err error
	withSimulatedJunction(t, filepath.Join(juncRepo, "docs", "findings.md"), func() {
		_, err = RecordFinding(ctx, juncRepo, RecordOptions{
			FindingID: "J1",
			Status:    "Open",
			Summary:   "Blocked junction",
			Branch:    strPtr("feat/junc"),
			HomeDir:   home,
			Now:       &fixedNow,
		})
	})
	var ce *config.ConfigError
	if !errors.As(err, &ce) || !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("expected ConfigError wrapping ErrSymlinkOrJunction, got %v", err)
	}

	// 2. Real symlink target in Project Mode rejected with ConfigError.
	secRepo := newFindingsTestRepo(t, ctx, tmp, "sec_repo", installer.InitOptions{ScaffoldDocs: true})
	replaceFindingsWithSymlink(t, secRepo, filepath.Join(tmp, "outside_findings.md"), "# Outside\n")

	_, err = RecordFinding(ctx, secRepo, RecordOptions{
		FindingID: "S1",
		Status:    "Open",
		Summary:   "No escape",
		Branch:    strPtr("feat/sym"),
		HomeDir:   home,
		Now:       &fixedNow,
	})
	if !errors.As(err, &ce) || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected ConfigError(symlink), got %v", err)
	}

	// 3. Symlinked intermediate ancestors in Global external state (`stewardkit` and `stewardkit/repos`) fail closed.
	chatRepo, outsideExt, symHome1 := setupSymlinkedExternalStateAncestor(t, tmp, "global_repo", "outside_ext_findings", "sym_ext_home_1")

	_, err = RecordFinding(ctx, chatRepo, RecordOptions{
		FindingID: "EXT-SYM-1",
		Status:    "Open",
		Summary:   "No escape via stewardkit symlink",
		Branch:    strPtr("feat/ext"),
		HomeDir:   symHome1,
		Now:       &fixedNow,
	})
	var fe *FindingsError
	if !errors.As(err, &fe) || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected FindingsError(symlink) for stewardkit symlink, got %v", err)
	}
	if entries, _ := os.ReadDir(outsideExt); len(entries) != 0 {
		t.Fatalf("symlink escape wrote outside: %v", entries)
	}

	symHome2, base2 := newExternalStateHome(t, tmp, "sym_ext_home_2")
	if err := os.MkdirAll(filepath.Join(base2, "stewardkit"), 0o755); err != nil {
		t.Fatal(err)
	}
	createSymlinkOrSkip(t, outsideExt, filepath.Join(base2, "stewardkit", "repos"))

	_, err = RecordFinding(ctx, chatRepo, RecordOptions{
		FindingID: "EXT-SYM-2",
		Status:    "Open",
		Summary:   "No escape via repos symlink",
		Branch:    strPtr("feat/ext"),
		HomeDir:   symHome2,
		Now:       &fixedNow,
	})
	if !errors.As(err, &fe) || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected FindingsError(symlink) for repos symlink, got %v", err)
	}
	if entries, _ := os.ReadDir(outsideExt); len(entries) != 0 {
		t.Fatalf("symlink escape via repos wrote outside: %v", entries)
	}
}

func TestFindingsFencedCodeTablesAndJSONContract(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 12, 5, 13, 0, 0, time.UTC)

	tmp, home := newTempHome(t)
	repo := newFindingsTestRepo(t, ctx, tmp, "fence_repo", installer.InitOptions{
		Timezone:     strPtr("UTC"),
		ClockFormat:  strPtr("24h"),
		ScaffoldDocs: false,
	})

	// File containing fenced-code fake sections and fake tables before real sections/tables.
	fencedDoc := "# Findings & Sweep Log\n\n" +
		"```markdown\n" +
		"## Kept Findings\n\n" +
		"| ID | Status | Summary |\n" +
		"| --- | --- | --- |\n" +
		"| `FAKE-1` | Open | Inside backtick fence |\n" +
		"```\n\n" +
		"## Current Branch\n\n" +
		"| Branch | Status | Notes |\n" +
		"| --- | --- | --- |\n" +
		"| `feat/fences` | Active | Checking fences |\n\n" +
		"## Kept Findings\n\n" +
		"~~~markdown\n" +
		"| ID | Status | Summary |\n" +
		"| --- | --- | --- |\n" +
		"| `FAKE-2` | Open | Inside tilde fence |\n" +
		"~~~\n\n" +
		"| ID | Status | Summary |\n" +
		"| --- | --- | --- |\n" +
		"| \u2014 | \u2014 | None yet |\n"

	findingsPath := filepath.Join(repo, "docs", "findings.md")
	if err := os.MkdirAll(filepath.Dir(findingsPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(findingsPath, []byte(fencedDoc), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := RecordFinding(ctx, repo, RecordOptions{
		FindingID: "REAL-1",
		Status:    "Open",
		Summary:   "Real finding outside fences",
		Branch:    strPtr("feat/fences"),
		HomeDir:   home,
		Now:       &fixedNow,
	})
	if err != nil {
		t.Fatalf("RecordFinding with fences: %v", err)
	}

	after := readFileText(t, findingsPath)
	if !strings.Contains(after, "| `FAKE-1` | Open | Inside backtick fence |") {
		t.Fatalf("fenced backtick example altered:\n%s", after)
	}
	if !strings.Contains(after, "| `FAKE-2` | Open | Inside tilde fence |") {
		t.Fatalf("fenced tilde example altered:\n%s", after)
	}
	if !strings.Contains(after, "| `REAL-1` | Open | Real finding outside fences |") {
		t.Fatalf("real finding not inserted into real table:\n%s", after)
	}
	if strings.Contains(after, "| \u2014 | \u2014 | None yet |") {
		t.Fatalf("placeholder row in real table was not replaced:\n%s", after)
	}

	// Verify exact 18-key JSON payload parity with Python v0.9.0.
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	wantKeys := []string{
		"action",
		"mode",
		"state_mode",
		"storage_mode",
		"file",
		"archive_file",
		"branch",
		"finding_id",
		"status",
		"timestamp",
		"created_file",
		"updated_existing",
		"archived_count",
		"deleted",
		"written",
		"dry_run",
		"rendered_markdown",
		"detail",
	}
	if len(decoded) != len(wantKeys) {
		t.Fatalf("JSON key count = %d, want %d; decoded=%v", len(decoded), len(wantKeys), decoded)
	}
	for _, k := range wantKeys {
		if _, ok := decoded[k]; !ok {
			t.Fatalf("missing JSON key %q in %v", k, decoded)
		}
	}
}

func TestFindingsNoOpAndMissingSectionEdgeCases(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 12, 5, 13, 0, 0, time.UTC)

	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	repo := filepath.Join(tmp, "edge_repo")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := installer.InitRepo(ctx, repo, installer.InitOptions{
		Timezone:     strPtr("UTC"),
		ClockFormat:  strPtr("24h"),
		ScaffoldDocs: false,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Archive on non-existent findings file is a clean no-op.
	noFileArch, err := ArchiveFindings(ctx, repo, ArchiveOptions{HomeDir: home})
	if err != nil || noFileArch.ArchivedCount != 0 || noFileArch.Written || noFileArch.Detail != "findings file does not exist" {
		t.Fatalf("unexpected noFileArch: err=%v res=%+v", err, noFileArch)
	}

	// 2. CompleteBranch without git branch and without --branch fails closed.
	_, err = CompleteBranch(ctx, repo, CompleteOptions{
		Summary: "Missing branch",
		HomeDir: home,
		Now:     &fixedNow,
	})
	var fe *FindingsError
	if !errors.As(err, &fe) || !strings.Contains(err.Error(), "pass --branch explicitly") {
		t.Fatalf("expected missing branch FindingsError, got %v", err)
	}

	// 3. Minimal file with no sections: RecordFinding appends `## Kept Findings`,
	// DropFinding appends `## Dropped Findings`, ArchiveFindings reports no Completed Branches.
	findingsPath := filepath.Join(repo, "docs", "findings.md")
	if err := os.MkdirAll(filepath.Dir(findingsPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(findingsPath, []byte("# Minimal Log\n\nJust prose.\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	noSecArch, err := ArchiveFindings(ctx, repo, ArchiveOptions{HomeDir: home})
	if err != nil || noSecArch.ArchivedCount != 0 || noSecArch.Detail != "no Completed Branches section to archive" {
		t.Fatalf("unexpected noSecArch: err=%v res=%+v", err, noSecArch)
	}

	if _, err := RecordFinding(ctx, repo, RecordOptions{
		FindingID: "M1",
		Status:    "Open",
		Summary:   "Appended section item",
		Triage:    "Keep",
		Bar:       "Bug",
		Branch:    strPtr("feat/min"),
		Step:      "Round 1",
		HomeDir:   home,
		Now:       &fixedNow,
	}); err != nil {
		t.Fatalf("RecordFinding minimal: %v", err)
	}
	if _, err := DropFinding(ctx, repo, DropOptions{
		FindingID: "M2",
		Reason:    "Not in Bar",
		Branch:    strPtr("feat/min"),
		HomeDir:   home,
		Now:       &fixedNow,
	}); err != nil {
		t.Fatalf("DropFinding minimal: %v", err)
	}
	minText := readFileText(t, findingsPath)
	for _, want := range []string{"## Kept Findings", "| `M1` | Keep | Bug | Open | Appended section item |", "- **Round 1 (", "`M2`"} {
		if !strings.Contains(minText, want) {
			t.Fatalf("expected %q in minimal doc:\n%s", want, minText)
		}
	}

	// 4. KeepRecent larger than row count is a clean no-op (never panics).
	if _, err := CompleteBranch(ctx, repo, CompleteOptions{
		Summary: "One completed row",
		Branch:  strPtr("feat/min"),
		Force:   true,
		HomeDir: home,
		Now:     &fixedNow,
	}); err != nil {
		t.Fatal(err)
	}
	keepBigArch, err := ArchiveFindings(ctx, repo, ArchiveOptions{KeepRecent: 5, HomeDir: home})
	if err != nil || keepBigArch.ArchivedCount != 0 || keepBigArch.Written {
		t.Fatalf("unexpected keepBigArch: err=%v res=%+v", err, keepBigArch)
	}

	// 5. Dry-run RecordFinding and DropFinding never modify file on disk.
	beforeDry := readFileText(t, findingsPath)
	dryRec, err := RecordFinding(ctx, repo, RecordOptions{
		FindingID: "DRY-1",
		Status:    "Open",
		Summary:   "Should not persist",
		Branch:    strPtr("feat/min"),
		DryRun:    true,
		HomeDir:   home,
		Now:       &fixedNow,
	})
	if err != nil || dryRec.Written || !dryRec.DryRun {
		t.Fatalf("unexpected dryRec: err=%v res=%+v", err, dryRec)
	}
	dryDrop, err := DropFinding(ctx, repo, DropOptions{
		FindingID: "DRY-2",
		Reason:    "Should not persist",
		Branch:    strPtr("feat/min"),
		DryRun:    true,
		HomeDir:   home,
		Now:       &fixedNow,
	})
	if err != nil || dryDrop.Written || !dryDrop.DryRun {
		t.Fatalf("unexpected dryDrop: err=%v res=%+v", err, dryDrop)
	}
	if readFileText(t, findingsPath) != beforeDry {
		t.Fatalf("dry-run modified findings file")
	}

	// 6. Per-branch dir archive on missing branch file fails closed.
	teamRepo := filepath.Join(tmp, "missing_branch_team_repo")
	if err := os.MkdirAll(teamRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := installer.InitRepo(ctx, teamRepo, installer.InitOptions{
		DocsFindings: strPtr("docs/findings"),
		ScaffoldDocs: true,
	}); err != nil {
		t.Fatal(err)
	}
	_, err = ArchiveFindings(ctx, teamRepo, ArchiveOptions{
		Branch:  strPtr("feat/nonexistent"),
		HomeDir: home,
	})
	if !errors.As(err, &fe) || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected missing branch file FindingsError, got %v", err)
	}
}

func TestFindingsPerBranchArchiveRefusesSymlinkArchiveDirAndSource(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 12, 5, 13, 0, 0, time.UTC)

	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	repo := filepath.Join(tmp, "per_branch_sym_repo")
	outsideArchive := filepath.Join(tmp, "outside_archive")
	outsideSrc := filepath.Join(tmp, "outside_src.md")
	outsideDst := filepath.Join(tmp, "outside_dst.md")
	for _, dir := range []string{home, repo, outsideArchive} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const outsideSrcContent = "# Outside Source\n\nMust never be archived or deleted.\n"
	const outsideDstContent = "# Outside Target\n\nMust never be overwritten.\n"
	if err := os.WriteFile(outsideSrc, []byte(outsideSrcContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsideDst, []byte(outsideDstContent), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := installer.InitRepo(ctx, repo, installer.InitOptions{
		DocsFindings: strPtr("docs/findings"),
		Timezone:     strPtr("UTC"),
		ClockFormat:  strPtr("24h"),
		ScaffoldDocs: true,
	}); err != nil {
		t.Fatalf("InitRepo: %v", err)
	}

	// Create a valid per-branch findings file.
	if _, err := RecordFinding(ctx, repo, RecordOptions{
		FindingID: "PB-1",
		Status:    "Resolved",
		Summary:   "Contained per-branch finding",
		Branch:    strPtr("feat/sym-archive"),
		HomeDir:   home,
		Now:       &fixedNow,
	}); err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}
	branchFile := filepath.Join(repo, "docs", "findings", "feat-sym-archive.md")
	origBranchContent := readFileText(t, branchFile)

	// 1. Refuse symlinked archive/ directory without leaking writes outside containmentRoot.
	archiveDir := filepath.Join(repo, "docs", "findings", "archive")
	createSymlinkOrSkip(t, outsideArchive, archiveDir)

	var ce *config.ConfigError
	_, err := ArchiveFindings(ctx, repo, ArchiveOptions{
		Branch:  strPtr("feat/sym-archive"),
		HomeDir: home,
	})
	if !errors.As(err, &ce) || !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("expected ConfigError(ErrSymlinkOrJunction) for symlinked archive/, got %v", err)
	}
	if entries, readErr := os.ReadDir(outsideArchive); readErr != nil || len(entries) != 0 {
		t.Fatalf("symlinked archive/ leaked writes outside containmentRoot: err=%v entries=%v", readErr, entries)
	}
	if got := readFileText(t, branchFile); got != origBranchContent {
		t.Fatalf("source branch file modified or removed on symlinked archive/ error")
	}

	// Replace symlinked archive/ with a real directory for subsequent checks.
	if err := os.Remove(archiveDir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(archiveDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 2. Refuse symlinked destination file inside archive/ without leaking writes outside containmentRoot.
	symDst := filepath.Join(archiveDir, "feat-sym-archive.md")
	createSymlinkOrSkip(t, outsideDst, symDst)
	_, err = ArchiveFindings(ctx, repo, ArchiveOptions{
		Branch:  strPtr("feat/sym-archive"),
		HomeDir: home,
	})
	if !errors.As(err, &ce) || !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("expected ConfigError(ErrSymlinkOrJunction) for symlinked archive dst, got %v", err)
	}
	if got := readFileText(t, outsideDst); got != outsideDstContent {
		t.Fatalf("symlinked archive dst overwrote file outside containmentRoot: %q", got)
	}
	if got := readFileText(t, branchFile); got != origBranchContent {
		t.Fatalf("source branch file modified on symlinked archive dst error")
	}
	if err := os.Remove(symDst); err != nil {
		t.Fatal(err)
	}

	// 3. Refuse symlinked source file for both archive and delete without leaking writes or removing target.
	symSrc := filepath.Join(repo, "docs", "findings", "feat-sym-src.md")
	createSymlinkOrSkip(t, outsideSrc, symSrc)

	_, err = ArchiveFindings(ctx, repo, ArchiveOptions{
		Branch:  strPtr("feat/sym-src"),
		HomeDir: home,
	})
	if !errors.As(err, &ce) || !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("expected ConfigError(ErrSymlinkOrJunction) for symlinked source archive, got %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(archiveDir, "feat-sym-src.md")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("symlinked source should not create archived file, statErr=%v", statErr)
	}
	if got := readFileText(t, outsideSrc); got != outsideSrcContent {
		t.Fatalf("outside source file altered: %q", got)
	}

	_, err = ArchiveFindings(ctx, repo, ArchiveOptions{
		Branch:  strPtr("feat/sym-src"),
		Delete:  true,
		HomeDir: home,
	})
	if !errors.As(err, &ce) || !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("expected ConfigError(ErrSymlinkOrJunction) for symlinked source delete, got %v", err)
	}
	if _, statErr := os.Lstat(symSrc); statErr != nil {
		t.Fatalf("symlinked source should not have been removed: %v", statErr)
	}
	if err := removeContainedFile(symSrc, repo); !errors.As(err, &ce) || !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("expected removeContainedFile to refuse symlink with ErrSymlinkOrJunction, got %v", err)
	}

	// 4. Positive control: valid contained per-branch archive copies content atomically and removes source.
	arch, err := ArchiveFindings(ctx, repo, ArchiveOptions{
		Branch:  strPtr("feat/sym-archive"),
		HomeDir: home,
	})
	if err != nil {
		t.Fatalf("ArchiveFindings positive control: %v", err)
	}
	if arch.ArchivedCount != 1 || !arch.Written || arch.ArchiveFile != "docs/findings/archive/feat-sym-archive.md" {
		t.Fatalf("unexpected arch result: %+v", arch)
	}
	if _, statErr := os.Lstat(branchFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected source branch file to be removed after archive, statErr=%v", statErr)
	}
	if got := readFileText(t, filepath.Join(archiveDir, "feat-sym-archive.md")); got != origBranchContent {
		t.Fatalf("archived content mismatch:\ngot:\n%s\nwant:\n%s", got, origBranchContent)
	}
}

func TestListFindingsSingleFileParsingAndStatusFilters(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	repo := filepath.Join(tmp, "repo")
	for _, dir := range []string{home, repo} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := installer.InitRepo(ctx, repo, installer.InitOptions{
		Profile:      strPtr("standard"),
		ScaffoldDocs: false,
	}); err != nil {
		t.Fatalf("InitRepo: %v", err)
	}
	initGitRepo(t, repo, "feat/list-findings")

	fiveColDoc := "# Findings & Sweep Log\n\n" +
		"## Current Branch Overview\n\n" +
		"| Branch | Started (CT) | Status | Next Gate |\n" +
		"| --- | --- | --- | --- |\n" +
		"| `feat/list-findings` | Dec 13, 2026, 2:00 PM CT | Active | Sweep |\n\n" +
		"## Active Branch Steps & Kept Findings\n\n" +
		"```markdown\n" +
		"| ID | Triage | Bar | Status | Summary |\n" +
		"| --- | --- | --- | --- | --- |\n" +
		"| `FAKE-FENCE` | Keep | Bug | Open | Inside fenced block |\n" +
		"```\n\n" +
		"| ID | Triage | Bar | Status | Summary |\n" +
		"| --- | --- | --- | --- | --- |\n" +
		"| `R1-1` | Keep | Bug | Open | Handle a\\|b and c\\|d safely |\n" +
		"| ``R1-2\\|x`y`` | Keep | Security | Fixed in Round 1 (pending re-review) | Pending fresh re-audit |\n" +
		"| `R1-3` | Keep | Bug | Closed (verified by Round 2) | Resolved pipe bug |\n" +
		"| `R1-4` | Keep | Wrong docs | Resolved | Updated README |\n" +
		"| `R1-5` | Follow-up | Bug | Closed (merged in PR #99) | Closed follow-up must count as closed |\n" +
		"| `F-1` | Follow-up | Performance | Open | Track cache invalidation |\n" +
		"| `F-2` | Keep | Bug | Followup (deferred) | Retry jitter follow-up |\n" +
		"| `D-1` | Dropped | \u2014 | Dropped | Out of scope. **Reason:** Out of Bar \u2014 micro-optimization |\n" +
		"| `D-2` | Dropped | \u2014 | Dropped | Hypothetical edge case \u2014 Dropped: no real instance |\n" +
		"| `D-3` | Dropped | \u2014 | Dropped | \u2014 |\n" +
		"| `D-4` | Keep | \u2014 | Dropped | Dropped |\n" +
		"| `D-5` | Dropped | \u2014 | Dropped | Some item. **Reason:** |\n" +
		"| `D-6` | Dropped | \u2014 | Dropped | |\n\n" +
		"## Completed Branches\n\n" +
		"| Branch | Started (CT) | Merged (CT) | Merge Commit | Summary |\n" +
		"| --- | --- | --- | --- | --- |\n" +
		"| `feat/old` | Dec 10, 2026 | Dec 11, 2026 | `abcdef1` | Must never be parsed as finding |\n\n" +
		"## Post-Completed Notes\n\n" +
		"| ID | Status | Summary |\n" +
		"| --- | --- | --- |\n" +
		"| `POST-1` | Open | Must be ignored because it follows Completed Branches |\n"

	findingsPath := filepath.Join(repo, "docs", "findings.md")
	if err := os.MkdirAll(filepath.Dir(findingsPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(findingsPath, []byte(fiveColDoc), 0o644); err != nil {
		t.Fatal(err)
	}

	// Default ("") filter normalizes to "all" and parses every active row.
	allRes, err := ListFindings(ctx, repo, ListOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("ListFindings(all): %v", err)
	}
	if allRes.Mode != config.ModeProject || allRes.StorageMode != "single_file" || !allRes.Exists {
		t.Fatalf("unexpected metadata: %+v", allRes)
	}
	if allRes.File != "docs/findings.md" || allRes.Branch != "feat/list-findings" || allRes.StatusFilter != "all" {
		t.Fatalf("unexpected file/branch/filter: %+v", allRes)
	}
	if allRes.TotalCount != 13 || allRes.OpenCount != 1 || allRes.ClosedCount != 4 || allRes.DroppedCount != 6 || allRes.OpenFollowupCount != 2 {
		t.Fatalf("unexpected counts: total=%d open=%d closed=%d dropped=%d followup=%d",
			allRes.TotalCount, allRes.OpenCount, allRes.ClosedCount, allRes.DroppedCount, allRes.OpenFollowupCount)
	}
	if allRes.MaxFollowupsBeforeCheckin != 2 || allRes.FollowupCheckinRequired {
		t.Fatalf("expected max=2 checkin=false, got max=%d checkin=%v", allRes.MaxFollowupsBeforeCheckin, allRes.FollowupCheckinRequired)
	}
	wantMissing := []string{"D-3", "D-4", "D-5", "D-6"}
	if !reflect.DeepEqual(allRes.MissingDropReasons, wantMissing) {
		t.Fatalf("MissingDropReasons = %v, want %v", allRes.MissingDropReasons, wantMissing)
	}
	if len(allRes.Items) != 13 {
		t.Fatalf("len(Items) = %d, want 13", len(allRes.Items))
	}
	if allRes.Items[0].ID != "R1-1" || allRes.Items[0].Summary != "Handle a|b and c|d safely" || allRes.Items[0].Category != "open" {
		t.Fatalf("unescaped pipe / first item mismatch: %+v", allRes.Items[0])
	}
	if allRes.Items[1].ID != "R1-2|x`y" || allRes.Items[1].Category != "closed" {
		t.Fatalf("double-backtick / pipe ID mismatch: %+v", allRes.Items[1])
	}

	// Verify every valid StatusFilter (including mixed case) preserves full counts while filtering Items.
	filterCases := []struct {
		filter  string
		want    string
		wantIDs []string
	}{
		{"all", "all", []string{"R1-1", "R1-2|x`y", "R1-3", "R1-4", "R1-5", "F-1", "F-2", "D-1", "D-2", "D-3", "D-4", "D-5", "D-6"}},
		{"OPEN", "open", []string{"R1-1"}},
		{"Closed", "closed", []string{"R1-2|x`y", "R1-3", "R1-4", "R1-5"}},
		{"dropped", "dropped", []string{"D-1", "D-2", "D-3", "D-4", "D-5", "D-6"}},
		{"FollowUp", "followup", []string{"F-1", "F-2"}},
	}
	for _, tc := range filterCases {
		res, err := ListFindings(ctx, repo, ListOptions{StatusFilter: tc.filter, HomeDir: home})
		if err != nil {
			t.Fatalf("ListFindings(%q): %v", tc.filter, err)
		}
		if res.StatusFilter != tc.want {
			t.Fatalf("filter %q normalized to %q, want %q", tc.filter, res.StatusFilter, tc.want)
		}
		if res.TotalCount != 13 || res.OpenCount != 1 || res.ClosedCount != 4 || res.DroppedCount != 6 || res.OpenFollowupCount != 2 {
			t.Fatalf("filter %q mutated aggregate counts: %+v", tc.filter, res)
		}
		gotIDs := make([]string, len(res.Items))
		for i, item := range res.Items {
			gotIDs[i] = item.ID
		}
		if !reflect.DeepEqual(gotIDs, tc.wantIDs) {
			t.Fatalf("filter %q IDs = %v, want %v", tc.filter, gotIDs, tc.wantIDs)
		}
	}

	// Invalid status filter rejected with *FindingsError.
	for _, badFilter := range []string{"pending", "resolved", "follow-up", "bogus"} {
		_, err := ListFindings(ctx, repo, ListOptions{StatusFilter: badFilter, HomeDir: home})
		var fe *FindingsError
		if !errors.As(err, &fe) || !strings.Contains(err.Error(), "invalid status filter") {
			t.Fatalf("expected invalid status filter FindingsError for %q, got %v", badFilter, err)
		}
	}

	// 4-column table layout (`| ID | Bar | Status | Summary |`) and subsequent `## ` stopping.
	fourColDoc := "# Findings & Sweep Log\n\n" +
		"## Active Branch Steps & Kept Findings\n\n" +
		"| ID | Bar | Status | Summary |\n" +
		"| --- | --- | --- | --- |\n" +
		"| `C4-1` | Bug | Open | Pipe a\\|b in 4-col |\n" +
		"| `C4-2` | Security | Done | Hardened check |\n" +
		"| `C4-3` | \u2014 | Dropped | Out of Bar |\n\n" +
		"## Another Section\n\n" +
		"| ID | Bar | Status | Summary |\n" +
		"| --- | --- | --- | --- |\n" +
		"| `IGN-1` | Bug | Open | Must not be parsed |\n"
	fourRes := writeAndListFindingsWithCounts(t, ctx, repo, findingsPath, home, "followup", "4-col", fourColDoc, findingsCountExpectation{
		total:   3,
		open:    1,
		closed:  1,
		dropped: 1,
	})
	if len(fourRes.Items) != 0 || fourRes.Items == nil || len(fourRes.MissingDropReasons) != 0 || fourRes.MissingDropReasons == nil {
		t.Fatalf("expected non-nil empty slices, got items=%#v missing=%#v", fourRes.Items, fourRes.MissingDropReasons)
	}

	// Verify JSON encodes empty slices as [] (never null).
	rawJSON, err := json.Marshal(fourRes)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if !strings.Contains(string(rawJSON), `"items":[]`) || !strings.Contains(string(rawJSON), `"missing_drop_reasons":[]`) {
		t.Fatalf("expected non-null empty JSON arrays, got: %s", string(rawJSON))
	}

	// Multiple findings tables under one Active Branch / Kept Findings heading + bare dash status
	// placeholders in Dropped Findings classify cleanly.
	t.Run("MultipleTablesAndDroppedDashPlaceholders", func(t *testing.T) {
		multiDoc := "# Findings & Sweep Log\n\n" +
			"## Active Branch Steps & Kept Findings\n\n" +
			"### Round 1\n\n" +
			"| ID | Triage | Bar | Status | Summary |\n" +
			"| --- | --- | --- | --- | --- |\n" +
			"| `M1-1` | Keep | Bug | Closed | Fixed in round 1 |\n\n" +
			"### Round 2\n\n" +
			"| ID | Triage | Bar | Status | Summary |\n" +
			"| --- | --- | --- | --- | --- |\n" +
			"| `M2-1` | Keep | Security | Open | Found in round 2 |\n" +
			"| `M2-2` | Follow-up | Bug | Open | Follow-up from round 2 |\n\n" +
			"## Dropped Findings\n\n" +
			"| ID | Status | Reason |\n" +
			"| --- | --- | --- |\n" +
			"| `DD-1` | - | Out of Bar (hyphen) |\n" +
			"| `DD-2` | -- | Out of Bar (double hyphen) |\n" +
			"| `DD-3` | \u2014 | Out of Bar (em dash) |\n" +
			"| `DD-4` | \u2013 | Out of Bar (en dash) |\n" +
			"| `DD-5` | \u2014 | \u2014 |\n"
		multiRes := writeAndListFindingsWithCounts(t, ctx, repo, findingsPath, home, "all", "multi-table", multiDoc, findingsCountExpectation{
			total:        8,
			open:         1,
			closed:       1,
			openFollowup: 1,
			dropped:      5,
		})
		wantIDs := []string{"M1-1", "M2-1", "M2-2", "DD-1", "DD-2", "DD-3", "DD-4", "DD-5"}
		gotIDs := make([]string, len(multiRes.Items))
		for i, it := range multiRes.Items {
			gotIDs[i] = it.ID
		}
		if !reflect.DeepEqual(gotIDs, wantIDs) {
			t.Fatalf("multi-table IDs = %v, want %v", gotIDs, wantIDs)
		}
		if !reflect.DeepEqual(multiRes.MissingDropReasons, []string{"DD-5"}) {
			t.Fatalf("MissingDropReasons = %v, want [DD-5]", multiRes.MissingDropReasons)
		}
	})
}

type findingsCountExpectation struct {
	total        int
	open         int
	closed       int
	openFollowup int
	dropped      int
}

func writeAndListFindingsWithCounts(
	t *testing.T,
	ctx context.Context,
	repo, findingsPath, home, statusFilter, label, doc string,
	want findingsCountExpectation,
) *FindingsListResult {
	t.Helper()
	if err := os.WriteFile(findingsPath, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := ListFindings(ctx, repo, ListOptions{StatusFilter: statusFilter, HomeDir: home})
	if err != nil {
		t.Fatalf("ListFindings %s: %v", label, err)
	}
	if res.TotalCount != want.total || res.OpenCount != want.open || res.ClosedCount != want.closed ||
		res.OpenFollowupCount != want.openFollowup || res.DroppedCount != want.dropped {
		t.Fatalf("unexpected %s counts: %+v", label, res)
	}
	return res
}

func TestListFindingsFollowupCheckinBoundary(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	stdRepo := filepath.Join(tmp, "std_repo")
	lightRepo := filepath.Join(tmp, "light_repo")
	for _, dir := range []string{home, stdRepo, lightRepo} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Standard profile: max_followups_before_checkin = 2.
	if _, err := installer.InitRepo(ctx, stdRepo, installer.InitOptions{
		Profile:      strPtr("standard"),
		ScaffoldDocs: false,
	}); err != nil {
		t.Fatal(err)
	}
	stdPath := filepath.Join(stdRepo, "docs", "findings.md")
	if err := os.MkdirAll(filepath.Dir(stdPath), 0o755); err != nil {
		t.Fatal(err)
	}

	// Exactly at max (2 <= 2): FollowupCheckinRequired == false.
	atMaxDoc := "# Findings\n\n## Active Branch Steps & Kept Findings\n\n" +
		"| ID | Triage | Bar | Status | Summary |\n" +
		"| --- | --- | --- | --- | --- |\n" +
		"| `FU-1` | Follow-up | Bug | Open | First |\n" +
		"| `FU-2` | Follow-up | Bug | In progress | Second |\n" +
		"| `FU-3` | Follow-up | Bug | Closed | Already closed |\n"
	if err := os.WriteFile(stdPath, []byte(atMaxDoc), 0o644); err != nil {
		t.Fatal(err)
	}
	resAtMax, err := ListFindings(ctx, stdRepo, ListOptions{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if resAtMax.OpenFollowupCount != 2 || resAtMax.MaxFollowupsBeforeCheckin != 2 || resAtMax.FollowupCheckinRequired {
		t.Fatalf("at max boundary: got open_followup=%d max=%d required=%v",
			resAtMax.OpenFollowupCount, resAtMax.MaxFollowupsBeforeCheckin, resAtMax.FollowupCheckinRequired)
	}

	// Above max (3 > 2): FollowupCheckinRequired == true (even when StatusFilter filters them out of Items).
	aboveMaxDoc := atMaxDoc + "| `FU-4` | Follow-up | Bug | Open | Third triggers checkin |\n"
	if err := os.WriteFile(stdPath, []byte(aboveMaxDoc), 0o644); err != nil {
		t.Fatal(err)
	}
	resAbove, err := ListFindings(ctx, stdRepo, ListOptions{StatusFilter: "closed", HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if resAbove.OpenFollowupCount != 3 || !resAbove.FollowupCheckinRequired {
		t.Fatalf("above max boundary: got open_followup=%d required=%v",
			resAbove.OpenFollowupCount, resAbove.FollowupCheckinRequired)
	}
	if len(resAbove.Items) != 1 || resAbove.Items[0].ID != "FU-3" {
		t.Fatalf("closed filter items mismatch: %+v", resAbove.Items)
	}

	// Light profile: max_followups_before_checkin == 0 disables checkin threshold even with 3 open follow-ups.
	if _, err := installer.InitRepo(ctx, lightRepo, installer.InitOptions{
		Profile:      strPtr("light"),
		ScaffoldDocs: false,
	}); err != nil {
		t.Fatal(err)
	}
	lightPath := filepath.Join(lightRepo, "docs", "findings.md")
	if err := os.MkdirAll(filepath.Dir(lightPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lightPath, []byte(aboveMaxDoc), 0o644); err != nil {
		t.Fatal(err)
	}
	resZeroMax, err := ListFindings(ctx, lightRepo, ListOptions{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	if resZeroMax.OpenFollowupCount != 3 || resZeroMax.MaxFollowupsBeforeCheckin != 0 || resZeroMax.FollowupCheckinRequired {
		t.Fatalf("max==0 boundary: got open_followup=%d max=%d required=%v",
			resZeroMax.OpenFollowupCount, resZeroMax.MaxFollowupsBeforeCheckin, resZeroMax.FollowupCheckinRequired)
	}
}

func TestListFindingsDirModeDisabledMissingAndConfigMatrixModes(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	tmp, home := newTempHome(t)

	// 1. Per-branch directory mode: reads active branch slug file (both Kept & Dropped sections) and handles missing branch file cleanly.
	dirRepo := newFindingsTestRepo(t, ctx, tmp, "dir_repo", installer.InitOptions{
		DocsFindings: strPtr("docs/findings"),
		Timezone:     strPtr("UTC"),
		ClockFormat:  strPtr("24h"),
		ScaffoldDocs: true,
	})
	initGitRepo(t, dirRepo, "feat/billing/list_v1")

	if _, err := RecordFinding(ctx, dirRepo, RecordOptions{
		FindingID: "PB-1",
		Status:    "Open",
		Summary:   "Active per-branch bug",
		HomeDir:   home,
		Now:       &fixedNow,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := DropFinding(ctx, dirRepo, DropOptions{
		FindingID: "PB-2",
		Reason:    "Covered by existing guard",
		HomeDir:   home,
		Now:       &fixedNow,
	}); err != nil {
		t.Fatal(err)
	}

	dirRes, err := ListFindings(ctx, dirRepo, ListOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("ListFindings dir-mode: %v", err)
	}
	if dirRes.StorageMode != "per_branch_dir" || !dirRes.Exists || dirRes.File != "docs/findings/feat-billing-list_v1.md" || dirRes.Branch != "feat/billing/list_v1" {
		t.Fatalf("unexpected dirRes metadata: %+v", dirRes)
	}
	if dirRes.TotalCount != 2 || dirRes.OpenCount != 1 || dirRes.DroppedCount != 1 || len(dirRes.MissingDropReasons) != 0 {
		t.Fatalf("unexpected dirRes counts: %+v", dirRes)
	}

	// Explicit --branch pointing to an uncreated per-branch file returns Exists=false, empty list, nil error.
	missingDirRes, err := ListFindings(ctx, dirRepo, ListOptions{
		Branch:  strPtr("chore/no-file-yet"),
		HomeDir: home,
	})
	if err != nil {
		t.Fatalf("ListFindings missing dir-mode branch: %v", err)
	}
	if missingDirRes.StorageMode != "per_branch_dir" || missingDirRes.Exists || missingDirRes.File != "docs/findings/chore-no-file-yet.md" || len(missingDirRes.Items) != 0 {
		t.Fatalf("unexpected missingDirRes: %+v", missingDirRes)
	}

	// 2. Light profile with empty docs.findings = "" returns StorageMode="disabled" cleanly.
	disabledRepo := filepath.Join(tmp, "disabled_repo")
	if err := os.MkdirAll(disabledRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := installer.InitRepo(ctx, disabledRepo, installer.InitOptions{
		Profile:      strPtr("light"),
		DocsFindings: strPtr(""),
		ScaffoldDocs: false,
	}); err != nil {
		t.Fatal(err)
	}
	disRes, err := ListFindings(ctx, disabledRepo, ListOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("ListFindings disabled: %v", err)
	}
	if disRes.Mode != config.ModeProject || disRes.StorageMode != "disabled" || disRes.Exists || disRes.FollowupCheckinRequired || len(disRes.Items) != 0 || disRes.Items == nil {
		t.Fatalf("unexpected disRes: %+v", disRes)
	}

	// 3. Missing single-file ledger returns Exists=false, empty list, nil error.
	missingSingleRepo := filepath.Join(tmp, "missing_single_repo")
	if err := os.MkdirAll(missingSingleRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := installer.InitRepo(ctx, missingSingleRepo, installer.InitOptions{
		ScaffoldDocs: false,
	}); err != nil {
		t.Fatal(err)
	}
	missRes, err := ListFindings(ctx, missingSingleRepo, ListOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("ListFindings missing single-file: %v", err)
	}
	if missRes.Mode != config.ModeProject || missRes.StorageMode != "single_file" || missRes.Exists || missRes.File != "docs/findings.md" || len(missRes.Items) != 0 {
		t.Fatalf("unexpected missRes: %+v", missRes)
	}

	// 4. Global Mode (chat): returns empty list and never touches repo.
	globalRepo := filepath.Join(tmp, "global_repo")
	if err := os.MkdirAll(globalRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	chatRes, err := ListFindings(ctx, globalRepo, ListOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("ListFindings global chat: %v", err)
	}
	if chatRes.Mode != config.ModeGlobal || chatRes.StateMode != "chat" || chatRes.StorageMode != "chat" || chatRes.Exists || len(chatRes.Items) != 0 {
		t.Fatalf("unexpected chatRes: %+v", chatRes)
	}
	if entries, _ := os.ReadDir(globalRepo); len(entries) != 0 {
		t.Fatalf("global chat touched repo: %v", entries)
	}

	// 5. Global Mode (external): missing file => Exists=false; existing external file => parsed cleanly; repo untouched.
	extHome := filepath.Join(tmp, "ext_home")
	if err := os.MkdirAll(extHome, 0o755); err != nil {
		t.Fatal(err)
	}
	writeUserConfigForTest(t, extHome, func(o *config.UserConfigInitOptions) {
		o.StateMode = "external"
		o.Timezone = "UTC"
		o.ClockFormat = "24h"
	})
	extEmpty, err := ListFindings(ctx, globalRepo, ListOptions{HomeDir: extHome})
	if err != nil {
		t.Fatalf("ListFindings external missing: %v", err)
	}
	if extEmpty.Mode != config.ModeGlobal || extEmpty.StateMode != "external" || extEmpty.StorageMode != "single_file" || extEmpty.Exists || len(extEmpty.Items) != 0 {
		t.Fatalf("unexpected extEmpty: %+v", extEmpty)
	}

	if _, err := RecordFinding(ctx, globalRepo, RecordOptions{
		FindingID: "EXT-1",
		Status:    "Open",
		Summary:   "External open item",
		Branch:    strPtr("feat/ext"),
		HomeDir:   extHome,
		Now:       &fixedNow,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := DropFinding(ctx, globalRepo, DropOptions{
		FindingID: "EXT-2",
		Reason:    "External drop reason",
		Branch:    strPtr("feat/ext"),
		HomeDir:   extHome,
		Now:       &fixedNow,
	}); err != nil {
		t.Fatal(err)
	}
	extPop, err := ListFindings(ctx, globalRepo, ListOptions{HomeDir: extHome})
	if err != nil {
		t.Fatalf("ListFindings external populated: %v", err)
	}
	if !extPop.Exists || extPop.TotalCount != 2 || extPop.OpenCount != 1 || extPop.DroppedCount != 1 {
		t.Fatalf("unexpected extPop: %+v", extPop)
	}
	if entries, _ := os.ReadDir(globalRepo); len(entries) != 0 {
		t.Fatalf("global external touched repo: %v", entries)
	}

	// 6. Excluded mode: returns excluded metadata, empty items, FollowupCheckinRequired=false, never touches repo.
	exclHome := filepath.Join(tmp, "excl_home")
	if err := os.MkdirAll(exclHome, 0o755); err != nil {
		t.Fatal(err)
	}
	writeUserConfigForTest(t, exclHome, func(o *config.UserConfigInitOptions) {
		o.ExcludePaths = []string{globalRepo}
	})
	exclRes, err := ListFindings(ctx, globalRepo, ListOptions{HomeDir: exclHome})
	if err != nil {
		t.Fatalf("ListFindings excluded: %v", err)
	}
	if exclRes.Mode != config.ModeExcluded || exclRes.StateMode != "excluded" || exclRes.StorageMode != "excluded" || exclRes.Exists || exclRes.FollowupCheckinRequired || len(exclRes.Items) != 0 {
		t.Fatalf("unexpected exclRes: %+v", exclRes)
	}
	if entries, _ := os.ReadDir(globalRepo); len(entries) != 0 {
		t.Fatalf("excluded mode touched repo: %v", entries)
	}
}

func TestListFindingsSymlinkAndJunctionRefusal(t *testing.T) {
	ctx := context.Background()
	tmp, home := newTempHome(t)

	// 1. Simulated junction refusal works on all OSes (including Windows without admin).
	juncRepo := newFindingsTestRepo(t, ctx, tmp, "junc_list_repo", installer.InitOptions{ScaffoldDocs: true})
	var err error
	withSimulatedJunction(t, filepath.Join(juncRepo, "docs", "findings.md"), func() {
		_, err = ListFindings(ctx, juncRepo, ListOptions{HomeDir: home})
	})
	var ce *config.ConfigError
	if !errors.As(err, &ce) || !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("expected ConfigError(ErrSymlinkOrJunction) for junction, got %v", err)
	}

	// 2. Unix symlinked docs/findings.md (both existing target and dangling target) refused in Project Mode.
	symRepo := newFindingsTestRepo(t, ctx, tmp, "sym_list_repo", installer.InitOptions{ScaffoldDocs: true})
	outside := filepath.Join(tmp, "outside_list_findings.md")
	findingsFile := replaceFindingsWithSymlink(
		t,
		symRepo,
		outside,
		"# Outside\n\n## Kept Findings\n\n| ID | Status | Summary |\n| --- | --- | --- |\n| `X1` | Open | Secret |\n",
	)

	_, err = ListFindings(ctx, symRepo, ListOptions{HomeDir: home})
	if !errors.As(err, &ce) || !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("expected ConfigError(ErrSymlinkOrJunction) for symlinked findings.md, got %v", err)
	}

	// Dangling symlink must also be refused rather than silently treated as Exists=false.
	if err := os.Remove(findingsFile); err != nil {
		t.Fatal(err)
	}
	createSymlinkOrSkip(t, filepath.Join(tmp, "does_not_exist.md"), findingsFile)
	_, err = ListFindings(ctx, symRepo, ListOptions{HomeDir: home})
	if !errors.As(err, &ce) || !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("expected ConfigError(ErrSymlinkOrJunction) for dangling symlink, got %v", err)
	}

	// 3. Global external mode refuses symlinked ancestor directory (`stewardkit`) and symlinked leaf `findings.md`.
	extRepo, _, symHomeAncestor := setupSymlinkedExternalStateAncestor(t, tmp, "ext_sym_repo", "outside_ext_dir", "sym_ext_ancestor_home")

	var fe *FindingsError
	_, err = ListFindings(ctx, extRepo, ListOptions{HomeDir: symHomeAncestor})
	if !errors.As(err, &fe) || !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("expected FindingsError(ErrSymlinkOrJunction) for symlinked external ancestor, got %v", err)
	}

	symHomeLeaf, _ := newExternalStateHome(t, tmp, "sym_ext_leaf_home")
	extDir, err := config.ExternalStateDir(extRepo, config.ResolveOptions{HomeDir: symHomeLeaf})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(extDir, 0o755); err != nil {
		t.Fatal(err)
	}
	createSymlinkOrSkip(t, outside, filepath.Join(extDir, "findings.md"))
	_, err = ListFindings(ctx, extRepo, ListOptions{HomeDir: symHomeLeaf})
	if !errors.As(err, &fe) || !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("expected FindingsError(ErrSymlinkOrJunction) for symlinked external findings.md, got %v", err)
	}
}

func TestListFindingsStatusTaxonomy(t *testing.T) {
	ctx := context.Background()
	tmp, home := newTempHome(t)
	repo := newFindingsTestRepo(t, ctx, tmp, "status_taxonomy_repo", installer.InitOptions{ScaffoldDocs: true})

	ledgerAllClosed := `# Findings & Sweep Log

## Current Branch Overview

| Branch | Started | Status | Next Gate |
| --- | --- | --- | --- |
| ` + "`feat/status-taxonomy`" + ` | — | Ready | Merge |

## Active Branch Steps & Kept Findings

| ID | Triage | Bar | Status | Summary |
| --- | --- | --- | --- | --- |
| ` + "`F-FIXED`" + ` | Keep | Bug | Fixed | Fixed in Round 1 |
| ` + "`F-FIXED-R2`" + ` | Keep | Bug | Fixed (Round 2) | Fixed in Round 2 with pinning test |
| ` + "`F-VERIFIED`" + ` | Keep | Bug | Verified | Verified clean in Round 2 |
| ` + "`F-VERIFIED-BT`" + ` | Follow-up | Bug | ` + "`Verified (Round 3)`" + ` | Follow-up verified closed |
| ` + "`F-CLOSED`" + ` | Keep | Bug | Closed | Closed item |
| ` + "`F-RESOLVED`" + ` | Keep | Bug | Resolved | Resolved item |
| ` + "`F-DONE`" + ` | Keep | Bug | Done | Done item |
| ` + "`F-DROPPED`" + ` | Dropped | — | Dropped | Out-of-bar — Dropped: non-blocking polish |
`
	findingsPath := filepath.Join(repo, "docs", "findings.md")
	if err := os.WriteFile(findingsPath, []byte(ledgerAllClosed), 0o644); err != nil {
		t.Fatalf("write findings.md: %v", err)
	}

	resAll, err := ListFindings(ctx, repo, ListOptions{StatusFilter: "all", HomeDir: home})
	if err != nil {
		t.Fatalf("ListFindings(all): %v", err)
	}
	if resAll.TotalCount != 8 || resAll.OpenCount != 0 || resAll.ClosedCount != 7 || resAll.DroppedCount != 1 || resAll.OpenFollowupCount != 0 {
		t.Fatalf("unexpected counts for all-closed/dropped ledger: total=%d open=%d closed=%d dropped=%d followup=%d",
			resAll.TotalCount, resAll.OpenCount, resAll.ClosedCount, resAll.DroppedCount, resAll.OpenFollowupCount)
	}

	resOpenOnly, err := ListFindings(ctx, repo, ListOptions{StatusFilter: "open", HomeDir: home})
	if err != nil {
		t.Fatalf("ListFindings(open): %v", err)
	}
	if len(resOpenOnly.Items) != 0 {
		t.Fatalf("expected 0 open items, got %+v", resOpenOnly.Items)
	}

	// Now add an explicit Open row and verify Open vs Fixed/Verified/Closed/Resolved/Done/Dropped taxonomy.
	ledgerWithOpen := ledgerAllClosed + "| `F-OPEN` | Keep | Bug | Open | Still open |\n"
	if err := os.WriteFile(findingsPath, []byte(ledgerWithOpen), 0o644); err != nil {
		t.Fatalf("write findings.md with open: %v", err)
	}

	resMixed, err := ListFindings(ctx, repo, ListOptions{StatusFilter: "all", HomeDir: home})
	if err != nil {
		t.Fatalf("ListFindings(mixed): %v", err)
	}
	if resMixed.TotalCount != 9 || resMixed.OpenCount != 1 || resMixed.ClosedCount != 7 || resMixed.DroppedCount != 1 {
		t.Fatalf("unexpected mixed counts: total=%d open=%d closed=%d dropped=%d",
			resMixed.TotalCount, resMixed.OpenCount, resMixed.ClosedCount, resMixed.DroppedCount)
	}

	gotCat := make(map[string]string, len(resMixed.Items))
	for _, it := range resMixed.Items {
		gotCat[it.ID] = it.Category
	}
	wantCat := map[string]string{
		"F-OPEN":        "open",
		"F-FIXED":       "closed",
		"F-FIXED-R2":    "closed",
		"F-VERIFIED":    "closed",
		"F-VERIFIED-BT": "closed",
		"F-CLOSED":      "closed",
		"F-RESOLVED":    "closed",
		"F-DONE":        "closed",
		"F-DROPPED":     "dropped",
	}
	if !reflect.DeepEqual(gotCat, wantCat) {
		t.Fatalf("category taxonomy mismatch:\ngot:  %v\nwant: %v", gotCat, wantCat)
	}
}

func TestCompleteBranchUpsertAndClearActive(t *testing.T) {
	ctx := context.Background()
	tmp, home := newTempHome(t)
	t1 := time.Date(2026, 12, 18, 17, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 18, 18, 30, 0, 0, time.UTC)
	t3 := time.Date(2026, 12, 18, 19, 45, 0, 0, time.UTC)

	t.Run("upsert_existing_unmerged_row_in_place_across_markers", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			initialMerge string
		}{
			{"em_dash", "\u2014"},
			{"hyphen", "-"},
			{"tbd_upper", "TBD"},
			{"tbd_lower_code", "`tbd`"},
			{"empty", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				repo := newFindingsTestRepo(t, ctx, tmp, "upsert_"+tc.name, installer.InitOptions{ScaffoldDocs: true})
				findingsPath := filepath.Join(repo, "docs", "findings.md")
				initialDoc := fmt.Sprintf(`# Findings & Sweep Log

## Current Branch Overview

| Branch | Started | Status | Next Gate |
| --- | --- | --- | --- |
| `+"`feat/upsert-me`"+` | Dec 18, 2026, 10:00 CST | In progress | Sweep |

## Active Branch Steps & Kept Findings

| ID | Triage | Bar | Status | Summary |
| --- | --- | --- | --- | --- |
| `+"`F-1`"+` | Keep | Bug | Fixed | Fixed bug |

## Completed Branches

| Branch | Started | Completed | Merge Commit | Summary |
| --- | --- | --- | --- | --- |
| `+"`feat/other-new`"+` | Dec 18, 2026, 09:00 CST | Dec 18, 2026, 09:30 CST | `+"`aaaaaaa`"+` | Newer unrelated branch |
| `+"`feat/upsert-me`"+` | Dec 18, 2026, 10:00 CST | Dec 18, 2026, 11:00 CST | %s | Pre-merge stamp |
| `+"`feat/older`"+` | Dec 17, 2026, 08:00 CST | Dec 17, 2026, 09:00 CST | `+"`bbbbbbb`"+` | Older branch |
`, tc.initialMerge)
				if err := os.WriteFile(findingsPath, []byte(initialDoc), 0o644); err != nil {
					t.Fatalf("write findings.md: %v", err)
				}

				res, err := CompleteBranch(ctx, repo, CompleteOptions{
					Branch:      strPtr("feat/upsert-me"),
					MergeCommit: "c0ffee1",
					Summary:     "Merged cleanly via PR #300",
					HomeDir:     home,
					Now:         &t2,
				})
				if err != nil {
					t.Fatalf("CompleteBranch upsert: %v", err)
				}
				if !res.Written || !res.UpdatedExisting {
					t.Fatalf("expected Written=true UpdatedExisting=true, got %+v", res)
				}

				after := readFileText(t, findingsPath)
				// Exactly ONE row for feat/upsert-me in Completed Branches (no duplicate).
				compIdx := strings.Index(after, "## Completed Branches")
				if compIdx < 0 {
					t.Fatalf("missing Completed Branches:\n%s", after)
				}
				compSection := after[compIdx:]
				if count := strings.Count(compSection, "`feat/upsert-me`"); count != 1 {
					t.Fatalf("expected exactly 1 Completed Branches row for feat/upsert-me, got %d:\n%s", count, compSection)
				}
				if !strings.Contains(compSection, "`c0ffee1`") || !strings.Contains(compSection, "Merged cleanly via PR #300") {
					t.Fatalf("expected updated merge commit and summary:\n%s", compSection)
				}
				if !strings.Contains(compSection, "Dec 18, 2026, 10:00 CST") {
					t.Fatalf("expected original Started timestamp preserved:\n%s", compSection)
				}
				// Ordering preserved in-place (feat/other-new stays above feat/upsert-me, feat/older below).
				iOther := strings.Index(compSection, "`feat/other-new`")
				iUpsert := strings.Index(compSection, "`feat/upsert-me`")
				iOlder := strings.Index(compSection, "`feat/older`")
				if !(iOther >= 0 && iOther < iUpsert && iUpsert < iOlder) {
					t.Fatalf("expected in-place update order other < upsert < older, got %d/%d/%d:\n%s", iOther, iUpsert, iOlder, compSection)
				}

				// Completing the same branch AGAIN now that it has a real merge commit prepends a new row.
				res2, err := CompleteBranch(ctx, repo, CompleteOptions{
					Branch:      strPtr("feat/upsert-me"),
					MergeCommit: "deadbeef",
					Summary:     "Second cycle on reused branch",
					HomeDir:     home,
					Now:         &t3,
				})
				if err != nil {
					t.Fatalf("CompleteBranch after merged: %v", err)
				}
				if res2.UpdatedExisting {
					t.Fatalf("expected UpdatedExisting=false when prior row already has a real merge commit, got %+v", res2)
				}
				after2 := readFileText(t, findingsPath)
				compSection2 := after2[strings.Index(after2, "## Completed Branches"):]
				if count := strings.Count(compSection2, "`feat/upsert-me`"); count != 2 {
					t.Fatalf("expected 2 rows after reusing merged branch name, got %d:\n%s", count, compSection2)
				}
			})
		}
	})

	t.Run("clear_active_clears_non_dropped_and_preserves_dropped_single_file", func(t *testing.T) {
		repo := newFindingsTestRepo(t, ctx, tmp, "clear_active_sf", installer.InitOptions{ScaffoldDocs: true})
		findingsPath := filepath.Join(repo, "docs", "findings.md")
		doc := `# Findings & Sweep Log

## Current Branch Overview

| Branch | Started | Status | Next Gate |
| --- | --- | --- | --- |
| ` + "`feat/rollover`" + ` | Dec 18, 2026, 11:00 CST | In progress | Merge |

## Active Branch Steps & Kept Findings

- **Step 1:** Completed sweep.

| ID | Triage | Bar | Status | Summary |
| --- | --- | --- | --- | --- |
| ` + "`R1-1`" + ` | Keep | Bug | Fixed | Fixed in Round 1 |
| ` + "`R1-2`" + ` | Keep | Bug | Verified | Verified in Round 2 |
| ` + "`R1-3`" + ` | Keep | Bug | Closed | Closed item |
| ` + "`R1-4`" + ` | Keep | Bug | Resolved | Resolved item |
| ` + "`R1-5`" + ` | Keep | Bug | Open | Superseded open row |
| ` + "`R1-6`" + ` | Follow-up | Bug | Open | Superseded follow-up row |
| ` + "`D-IN-ACTIVE`" + ` | Dropped | — | Dropped | Keep this drop — Dropped: intentional design choice (Dec 18) |

## Dropped Findings

| ID | Status | Reason |
| --- | --- | --- |
| ` + "`D-SECTION`" + ` | Dropped | Out-of-bar cosmetic nit (Dec 18) |

## Completed Branches

| Branch | Started | Completed | Merge Commit | Summary |
| --- | --- | --- | --- | --- |
| ` + "`feat/rollover`" + ` | Dec 18, 2026, 11:00 CST | Dec 18, 2026, 12:00 CST | — | Pre-merge stamp |
`
		if err := os.WriteFile(findingsPath, []byte(doc), 0o644); err != nil {
			t.Fatalf("write findings.md: %v", err)
		}

		// Dry-run must not mutate the file on disk.
		dryRes, err := CompleteBranch(ctx, repo, CompleteOptions{
			Branch:      strPtr("feat/rollover"),
			MergeCommit: "abc1234",
			Summary:     "Rolled over cleanly",
			ClearActive: true,
			Force:       true,
			DryRun:      true,
			HomeDir:     home,
			Now:         &t2,
		})
		if err != nil || dryRes.Written {
			t.Fatalf("dry-run CompleteBranch(--clear-active): err=%v res=%+v", err, dryRes)
		}
		if got := readFileText(t, findingsPath); got != doc {
			t.Fatalf("dry-run modified findings.md on disk")
		}

		// Real rollover with ClearActive=true.
		res, err := CompleteBranch(ctx, repo, CompleteOptions{
			Branch:      strPtr("feat/rollover"),
			MergeCommit: "abc1234",
			Summary:     "Rolled over cleanly",
			ClearActive: true,
			Force:       true,
			HomeDir:     home,
			Now:         &t2,
		})
		if err != nil || !res.Written || !res.UpdatedExisting {
			t.Fatalf("CompleteBranch(--clear-active): err=%v res=%+v", err, res)
		}
		if !strings.Contains(res.Detail, "cleared 6 active row(s)") {
			t.Fatalf("expected detail to report 6 cleared rows, got %q", res.Detail)
		}

		after := readFileText(t, findingsPath)
		for _, clearedID := range []string{"`R1-1`", "`R1-2`", "`R1-3`", "`R1-4`", "`R1-5`", "`R1-6`"} {
			if strings.Contains(after, clearedID) {
				t.Fatalf("expected non-dropped active row %s to be cleared:\n%s", clearedID, after)
			}
		}
		// Dropped rows and their reasons MUST be preserved verbatim.
		if !strings.Contains(after, "`D-IN-ACTIVE`") || !strings.Contains(after, "intentional design choice") {
			t.Fatalf("expected Dropped row in active table preserved:\n%s", after)
		}
		if !strings.Contains(after, "`D-SECTION`") || !strings.Contains(after, "Out-of-bar cosmetic nit") {
			t.Fatalf("expected Dropped Findings section preserved:\n%s", after)
		}

		listed, err := ListFindings(ctx, repo, ListOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ListFindings after clear-active: %v", err)
		}
		if listed.TotalCount != 2 || listed.OpenCount != 0 || listed.ClosedCount != 0 || listed.DroppedCount != 2 {
			t.Fatalf("unexpected counts after clear-active: %+v", listed)
		}
	})

	t.Run("clear_active_all_non_dropped_inserts_placeholder_and_allows_next_record", func(t *testing.T) {
		repo := newFindingsTestRepo(t, ctx, tmp, "clear_active_empty", installer.InitOptions{ScaffoldDocs: true})
		if _, err := RecordFinding(ctx, repo, RecordOptions{
			FindingID: "B-1",
			Status:    "Fixed",
			Summary:   "Fixed item",
			Branch:    strPtr("feat/clean-roll"),
			HomeDir:   home,
			Now:       &t1,
		}); err != nil {
			t.Fatalf("RecordFinding B-1: %v", err)
		}
		if _, err := CompleteBranch(ctx, repo, CompleteOptions{
			Branch:      strPtr("feat/clean-roll"),
			MergeCommit: "1234567",
			Summary:     "Completed clean branch",
			ClearActive: true,
			HomeDir:     home,
			Now:         &t2,
		}); err != nil {
			t.Fatalf("CompleteBranch clean-roll: %v", err)
		}

		listed, err := ListFindings(ctx, repo, ListOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ListFindings after clean rollover: %v", err)
		}
		if listed.TotalCount != 0 || listed.OpenCount != 0 {
			t.Fatalf("expected 0 active rows after rollover, got %+v", listed)
		}

		// Subsequent RecordFinding on next branch cleanly replaces placeholder.
		if _, err := RecordFinding(ctx, repo, RecordOptions{
			FindingID: "NEXT-1",
			Status:    "Open",
			Summary:   "Fresh branch finding",
			Branch:    strPtr("feat/next"),
			HomeDir:   home,
			Now:       &t3,
		}); err != nil {
			t.Fatalf("RecordFinding NEXT-1: %v", err)
		}
		listed2, err := ListFindings(ctx, repo, ListOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ListFindings after NEXT-1: %v", err)
		}
		if listed2.TotalCount != 1 || listed2.OpenCount != 1 || listed2.Items[0].ID != "NEXT-1" {
			t.Fatalf("unexpected rows after NEXT-1: %+v", listed2)
		}
	})

	t.Run("clear_active_per_branch_dir_preserves_dropped", func(t *testing.T) {
		repo := newFindingsTestRepo(t, ctx, tmp, "clear_active_dir", installer.InitOptions{
			DocsFindings: strPtr("docs/findings"),
			ScaffoldDocs: false,
		})
		if _, err := RecordFinding(ctx, repo, RecordOptions{
			FindingID: "PB-1",
			Status:    "Fixed",
			Summary:   "Per-branch fixed finding",
			Branch:    strPtr("feat/pb"),
			HomeDir:   home,
			Now:       &t1,
		}); err != nil {
			t.Fatalf("RecordFinding PB-1: %v", err)
		}
		if _, err := DropFinding(ctx, repo, DropOptions{
			FindingID: "PB-D1",
			Reason:    "Out of bar",
			Branch:    strPtr("feat/pb"),
			HomeDir:   home,
			Now:       &t1,
		}); err != nil {
			t.Fatalf("DropFinding PB-D1: %v", err)
		}
		res, err := CompleteBranch(ctx, repo, CompleteOptions{
			Branch:      strPtr("feat/pb"),
			MergeCommit: "9999999",
			Summary:     "Done",
			ClearActive: true,
			HomeDir:     home,
			Now:         &t2,
		})
		if err != nil || !res.Written {
			t.Fatalf("CompleteBranch per-branch clear-active: err=%v res=%+v", err, res)
		}
		listed, err := ListFindings(ctx, repo, ListOptions{Branch: strPtr("feat/pb"), HomeDir: home})
		if err != nil {
			t.Fatalf("ListFindings per-branch: %v", err)
		}
		if listed.TotalCount != 1 || listed.DroppedCount != 1 || listed.Items[0].ID != "PB-D1" {
			t.Fatalf("expected only PB-D1 preserved in per-branch dir, got %+v", listed)
		}
	})
}

func TestFindingsJSONMarshalingNoEscapeAndNonNilSlices(t *testing.T) {
	tok := "ghp_" + strings.Repeat("F1nd5eCr", 4) + "ABCD"

	zeroList := FindingsListResult{}
	rawZero, err := json.Marshal(zeroList)
	if err != nil {
		t.Fatalf("json.Marshal(zero FindingsListResult): %v", err)
	}
	if !strings.Contains(string(rawZero), `"missing_drop_reasons":[]`) || !strings.Contains(string(rawZero), `"items":[]`) {
		t.Fatalf("expected non-nil empty arrays in FindingsListResult JSON, got: %s", string(rawZero))
	}

	popList := FindingsListResult{
		File:               "docs/<findings>&" + tok + ".md",
		Branch:             "feat/a<b&c>",
		MissingDropReasons: []string{"ID<1>&" + tok},
		Items: []FindingItem{{
			ID:       "F-1",
			Status:   "Fixed",
			Summary:  "a < b && c > d token=" + tok,
			Category: "closed",
		}},
	}
	rawPop, err := popList.MarshalJSON()
	if err != nil {
		t.Fatalf("popList.MarshalJSON(): %v", err)
	}
	sPop := string(rawPop)
	if strings.Contains(sPop, `\u003c`) || strings.Contains(sPop, `\u003e`) || strings.Contains(sPop, `\u0026`) {
		t.Fatalf("FindingsListResult.MarshalJSON HTML-escaped output: %s", sPop)
	}
	if strings.Contains(sPop, tok) {
		t.Fatalf("FindingsListResult.MarshalJSON leaked secret: %s", sPop)
	}

	actionRes := FindingsActionResult{
		Action:           "complete",
		Detail:           "a < b & token=" + tok,
		RenderedMarkdown: "| `a<b` | Fixed | " + tok + " |",
	}
	rawAction, err := actionRes.MarshalJSON()
	if err != nil {
		t.Fatalf("actionRes.MarshalJSON(): %v", err)
	}
	sAction := string(rawAction)
	if strings.Contains(sAction, `\u003c`) || strings.Contains(sAction, `\u0026`) {
		t.Fatalf("FindingsActionResult.MarshalJSON HTML-escaped output: %s", sAction)
	}
	if strings.Contains(sAction, tok) {
		t.Fatalf("FindingsActionResult.MarshalJSON leaked secret: %s", sAction)
	}

	// Nil-receiver RedactedCopy safety, item redaction, and non-mutation.
	var nilAction *FindingsActionResult
	if rc := nilAction.RedactedCopy(); rc != (FindingsActionResult{}) {
		t.Fatalf("(*FindingsActionResult)(nil).RedactedCopy() = %+v, want zero value", rc)
	}
	var nilList *FindingsListResult
	nilListCopy := nilList.RedactedCopy()
	if nilListCopy.MissingDropReasons == nil || nilListCopy.Items == nil {
		t.Fatalf("(*FindingsListResult)(nil).RedactedCopy() returned nil slice: %+v", nilListCopy)
	}

	origMissing := popList.MissingDropReasons[0]
	origSummary := popList.Items[0].Summary
	popCopy := popList.RedactedCopy()
	if strings.Contains(popCopy.File, tok) || strings.Contains(popCopy.MissingDropReasons[0], tok) || strings.Contains(popCopy.Items[0].Summary, tok) {
		t.Fatalf("FindingsListResult.RedactedCopy() leaked secret: %+v", popCopy)
	}
	if popList.MissingDropReasons[0] != origMissing || popList.Items[0].Summary != origSummary {
		t.Fatalf("FindingsListResult.RedactedCopy() mutated receiver")
	}
}

func TestClearActiveBranchRowsLinearTimeManyTables(t *testing.T) {
	const numTables = 2400

	lines := make([]string, 0, numTables*7+32)
	lines = append(lines,
		"# Findings",
		"",
		"## Active Branch",
		"",
	)

	expectedCleared := 0
	expectedKeptDropped := 0
	expectedPlaceholders := 0

	for i := 0; i < numTables; i++ {
		lines = append(lines,
			fmt.Sprintf("### Round %d", i+1),
			"",
			"| ID | Status | Summary |",
			"| --- | --- | --- |",
		)
		switch i % 3 {
		case 0:
			// Mixed: 1 Fixed (cleared) + 1 Dropped (preserved verbatim).
			lines = append(lines,
				fmt.Sprintf("| `F-%04d` | Fixed | Fixed issue %d |", i, i),
				fmt.Sprintf("| `D-%04d` | Dropped | Out-of-bar reason %d |", i, i),
			)
			expectedCleared++
			expectedKeptDropped++
		case 1:
			// All-cleared: 1 Open + 1 Fixed -> replaced with placeholder row.
			lines = append(lines,
				fmt.Sprintf("| `O-%04d` | Open | Open issue %d |", i, i),
				fmt.Sprintf("| `C-%04d` | Fixed | Closed issue %d |", i, i),
			)
			expectedCleared += 2
			expectedPlaceholders++
		case 2:
			// Unmodified: Dropped-only table must stay untouched.
			lines = append(lines,
				fmt.Sprintf("| `U-%04d` | Dropped | Untouched dropped reason %d |", i, i),
			)
			expectedKeptDropped++
		}
		lines = append(lines, "")
	}

	tailLines := []string{
		"## Dropped Findings",
		"",
		"| ID | Status | Reason |",
		"| --- | --- | --- |",
		"| `SEC-DROP` | Dropped | Dedicated dropped section preserved |",
		"",
		"## Completed Branches",
		"",
		"| Branch | Started | Completed | Merge Commit | Summary |",
		"| --- | --- | --- | --- | --- |",
		"| `feat/old` | Jan 1, 2026 | Jan 2, 2026 | `abc1234` | Completed branch untouched |",
	}
	lines = append(lines, tailLines...)

	start := time.Now()
	out, cleared := clearActiveBranchRows(lines)
	elapsed := time.Since(start)

	if cleared != expectedCleared {
		t.Fatalf("clearActiveBranchRows cleared = %d, want %d", cleared, expectedCleared)
	}
	if elapsed > testutil.LinearBudget(2*time.Second) {
		t.Fatalf("clearActiveBranchRows on %d tables took %v (expected linear-time <= %v)", numTables, elapsed, testutil.LinearBudget(2*time.Second))
	}

	rendered := strings.Join(out, "\n")

	// Verify tail sections are completely untouched.
	wantTail := strings.Join(tailLines, "\n")
	if !strings.HasSuffix(rendered, wantTail) {
		t.Fatalf("tail sections (Dropped Findings / Completed Branches) were altered")
	}

	// Verify exact counts and exact content across all 2,400 tables under Active Branch.
	activePart, _, found := strings.Cut(rendered, "## Dropped Findings")
	if !found {
		t.Fatalf("missing ## Dropped Findings boundary in output")
	}
	if strings.Contains(activePart, "| Fixed |") || strings.Contains(activePart, "| Open |") {
		t.Fatalf("found uncleared Fixed/Open row remaining in ## Active Branch")
	}
	if gotPlaceholders := strings.Count(activePart, "| \u2014 | \u2014 | None yet |"); gotPlaceholders != expectedPlaceholders {
		t.Fatalf("placeholder rows = %d, want %d", gotPlaceholders, expectedPlaceholders)
	}
	if gotDropped := strings.Count(activePart, "| Dropped |"); gotDropped != expectedKeptDropped {
		t.Fatalf("preserved Dropped rows = %d, want %d", gotDropped, expectedKeptDropped)
	}

	// Spot-check exact boundary rows (first, middle, last of each category).
	for _, wantRow := range []string{
		"| `D-0000` | Dropped | Out-of-bar reason 0 |",
		"| `U-0002` | Dropped | Untouched dropped reason 2 |",
		"| `D-1200` | Dropped | Out-of-bar reason 1200 |",
		"| `U-1202` | Dropped | Untouched dropped reason 1202 |",
		"| `D-2397` | Dropped | Out-of-bar reason 2397 |",
		"| `U-2399` | Dropped | Untouched dropped reason 2399 |",
	} {
		if !strings.Contains(activePart, wantRow) {
			t.Fatalf("expected preserved Dropped row %q not found in output", wantRow)
		}
	}

	t.Run("many_narrative_findings_sections_without_tables_linear_time", func(t *testing.T) {
		const numSections = 600
		secLines := make([]string, 0, numSections*5+32)
		secLines = append(secLines, "# Findings", "")
		for i := 1; i <= numSections; i++ {
			secLines = append(secLines,
				fmt.Sprintf("## Round %d Findings", i),
				"",
				fmt.Sprintf("Narrative summary for round %d without any Markdown table.", i),
				"",
			)
		}
		secLines = append(secLines,
			"## Final Findings",
			"",
			"| ID | Status | Summary |",
			"| --- | --- | --- |",
			"| `R-FIX` | Fixed | Cleared active finding |",
			"| `R-DROP` | Dropped | Preserved dropped finding |",
			"",
			"## Completed Branches",
			"",
			"| Branch | Started | Completed | Merge Commit | Summary |",
			"| --- | --- | --- | --- | --- |",
			"| `feat/prev` | Jan 1, 2026 | Jan 2, 2026 | `abc1234` | Preserved history |",
		)

		tStart := time.Now()
		gotOut, gotCleared := clearActiveBranchRows(secLines)
		tElapsed := time.Since(tStart)

		if gotCleared != 1 {
			t.Fatalf("clearActiveBranchRows cleared = %d, want 1", gotCleared)
		}
		if tElapsed > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("clearActiveBranchRows on %d narrative findings sections took %v (expected linear-time <= %v)", numSections, tElapsed, testutil.LinearBudget(2*time.Second))
		}
		joined := strings.Join(gotOut, "\n")
		for _, want := range []string{
			"## Round 1 Findings",
			"Narrative summary for round 1 without any Markdown table.",
			fmt.Sprintf("## Round %d Findings", numSections),
			fmt.Sprintf("Narrative summary for round %d without any Markdown table.", numSections),
			"| `R-DROP` | Dropped | Preserved dropped finding |",
			"| `feat/prev` | Jan 1, 2026 | Jan 2, 2026 | `abc1234` | Preserved history |",
		} {
			if !strings.Contains(joined, want) {
				t.Fatalf("expected %q to be preserved in output", want)
			}
		}
		if strings.Contains(joined, "| `R-FIX` |") {
			t.Fatalf("expected Fixed row R-FIX to be cleared")
		}
	})

	t.Run("setext_and_nested_headings_not_classified_as_sections", func(t *testing.T) {
		setextLines := []string{
			"# Findings",
			"",
			"## Active Branch",
			"",
			"| ID | Status | Summary |",
			"| --- | --- | --- |",
			"| `F-1` | Fixed | First active finding |",
			"",
			"##nospace",
			"---",
			"",
			"#nospace",
			"===",
			"",
			"- list item",
			"  ## Nested Findings",
			"",
			"> ## Quoted Findings",
			"",
			"| ID | Status | Summary |",
			"| --- | --- | --- |",
			"| `F-2` | Fixed | Still inside Active Branch |",
			"| `D-1` | Dropped | Preserved dropped reason |",
		}

		secs := findSections(setextLines)
		if len(secs) != 1 || secs[0].heading != "Active Branch" || secs[0].endIdx != len(setextLines) {
			t.Fatalf("expected single Active Branch section spanning full doc, got %+v", secs)
		}

		gotOut, gotCleared := clearActiveBranchRows(setextLines)
		if gotCleared != 2 {
			t.Fatalf("clearActiveBranchRows cleared = %d, want 2 (both F-1 and F-2)", gotCleared)
		}
		joined := strings.Join(gotOut, "\n")
		if strings.Contains(joined, "| `F-1` |") || strings.Contains(joined, "| `F-2` |") {
			t.Fatalf("expected both F-1 and F-2 to be cleared, got:\n%s", joined)
		}
		if !strings.Contains(joined, "| `D-1` | Dropped | Preserved dropped reason |") {
			t.Fatalf("expected D-1 to be preserved, got:\n%s", joined)
		}
	})
}

func runGitCmdForFindingsTest(t *testing.T, repo string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = repo
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func TestFindingsHygieneIntegrityAndNonConvergence(t *testing.T) {
	ctx := context.Background()
	tmp, home := newTempHome(t)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	t.Run("StructuralIntegrityAndMalformedRowContinuation", func(t *testing.T) {
		repo := newFindingsTestRepo(t, ctx, tmp, "hygiene_struct", installer.InitOptions{
			Profile:      strPtr("standard"),
			ScaffoldDocs: true,
		})
		initGitRepo(t, repo, "feat/hygiene")
		findingsPath := filepath.Join(repo, "docs", "findings.md")

		doc := "# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n" +
			"| Branch | Started | Status | Next Gate |\n" +
			"| --- | --- | --- | --- |\n" +
			"| `feat/hygiene` | Dec 20, 2026 | In progress | Sweep |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n" +
			"| ID | Triage | Bar | Status | Summary |\n" +
			"| --- | --- | --- | --- | --- |\n" +
			"| `R1-1` | Keep | Bug | Open | First open bug in `internal/app/foo.go:10` |\n" +
			"| `R1-2` | Keep | Bug | MissingClosingPipe\n" +
			"| `R1-3` | Keep | Bug | Too | Many | Cols |\n" +
			"| `r1-1` | Keep | Bug | Fixed | Case-insensitive duplicate ID after malformed rows |\n" +
			"| `R1-4` | Keep | Bug | BananaStatus | Unrecognized status must be counted and flagged |\n" +
			"| `D-1` | Dropped | — | Dropped | — |\n"
		if err := os.WriteFile(findingsPath, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}

		res, err := ListFindings(ctx, repo, ListOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("ListFindings: %v", err)
		}
		// Malformed rows MUST NOT truncate subsequent valid rows (`r1-1`, `R1-4`, `D-1`).
		if res.TotalCount != 4 || res.OpenCount != 2 || res.ClosedCount != 1 || res.DroppedCount != 1 {
			t.Fatalf("unexpected counts after malformed rows: %+v", res)
		}
		if !reflect.DeepEqual(res.DuplicateIDs, []string{"r1-1"}) {
			t.Fatalf("DuplicateIDs = %v, want [r1-1]", res.DuplicateIDs)
		}
		if !reflect.DeepEqual(res.UnknownStatuses, []string{"R1-4: BananaStatus"}) {
			t.Fatalf("UnknownStatuses = %v, want [R1-4: BananaStatus]", res.UnknownStatuses)
		}
		if len(res.MalformedRows) != 2 {
			t.Fatalf("expected 2 MalformedRows, got %v", res.MalformedRows)
		}
		if !reflect.DeepEqual(res.MissingDropReasons, []string{"D-1"}) {
			t.Fatalf("MissingDropReasons = %v, want [D-1]", res.MissingDropReasons)
		}

		rep, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			RequireZeroOpen: true,
			HomeDir:         home,
		})
		if err != nil {
			t.Fatalf("CheckFindingsHygiene: %v", err)
		}
		if rep.OK || rep.Check.Status != checks.StatusFail {
			t.Fatalf("expected hygiene FAIL, got ok=%v check=%+v", rep.OK, rep.Check)
		}
		for _, want := range []string{"open finding", "missing reason", "duplicate finding ID", "unrecognized finding status", "malformed findings table"} {
			if !strings.Contains(rep.Check.Detail, want) {
				t.Fatalf("expected %q in detail: %s", want, rep.Check.Detail)
			}
		}

		// CompleteBranch refuses without Force: true on unresolved integrity blockers.
		_, err = CompleteBranch(ctx, repo, CompleteOptions{
			Summary: "Should fail without force",
			HomeDir: home,
			Now:     &now,
		})
		var fe *FindingsError
		if !errors.As(err, &fe) || !strings.Contains(err.Error(), "--force") {
			t.Fatalf("expected FindingsError suggesting --force, got: %v", err)
		}

		// CompleteBranch succeeds when Force: true is supplied.
		if _, err := CompleteBranch(ctx, repo, CompleteOptions{
			Summary: "Forced override",
			Force:   true,
			HomeDir: home,
			Now:     &now,
		}); err != nil {
			t.Fatalf("CompleteBranch(Force=true): %v", err)
		}
	})

	t.Run("MixedActiveBranchesAndCleanRollover", func(t *testing.T) {
		repo := newFindingsTestRepo(t, ctx, tmp, "hygiene_mixed", installer.InitOptions{
			Profile:      strPtr("standard"),
			ScaffoldDocs: true,
		})
		initGitRepo(t, repo, "feat/current")
		findingsPath := filepath.Join(repo, "docs", "findings.md")

		// 1. Clean rollover (previous branch Completed, 0 active non-dropped findings) -> PASS.
		cleanRollover := "# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n" +
			"| Branch | Started | Status | Next Gate |\n" +
			"| --- | --- | --- | --- |\n" +
			"| `feat/previous` | — | Completed (Dec 19, 2026) | Merged |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n" +
			"| ID | Triage | Bar | Status | Summary |\n" +
			"| --- | --- | --- | --- | --- |\n" +
			"| — | — | — | — | None yet |\n"
		if err := os.WriteFile(findingsPath, []byte(cleanRollover), 0o644); err != nil {
			t.Fatal(err)
		}
		rep, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{HomeDir: home})
		if err != nil || !rep.OK || rep.Check.Status != checks.StatusPass {
			t.Fatalf("clean rollover expected PASS, got err=%v rep=%+v", err, rep)
		}

		// 2. Different branch still In progress -> FAIL mixed_active_branches.
		mismatchDoc := strings.Replace(cleanRollover, "Completed (Dec 19, 2026)", "In progress", 1)
		if err := os.WriteFile(findingsPath, []byte(mismatchDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		rep, err = CheckFindingsHygiene(ctx, repo, HygieneOptions{HomeDir: home})
		if err != nil || rep.OK || !reflect.DeepEqual(rep.List.MixedActiveBranches, []string{"feat/previous"}) {
			t.Fatalf("expected mixed active branch [feat/previous], got err=%v rep=%+v", err, rep)
		}

		// 3. Multiple distinct branches in Current Branch table -> FAIL.
		multiBranchDoc := "# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n" +
			"| Branch | Started | Status | Next Gate |\n" +
			"| --- | --- | --- | --- |\n" +
			"| `feat/current` | — | In progress | Sweep |\n" +
			"| `feat/other` | — | In progress | Sweep |\n"
		if err := os.WriteFile(findingsPath, []byte(multiBranchDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		rep, err = CheckFindingsHygiene(ctx, repo, HygieneOptions{HomeDir: home})
		if err != nil || rep.OK || !reflect.DeepEqual(rep.List.MixedActiveBranches, []string{"feat/current", "feat/other"}) {
			t.Fatalf("expected multi mixed active branches, got err=%v rep=%+v", err, rep)
		}
	})

	t.Run("DeletedCommittedDroppedVsArchivedAndCompletionStamp", func(t *testing.T) {
		repo := newFindingsTestRepo(t, ctx, tmp, "hygiene_dropped_git", installer.InitOptions{
			Profile:      strPtr("standard"),
			ScaffoldDocs: true,
		})
		initGitRepo(t, repo, "main")
		findingsPath := filepath.Join(repo, "docs", "findings.md")

		baseDoc := "# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n" +
			"| Branch | Started | Status | Next Gate |\n" +
			"| --- | --- | --- | --- |\n" +
			"| `feat/base` | — | Completed (Dec 19, 2026) | Done |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n" +
			"| ID | Triage | Bar | Status | Summary |\n" +
			"| --- | --- | --- | --- | --- |\n" +
			"| `D-BASE-1` | Dropped | — | Dropped | Intentional design choice |\n" +
			"| `D-BASE-2` | Dropped | — | Dropped | Out of bar nit |\n\n" +
			"## Completed Branches\n\n" +
			"| Branch | Started | Completed | Merge Commit | Summary |\n" +
			"| --- | --- | --- | --- | --- |\n" +
			"| `feat/base` | — | Dec 19, 2026 | `1111111` | Base |\n"
		if err := os.WriteFile(findingsPath, []byte(baseDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmdForFindingsTest(t, repo, "add", ".")
		runGitCmdForFindingsTest(t, repo, "commit", "-m", "commit base dropped findings")
		runGitCmdForFindingsTest(t, repo, "checkout", "-b", "feat/drop-check")

		// Remove D-BASE-2 from active ledger without archiving -> FAIL.
		removedDoc := "# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n" +
			"| Branch | Started | Status | Next Gate |\n" +
			"| --- | --- | --- | --- |\n" +
			"| `feat/drop-check` | — | In progress | Sweep |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n" +
			"| ID | Triage | Bar | Status | Summary |\n" +
			"| --- | --- | --- | --- | --- |\n" +
			"| `D-BASE-1` | Dropped | — | Dropped | Intentional design choice |\n\n" +
			"## Completed Branches\n\n" +
			"| Branch | Started | Completed | Merge Commit | Summary |\n" +
			"| --- | --- | --- | --- | --- |\n" +
			"| `feat/base` | — | Dec 19, 2026 | `1111111` | Base |\n"
		if err := os.WriteFile(findingsPath, []byte(removedDoc), 0o644); err != nil {
			t.Fatal(err)
		}

		rep, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:          "main",
			RequireCompleted: true,
			HomeDir:          home,
		})
		if err != nil {
			t.Fatalf("CheckFindingsHygiene: %v", err)
		}
		if rep.OK || !reflect.DeepEqual(rep.DeletedDroppedIDs, []string{"D-BASE-2"}) || !rep.MissingCompletionStamp {
			t.Fatalf("expected DeletedDroppedIDs=[D-BASE-2] and MissingCompletionStamp=true, got %+v", rep)
		}

		// Archiving D-BASE-2 into docs/findings/archive/old.md + stamping completion -> PASS.
		archDir := filepath.Join(repo, "docs", "findings", "archive")
		if err := os.MkdirAll(archDir, 0o755); err != nil {
			t.Fatal(err)
		}
		archDoc := "## Dropped Findings\n\n| ID | Status | Reason |\n| --- | --- | --- |\n| `D-BASE-2` | Dropped | Archived out of bar nit |\n"
		if err := os.WriteFile(filepath.Join(archDir, "old.md"), []byte(archDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := CompleteBranch(ctx, repo, CompleteOptions{
			Summary: "Completed feat/drop-check",
			HomeDir: home,
			Now:     &now,
		}); err != nil {
			t.Fatalf("CompleteBranch: %v", err)
		}

		repClean, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:          "main",
			RequireCompleted: true,
			RequireZeroOpen:  true,
			HomeDir:          home,
		})
		if err != nil || !repClean.OK || repClean.Check.Status != checks.StatusPass || len(repClean.DeletedDroppedIDs) != 0 || repClean.MissingCompletionStamp {
			t.Fatalf("expected clean hygiene PASS after archive + complete, got err=%v rep=%+v", err, repClean)
		}

		// Invalid BaseRef fails closed.
		if _, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef: "--bad-ref",
			HomeDir: home,
		}); err == nil {
			t.Fatal("expected invalid BaseRef to fail closed")
		}
	})

	t.Run("Gate17NonConvergenceConsecutiveAndNegativeCases", func(t *testing.T) {
		repo := newFindingsTestRepo(t, ctx, tmp, "hygiene_nonconv", installer.InitOptions{
			Profile:      strPtr("standard"),
			ScaffoldDocs: true,
		})
		initGitRepo(t, repo, "feat/nonconv")
		findingsPath := filepath.Join(repo, "docs", "findings.md")

		// 3 consecutive rounds (R1, DG-R2, S3-R3) on internal/hooks/guard.go -> WARN.
		// 2 consecutive rounds (R1, DG-R2) on internal/two.go -> WARN (2-round threshold).
		// Single round R1 on internal/single.go -> NO warning.
		// Non-consecutive rounds R1, R3, R5 on internal/gap.go -> NO warning.
		// Dropped round R2 on internal/dropped.go breaks streak -> NO warning.
		doc := "# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n" +
			"| Branch | Started | Status | Next Gate |\n" +
			"| --- | --- | --- | --- |\n" +
			"| `feat/nonconv` | — | In progress | Sweep |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n" +
			"| ID | Triage | Bar | Status | Summary |\n" +
			"| --- | --- | --- | --- | --- |\n" +
			"| `R1-1` | Keep | Bug | Closed | Fix bug in `internal/hooks/guard.go:100`, `internal/two.go:1`, `internal/single.go:1`, `internal/gap.go:1`, `internal/dropped.go:1` |\n" +
			"| `DG-R2-1` | Keep | Security | Closed | Follow-on fix in internal/hooks/guard.go:250 and internal/two.go:2 |\n" +
			"| `DG-R2-2` | Dropped | — | Dropped | Out-of-bar note on internal/dropped.go:2 |\n" +
			"| `S3-R3-2` | Keep | Performance | Closed | Third round hit on `./internal/hooks/guard.go:400-420`, `internal/gap.go:3`, `internal/dropped.go:3` |\n" +
			"| `R5-1` | Keep | Bug | Closed | Non-consecutive hit on `internal/gap.go:5` |\n"
		if err := os.WriteFile(findingsPath, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}

		rep, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			RequireZeroOpen: true,
			HomeDir:         home,
		})
		if err != nil {
			t.Fatalf("CheckFindingsHygiene non-convergence: %v", err)
		}
		if !rep.OK || rep.Check.Status != checks.StatusPass {
			t.Fatalf("expected hygiene PASS alongside non-convergence WARN, got %+v", rep)
		}
		if !rep.List.NonConvergenceWarning || len(rep.List.NonConvergenceWarnings) != 2 {
			t.Fatalf("expected exactly 2 NonConvergenceWarnings, got flag=%v warnings=%+v",
				rep.List.NonConvergenceWarning, rep.List.NonConvergenceWarnings)
		}
		w0 := rep.List.NonConvergenceWarnings[0]
		if w0.File != "internal/hooks/guard.go" ||
			!reflect.DeepEqual(w0.Rounds, []int{1, 2, 3}) ||
			!reflect.DeepEqual(w0.FindingIDs, []string{"R1-1", "DG-R2-1", "S3-R3-2"}) {
			t.Fatalf("unexpected NonConvergenceWarning[0]: %+v", w0)
		}
		w1 := rep.List.NonConvergenceWarnings[1]
		if w1.File != "internal/two.go" ||
			!reflect.DeepEqual(w1.Rounds, []int{1, 2}) ||
			!reflect.DeepEqual(w1.FindingIDs, []string{"R1-1", "DG-R2-1"}) {
			t.Fatalf("unexpected NonConvergenceWarning[1]: %+v", w1)
		}
		if rep.NonConvergenceCheck == nil || rep.NonConvergenceCheck.Status != checks.StatusWarn ||
			!strings.Contains(rep.NonConvergenceCheck.Detail, "2+ consecutive rounds") ||
			!strings.Contains(rep.NonConvergenceCheck.Detail, "internal/hooks/guard.go (R1-R3)") ||
			!strings.Contains(rep.NonConvergenceCheck.Detail, "internal/two.go (R1-R2)") {
			t.Fatalf("unexpected NonConvergenceCheck: %+v", rep.NonConvergenceCheck)
		}
	})

	t.Run("ConfigModesLightExcludedChatExternalAndJSONContracts", func(t *testing.T) {
		// Light profile -> skipped PASS.
		lightRepo := newFindingsTestRepo(t, ctx, tmp, "hygiene_light", installer.InitOptions{
			Profile:      strPtr("light"),
			ScaffoldDocs: true,
		})
		if err := os.WriteFile(filepath.Join(lightRepo, "docs", "findings.md"), []byte(
			"## Active Branch Steps & Kept Findings\n\n| ID | Status | Summary |\n| --- | --- | --- |\n| `R1-1` | Open | Open in light |\n",
		), 0o644); err != nil {
			t.Fatal(err)
		}
		lightRep, err := CheckFindingsHygiene(ctx, lightRepo, HygieneOptions{RequireZeroOpen: true, HomeDir: home})
		if err != nil || !lightRep.OK || lightRep.Check.Status != checks.StatusPass || !strings.Contains(lightRep.Check.Detail, "light") {
			t.Fatalf("light mode expected skip PASS, got err=%v rep=%+v", err, lightRep)
		}

		// Disabled findings (docs.findings = "") -> skipped PASS.
		disabledRepo := newFindingsTestRepo(t, ctx, tmp, "hygiene_disabled", installer.InitOptions{
			DocsFindings: strPtr(""),
			ScaffoldDocs: false,
		})
		disRep, err := CheckFindingsHygiene(ctx, disabledRepo, HygieneOptions{HomeDir: home})
		if err != nil || !disRep.OK || disRep.Check.Status != checks.StatusPass || !strings.Contains(disRep.Check.Detail, "disabled") {
			t.Fatalf("disabled mode expected skip PASS, got err=%v rep=%+v", err, disRep)
		}

		// Global chat mode -> skipped PASS.
		globalRepo := filepath.Join(tmp, "hygiene_global")
		if err := os.MkdirAll(globalRepo, 0o755); err != nil {
			t.Fatal(err)
		}
		chatRep, err := CheckFindingsHygiene(ctx, globalRepo, HygieneOptions{HomeDir: home})
		if err != nil || !chatRep.OK || chatRep.Check.Status != checks.StatusPass || !strings.Contains(chatRep.Check.Detail, "chat") {
			t.Fatalf("global chat expected skip PASS, got err=%v rep=%+v", err, chatRep)
		}

		// Excluded mode -> skipped PASS.
		exclHome := filepath.Join(tmp, "excl_home")
		if err := os.MkdirAll(exclHome, 0o755); err != nil {
			t.Fatal(err)
		}
		writeUserConfigForTest(t, exclHome, func(o *config.UserConfigInitOptions) {
			o.ExcludePaths = []string{globalRepo}
		})
		exclRep, err := CheckFindingsHygiene(ctx, globalRepo, HygieneOptions{HomeDir: exclHome})
		if err != nil || !exclRep.OK || exclRep.Mode != config.ModeExcluded || exclRep.Check.Status != checks.StatusPass {
			t.Fatalf("excluded mode expected skip PASS, got err=%v rep=%+v", err, exclRep)
		}

		// Global external mode -> actively evaluates external ledger!
		extHome := filepath.Join(tmp, "ext_home")
		if err := os.MkdirAll(extHome, 0o755); err != nil {
			t.Fatal(err)
		}
		writeUserConfigForTest(t, extHome, func(o *config.UserConfigInitOptions) {
			o.StateMode = "external"
		})
		if _, err := RecordFinding(ctx, globalRepo, RecordOptions{
			FindingID: "EXT-1",
			Status:    "Open",
			Summary:   "External open finding",
			Branch:    strPtr("feat/ext-h"),
			HomeDir:   extHome,
			Now:       &now,
		}); err != nil {
			t.Fatalf("RecordFinding external: %v", err)
		}
		extRep, err := CheckFindingsHygiene(ctx, globalRepo, HygieneOptions{
			Branch:          "feat/ext-h",
			RequireZeroOpen: true,
			HomeDir:         extHome,
		})
		if err != nil || extRep.OK || extRep.Check.Status != checks.StatusFail {
			t.Fatalf("external mode with open finding expected FAIL, got err=%v rep=%+v", err, extRep)
		}

		// Zero-value JSON contracts: non-nil arrays [] (never null), no HTML escaping, secret redaction.
		zeroReportJSON, err := (HygieneReport{}).MarshalJSON()
		if err != nil {
			t.Fatalf("marshal zero HygieneReport: %v", err)
		}
		if !strings.Contains(string(zeroReportJSON), `"deleted_dropped_ids":[]`) {
			t.Fatalf("expected non-null deleted_dropped_ids in zero HygieneReport JSON: %s", string(zeroReportJSON))
		}
		synTok := "ghp" + "_" + strings.Repeat("aB1", 12)
		zeroWarnJSON, err := (NonConvergenceWarning{File: "a<b.go", Detail: "tok " + synTok}).MarshalJSON()
		if err != nil {
			t.Fatalf("marshal NonConvergenceWarning: %v", err)
		}
		ws := string(zeroWarnJSON)
		if !strings.Contains(ws, `"rounds":[]`) || !strings.Contains(ws, `"finding_ids":[]`) ||
			strings.Contains(ws, `\u003c`) || strings.Contains(ws, synTok) {
			t.Fatalf("NonConvergenceWarning JSON contract failed: %s", ws)
		}
	})

	t.Run("DivergedBaseBranchMergeBaseAndColonRefRejection", func(t *testing.T) {
		repo := newFindingsTestRepo(t, ctx, tmp, "hygiene_merge_base", installer.InitOptions{
			Profile:      strPtr("standard"),
			ScaffoldDocs: true,
		})
		initGitRepo(t, repo, "main")
		findingsPath := filepath.Join(repo, "docs", "findings.md")

		commonDoc := "# Findings & Sweep Log\n\n" +
			"## Active Branch Steps & Kept Findings\n\n" +
			"| ID | Triage | Bar | Status | Summary |\n" +
			"| --- | --- | --- | --- | --- |\n" +
			"| `D-COMMON-1` | Dropped | — | Dropped | Retained across merge-base |\n"
		if err := os.WriteFile(findingsPath, []byte(commonDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmdForFindingsTest(t, repo, "add", ".")
		runGitCmdForFindingsTest(t, repo, "commit", "-m", "commit common dropped finding")
		mbRes, err := gitutil.RunGit(ctx, repo, "rev-parse", "HEAD")
		if err != nil {
			t.Fatalf("rev-parse HEAD: %v", err)
		}
		mergeBaseSHA := strings.TrimSpace(mbRes.Stdout)

		// Branch off main, keeping D-COMMON-1.
		runGitCmdForFindingsTest(t, repo, "checkout", "-b", "feat/merge-base")
		if err := os.WriteFile(filepath.Join(repo, "feature.txt"), []byte("hello\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmdForFindingsTest(t, repo, "add", "feature.txt")
		runGitCmdForFindingsTest(t, repo, "commit", "-m", "feature commit")

		// Advance main independently with a brand-new Dropped row D-MAIN-ONLY.
		runGitCmdForFindingsTest(t, repo, "checkout", "main")
		divergedMainDoc := commonDoc + "| `D-MAIN-ONLY` | Dropped | — | Dropped | Added later on main |\n"
		if err := os.WriteFile(findingsPath, []byte(divergedMainDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmdForFindingsTest(t, repo, "add", "docs/findings.md")
		runGitCmdForFindingsTest(t, repo, "commit", "-m", "diverge main with new dropped row")
		runGitCmdForFindingsTest(t, repo, "checkout", "feat/merge-base")

		// Using BaseRef="main" resolves merge-base(main, HEAD), so D-MAIN-ONLY MUST NOT falsely fail.
		repMB, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef: "main",
			HomeDir: home,
		})
		if err != nil || !repMB.OK || len(repMB.DeletedDroppedIDs) != 0 {
			t.Fatalf("diverged base branch must not falsely report deleted Dropped rows: err=%v rep=%+v", err, repMB)
		}

		// Pre-resolved DiffBase also passes cleanly.
		repDiffBase, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			DiffBase: mergeBaseSHA,
			HomeDir:  home,
		})
		if err != nil || !repDiffBase.OK || len(repDiffBase.DeletedDroppedIDs) != 0 {
			t.Fatalf("pre-resolved DiffBase expected PASS: err=%v rep=%+v", err, repDiffBase)
		}

		// Colon-injected refs fail closed in both BaseRef and DiffBase.
		if _, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{BaseRef: "main:evil", HomeDir: home}); err == nil {
			t.Fatal("expected BaseRef containing ':' to fail closed")
		}
		if _, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{DiffBase: "HEAD:evil", HomeDir: home}); err == nil {
			t.Fatal("expected DiffBase containing ':' to fail closed")
		}
	})

	t.Run("CanceledContextAndOversizedBlobFailClosed", func(t *testing.T) {
		repo := newFindingsTestRepo(t, ctx, tmp, "hygiene_failclosed", installer.InitOptions{
			Profile:      strPtr("standard"),
			ScaffoldDocs: true,
		})
		initGitRepo(t, repo, "main")

		// 1. Canceled context fails closed immediately.
		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := CheckFindingsHygiene(canceledCtx, repo, HygieneOptions{
			BaseRef: "main",
			HomeDir: home,
		}); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled from CheckFindingsHygiene, got: %v", err)
		}

		// 2. Oversized committed blob (> MaxFindingsFileBytes) fails closed with gitutil.ErrOutputTooLarge.
		findingsPath := filepath.Join(repo, "docs", "findings.md")
		oversized := "# Findings\n" + strings.Repeat("a", int(MaxFindingsFileBytes)+1024)
		if err := os.WriteFile(findingsPath, []byte(oversized), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmdForFindingsTest(t, repo, "add", "docs/findings.md")
		runGitCmdForFindingsTest(t, repo, "commit", "-m", "commit oversized findings blob on main")
		runGitCmdForFindingsTest(t, repo, "checkout", "-b", "feat/small-after-huge")
		if err := os.WriteFile(findingsPath, []byte("# Findings\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		if _, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef: "main",
			HomeDir: home,
		}); !errors.Is(err, gitutil.ErrOutputTooLarge) {
			t.Fatalf("expected gitutil.ErrOutputTooLarge for >10MiB base blob, got: %v", err)
		}
	})

	t.Run("ArchiveFastPathAndEarlyExit", func(t *testing.T) {
		repo := newFindingsTestRepo(t, ctx, tmp, "hygiene_archive_fastpath", installer.InitOptions{
			Profile:      strPtr("standard"),
			ScaffoldDocs: true,
		})
		initGitRepo(t, repo, "main")
		findingsPath := filepath.Join(repo, "docs", "findings.md")

		baseDoc := "# Findings & Sweep Log\n\n" +
			"## Active Branch Steps & Kept Findings\n\n" +
			"| ID | Triage | Bar | Status | Summary |\n" +
			"| --- | --- | --- | --- | --- |\n" +
			"| `D-KEEP-1` | Dropped | — | Dropped | Kept in active ledger |\n" +
			"| `D-KEEP-2` | Dropped | — | Dropped | Also kept initially |\n"
		if err := os.WriteFile(findingsPath, []byte(baseDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmdForFindingsTest(t, repo, "add", ".")
		runGitCmdForFindingsTest(t, repo, "commit", "-m", "commit base dropped findings")
		runGitCmdForFindingsTest(t, repo, "checkout", "-b", "feat/archive-fast")

		archDir := filepath.Join(repo, "docs", "findings", "archive")
		if err := os.MkdirAll(archDir, 0o755); err != nil {
			t.Fatal(err)
		}
		arch1 := "## Dropped Findings\n\n| ID | Status | Reason |\n| --- | --- | --- |\n| `D-KEEP-2` | Dropped | Archived in 001 |\n"
		arch2 := "## Dropped Findings\n\n| ID | Status | Reason |\n| --- | --- | --- |\n| `D-OTHER` | Dropped | Extra archive file |\n"
		if err := os.WriteFile(filepath.Join(archDir, "001.md"), []byte(arch1), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(archDir, "002.md"), []byte(arch2), 0o644); err != nil {
			t.Fatal(err)
		}

		resolvedRepo, err := nits.ResolveExistingRepoRoot(repo)
		if err != nil {
			t.Fatalf("ResolveExistingRepoRoot: %v", err)
		}
		cfg, err := config.Load(ctx, resolvedRepo, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		loadedAll, err := listFindingsResolved(ctx, resolvedRepo, cfg, ListOptions{StatusFilter: "all", HomeDir: home})
		if err != nil {
			t.Fatalf("listFindingsResolved: %v", err)
		}
		deleted, filesRead, err := findDeletedCommittedDroppedIDsInternal(ctx, resolvedRepo, cfg, HygieneOptions{BaseRef: "main"}, loadedAll)
		if err != nil || len(deleted) != 0 || filesRead != 0 {
			t.Fatalf("archive fast path expected 0 deleted and 0 archive files read, got deleted=%v filesRead=%d err=%v", deleted, filesRead, err)
		}

		// Remove D-KEEP-2 from active ledger -> archive scan finds it in 001.md and exits early (1 file read, skipping 002.md).
		trimmedDoc := strings.Replace(baseDoc, "| `D-KEEP-2` | Dropped | — | Dropped | Also kept initially |\n", "", 1)
		if err := os.WriteFile(findingsPath, []byte(trimmedDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		loadedTrimmed, err := listFindingsResolved(ctx, resolvedRepo, cfg, ListOptions{StatusFilter: "all", HomeDir: home})
		if err != nil {
			t.Fatalf("listFindingsResolved trimmed: %v", err)
		}
		deleted2, filesRead2, err := findDeletedCommittedDroppedIDsInternal(ctx, resolvedRepo, cfg, HygieneOptions{BaseRef: "main"}, loadedTrimmed)
		if err != nil || len(deleted2) != 0 || filesRead2 != 1 {
			t.Fatalf("archive early exit expected 0 deleted and 1 archive file read, got deleted=%v filesRead=%d err=%v", deleted2, filesRead2, err)
		}
	})

	t.Run("StagedOnlyEvaluatesIndexAndIgnoresUnstagedWorktree", func(t *testing.T) {
		repo := newFindingsTestRepo(t, ctx, tmp, "hygiene_staged_only", installer.InitOptions{
			Profile:      strPtr("standard"),
			ScaffoldDocs: true,
		})
		initGitRepo(t, repo, "main")
		findingsPath := filepath.Join(repo, "docs", "findings.md")

		cleanDoc := "# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n" +
			"| Branch | Started | Status | Next Gate |\n" +
			"| --- | --- | --- | --- |\n" +
			"| `feat/staged` | Dec 20, 2026 | In progress | Sweep |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n" +
			"| ID | Triage | Bar | Status | Summary |\n" +
			"| --- | --- | --- | --- | --- |\n" +
			"| `R1-1` | Keep | Bug | Fixed | Fixed cleanly |\n"
		if err := os.WriteFile(findingsPath, []byte(cleanDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmdForFindingsTest(t, repo, "add", ".")
		runGitCmdForFindingsTest(t, repo, "commit", "-m", "commit clean findings ledger")
		runGitCmdForFindingsTest(t, repo, "checkout", "-b", "feat/staged")

		// 1. Dirty unstaged working-tree edits (missing drop reason + open finding) MUST be ignored under StagedOnly=true.
		brokenDoc := strings.Replace(cleanDoc, "Fixed | Fixed cleanly", "Open | Unstaged open finding", 1) +
			"| `D-BAD` | Dropped | — | Dropped | — |\n"
		if err := os.WriteFile(findingsPath, []byte(brokenDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		repUnstaged, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:         "main",
			StagedOnly:      true,
			RequireZeroOpen: true,
			HomeDir:         home,
		})
		if err != nil || !repUnstaged.OK || repUnstaged.Check.Status != checks.StatusPass {
			t.Fatalf("StagedOnly=true must ignore unstaged working-tree edits: err=%v rep=%+v", err, repUnstaged)
		}

		// 2. Stage the broken ledger, then fix ONLY the unstaged working tree -> StagedOnly=true MUST FAIL on staged blob.
		runGitCmdForFindingsTest(t, repo, "add", "docs/findings.md")
		if err := os.WriteFile(findingsPath, []byte(cleanDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		repStagedBroken, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:         "main",
			StagedOnly:      true,
			RequireZeroOpen: true,
			HomeDir:         home,
		})
		if err != nil || repStagedBroken.OK || repStagedBroken.Check.Status != checks.StatusFail {
			t.Fatalf("StagedOnly=true must evaluate staged index blob even if worktree is fixed: err=%v rep=%+v", err, repStagedBroken)
		}

		// 3. Untracked (never staged) broken findings.md -> StagedOnly=true skips cleanly (Exists=false).
		untrackedRepo := newFindingsTestRepo(t, ctx, tmp, "hygiene_staged_untracked", installer.InitOptions{
			Profile:      strPtr("standard"),
			ScaffoldDocs: false,
		})
		initGitRepo(t, untrackedRepo, "main")
		runGitCmdForFindingsTest(t, untrackedRepo, "checkout", "-b", "feat/untracked")
		if err := os.MkdirAll(filepath.Join(untrackedRepo, "docs"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(untrackedRepo, "docs", "findings.md"), []byte(brokenDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		repUntracked, err := CheckFindingsHygiene(ctx, untrackedRepo, HygieneOptions{
			BaseRef:         "main",
			StagedOnly:      true,
			RequireZeroOpen: true,
			HomeDir:         home,
		})
		if err != nil || !repUntracked.OK || repUntracked.List.Exists {
			t.Fatalf("StagedOnly=true must ignore untracked findings.md: err=%v rep=%+v", err, repUntracked)
		}
	})

	t.Run("PRE130B_SEC9_SEC10_StagedArchivesAndIgnorecaseParity", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o755); err != nil {
			t.Fatal(err)
		}

		droppedLedger := "# Findings\n\n## Current Branch\n\n| Branch | Base | Status |\n| --- | --- | --- |\n| `feat/sec9` | `main` | Open |\n\n## Round 1 Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n| `F-DROP-1` | Dropped | — | Dropped | Verified out of bar |\n"
		emptyActiveLedger := "# Findings\n\n## Current Branch\n\n| Branch | Base | Status |\n| --- | --- | --- |\n| `feat/sec9` | `main` | Open |\n\n## Round 1 Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n| — | — | — | — | — |\n"
		archiveWithDropped := "# Findings Archive\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n| `F-DROP-1` | Dropped | — | Dropped | Verified out of bar |\n"

		// 1 & 2. StagedOnly ignores untracked/unstaged archives; passes once archive is staged.
		repo := newFindingsTestRepo(t, ctx, tmp, "sec9_archives", installer.InitOptions{
			Profile:      strPtr("standard"),
			ScaffoldDocs: false,
		})
		initGitRepo(t, repo, "main")
		if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "docs", "findings.md"), []byte(droppedLedger), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmdForFindingsTest(t, repo, "add", "docs/findings.md")
		runGitCmdForFindingsTest(t, repo, "commit", "-m", "commit dropped finding")
		runGitCmdForFindingsTest(t, repo, "checkout", "-b", "feat/sec9")

		// Stage removal of F-DROP-1 from docs/findings.md, leave archives UNTRACKED on disk.
		if err := os.WriteFile(filepath.Join(repo, "docs", "findings.md"), []byte(emptyActiveLedger), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmdForFindingsTest(t, repo, "add", "docs/findings.md")
		if err := os.WriteFile(filepath.Join(repo, "docs", "findings-archive.md"), []byte(archiveWithDropped), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(repo, "docs", "findings", "archive"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "docs", "findings", "archive", "old.md"), []byte(archiveWithDropped), 0o644); err != nil {
			t.Fatal(err)
		}

		repUnstagedArch, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:    "main",
			StagedOnly: true,
			HomeDir:    home,
		})
		if err != nil || repUnstagedArch.OK || len(repUnstagedArch.DeletedDroppedIDs) != 1 {
			t.Fatalf("StagedOnly=true with unstaged archive must still FAIL: err=%v rep=%+v", err, repUnstagedArch)
		}

		// Stage docs/findings-archive.md -> PASS.
		runGitCmdForFindingsTest(t, repo, "add", "docs/findings-archive.md")
		repStagedSingle, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:    "main",
			StagedOnly: true,
			HomeDir:    home,
		})
		if err != nil || !repStagedSingle.OK {
			t.Fatalf("StagedOnly=true with staged docs/findings-archive.md must PASS: err=%v rep=%+v", err, repStagedSingle)
		}

		// Unstage single archive, stage docs/findings/archive/old.md -> PASS.
		runGitCmdForFindingsTest(t, repo, "reset", "HEAD", "--", "docs/findings-archive.md")
		runGitCmdForFindingsTest(t, repo, "add", "docs/findings/archive/old.md")
		repStagedDir, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:    "main",
			StagedOnly: true,
			HomeDir:    home,
		})
		if err != nil || !repStagedDir.OK {
			t.Fatalf("StagedOnly=true with staged docs/findings/archive/old.md must PASS: err=%v rep=%+v", err, repStagedDir)
		}

		// 3. Staged 120000 symlink at archive path fails closed with ErrSymlinkOrJunction.
		runGitCmdForFindingsTest(t, repo, "reset", "HEAD", "--", "docs/findings/archive/old.md")
		hashBlobInRepo := func(dir, content string) string {
			t.Helper()
			f := filepath.Join(tmp, "hash_blob_tmp")
			if err := os.WriteFile(f, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("git", "-c", "core.autocrlf=false", "hash-object", "--no-filters", "-w", f)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
			var stdout, stderr strings.Builder
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("git hash-object failed: %v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
			}
			return strings.TrimSpace(stdout.String())
		}
		symOID := hashBlobInRepo(repo, "../../etc/passwd")
		runGitCmdForFindingsTest(t, repo, "update-index", "--add", "--cacheinfo", "120000,"+symOID+",docs/findings-archive.md")
		if _, symArchErr := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:    "main",
			StagedOnly: true,
			HomeDir:    home,
		}); !errors.Is(symArchErr, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("staged 120000 archive symlink err = %v, want ErrSymlinkOrJunction", symArchErr)
		}

		// 4, 5, 6, 7. core.ignorecase=true staged & base-commit parity tests.
		icRepo := newFindingsTestRepo(t, ctx, tmp, "sec10_ignorecase", installer.InitOptions{
			Profile:      strPtr("standard"),
			ScaffoldDocs: false,
		})
		initGitRepo(t, icRepo, "main")
		runGitCmdForFindingsTest(t, icRepo, "config", "core.ignorecase", "true")

		hashContent := func(content string) string {
			t.Helper()
			return hashBlobInRepo(icRepo, content)
		}

		runGitCmdForFindingsTest(t, icRepo, "checkout", "-b", "feat/sec10")

		// (4) Stage DOCS/findings.md with missing drop reason -> FAIL!
		missingReasonDoc := "# Findings\n\n## Current Branch\n\n| Branch | Base | Status |\n| --- | --- | --- |\n| `feat/sec10` | `main` | Open |\n\n## Round 1 Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n| `F-BAD-1` | Dropped | — | Dropped | — |\n"
		badOID := hashContent(missingReasonDoc)
		runGitCmdForFindingsTest(t, icRepo, "update-index", "--add", "--cacheinfo", "100644,"+badOID+",DOCS/findings.md")
		repUpper, err := CheckFindingsHygiene(ctx, icRepo, HygieneOptions{
			BaseRef:    "main",
			StagedOnly: true,
			HomeDir:    home,
		})
		if err != nil || repUpper.OK || len(repUpper.List.MissingDropReasons) == 0 {
			t.Fatalf("core.ignorecase=true staged DOCS/findings.md missing reason = (%+v, %v), want FAIL", repUpper, err)
		}

		// (5) Staged 120000 symlink at DOCS/findings.md -> FAIL with ErrSymlinkOrJunction!
		runGitCmdForFindingsTest(t, icRepo, "rm", "--cached", "DOCS/findings.md")
		icSymOID := hashContent("../../etc/passwd")
		runGitCmdForFindingsTest(t, icRepo, "update-index", "--add", "--cacheinfo", "120000,"+icSymOID+",DOCS/findings.md")
		if _, icSymErr := CheckFindingsHygiene(ctx, icRepo, HygieneOptions{
			BaseRef:    "main",
			StagedOnly: true,
			HomeDir:    home,
		}); !errors.Is(icSymErr, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("core.ignorecase=true staged 120000 DOCS/findings.md err = %v, want ErrSymlinkOrJunction", icSymErr)
		}
	})

	t.Run("PRE130B_R1_2_3_4_6_ExactStagedLsTreeAndBatchedArchives", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o755); err != nil {
			t.Fatal(err)
		}

		gitOut := func(dir string, stdin string, args ...string) string {
			t.Helper()
			cmd := exec.Command("git", args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
			if stdin != "" {
				cmd.Stdin = strings.NewReader(stdin)
			}
			var stdout, stderr strings.Builder
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("git %v failed: %v\nstdout=%s\nstderr=%s", args, err, stdout.String(), stderr.String())
			}
			return strings.TrimSpace(stdout.String())
		}
		hashBlob := func(dir, content string) string {
			t.Helper()
			return gitOut(dir, content, "-c", "core.autocrlf=false", "hash-object", "--no-filters", "-w", "--stdin")
		}

		droppedLedger := "# Findings\n\n## Current Branch\n\n| Branch | Base | Status |\n| --- | --- | --- |\n| `main` | `main` | Completed |\n\n## Round 1 Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n| `F-DROP-1` | Dropped | — | Dropped | Reason: out-of-bar noise |\n"
		emptyLedgerFor := func(branch string) string {
			return fmt.Sprintf("# Findings\n\n## Current Branch\n\n| Branch | Base | Status |\n| --- | --- | --- |\n| `%s` | `main` | Open |\n\n## Round 1 Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n| — | — | — | — | — |\n", branch)
		}
		archiveWithDropped := "# Archived Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n| `F-DROP-1` | Dropped | — | Dropped | Reason: out-of-bar noise |\n"

		// 1. PRE130B-R1-2: Decoy directory docs/findings-archive.md/decoy.md must NOT clear
		// deleted Dropped IDs, and staged directory docs/findings.md/clean.md must FAIL closed.
		r2Repo := newFindingsTestRepo(t, ctx, tmp, "r1_2_exact_staged", installer.InitOptions{
			Profile:      strPtr("standard"),
			ScaffoldDocs: false,
		})
		initGitRepo(t, r2Repo, "main")
		runGitCmdForFindingsTest(t, r2Repo, "config", "core.ignorecase", "false")
		droppedOID := hashBlob(r2Repo, droppedLedger)
		emptyOID := hashBlob(r2Repo, emptyLedgerFor("feat/r1-2"))
		archiveOID := hashBlob(r2Repo, archiveWithDropped)
		runGitCmdForFindingsTest(t, r2Repo, "update-index", "--add", "--cacheinfo", "100644,"+droppedOID+",docs/findings.md")
		runGitCmdForFindingsTest(t, r2Repo, "commit", "-m", "commit dropped on main")
		runGitCmdForFindingsTest(t, r2Repo, "checkout", "-b", "feat/r1-2")

		// Stage removal of F-DROP-1 plus decoy directory docs/findings-archive.md/decoy.md.
		runGitCmdForFindingsTest(t, r2Repo, "update-index", "--add", "--cacheinfo", "100644,"+emptyOID+",docs/findings.md")
		runGitCmdForFindingsTest(t, r2Repo, "update-index", "--add", "--cacheinfo", "100644,"+archiveOID+",docs/findings-archive.md/decoy.md")
		repDecoy, err := CheckFindingsHygiene(ctx, r2Repo, HygieneOptions{
			BaseRef:    "main",
			StagedOnly: true,
			HomeDir:    home,
		})
		if err != nil || repDecoy.OK || len(repDecoy.DeletedDroppedIDs) != 1 {
			t.Fatalf("PRE130B-R1-2 decoy docs/findings-archive.md/decoy.md = (%+v, %v), want FAIL with deleted F-DROP-1", repDecoy, err)
		}

		// Replace staged docs/findings.md with a directory entry docs/findings.md/clean.md -> FAIL closed!
		runGitCmdForFindingsTest(t, r2Repo, "rm", "--cached", "docs/findings.md", "docs/findings-archive.md/decoy.md")
		runGitCmdForFindingsTest(t, r2Repo, "update-index", "--add", "--cacheinfo", "100644,"+emptyOID+",docs/findings.md/clean.md")
		_, dirLedgerErr := CheckFindingsHygiene(ctx, r2Repo, HygieneOptions{
			BaseRef:    "main",
			StagedOnly: true,
			HomeDir:    home,
		})
		var fErr *FindingsError
		if !errors.As(dirLedgerErr, &fErr) || !strings.Contains(dirLedgerErr.Error(), "staged directory exists") {
			t.Fatalf("PRE130B-R1-2 staged docs/findings.md/clean.md err = %v, want *FindingsError mentioning staged directory exists", dirLedgerErr)
		}

		// 2. PRE130B-R1-3: Base commit with 120000 symlink at docs/findings.md fails closed
		// for BOTH core.ignorecase=false and core.ignorecase=true.
		for _, icVal := range []string{"false", "true"} {
			symRepo := newFindingsTestRepo(t, ctx, tmp, "r1_3_base_sym_"+icVal, installer.InitOptions{
				Profile:      strPtr("standard"),
				ScaffoldDocs: false,
			})
			initGitRepo(t, symRepo, "main")
			runGitCmdForFindingsTest(t, symRepo, "config", "core.ignorecase", icVal)
			symOID := hashBlob(symRepo, "../../etc/passwd")
			cleanOID := hashBlob(symRepo, emptyLedgerFor("feat/sym-"+icVal))
			runGitCmdForFindingsTest(t, symRepo, "update-index", "--add", "--cacheinfo", "120000,"+symOID+",docs/findings.md")
			runGitCmdForFindingsTest(t, symRepo, "commit", "-m", "commit base symlink")
			runGitCmdForFindingsTest(t, symRepo, "checkout", "-b", "feat/sym-"+icVal)
			runGitCmdForFindingsTest(t, symRepo, "update-index", "--add", "--cacheinfo", "100644,"+cleanOID+",docs/findings.md")
			if _, symErr := CheckFindingsHygiene(ctx, symRepo, HygieneOptions{
				BaseRef:    "main",
				StagedOnly: true,
				HomeDir:    home,
			}); !errors.Is(symErr, fsutil.ErrSymlinkOrJunction) {
				t.Fatalf("PRE130B-R1-3 base 120000 symlink (ignorecase=%s) err = %v, want ErrSymlinkOrJunction", icVal, symErr)
			}
		}

		// 4. PRE130B-R1-4: UTF-8 multi-byte case-folding (U+212A Kelvin 'K' <-> 'k',
		// U+017F long-s 'ſ' <-> 's') in prescreens.ToRepoRel.
		if rel, inside := prescreens.ToRepoRel("\u212a/findings/archive/old.md", "k/findings/archive", true); !inside || rel != "old.md" {
			t.Fatalf("ToRepoRel(Kelvin->k) = (%q, %v), want (old.md, true)", rel, inside)
		}
		if rel, inside := prescreens.ToRepoRel("k/f", "\u212a/f", true); !inside || rel != "." {
			t.Fatalf("ToRepoRel(k/f -> Kelvin/f) = (%q, %v), want (., true)", rel, inside)
		}
		if rel, inside := prescreens.ToRepoRel("\u017f/findings/archive/old.md", "s/findings/archive", true); !inside || rel != "old.md" {
			t.Fatalf("ToRepoRel(long-s->s) = (%q, %v), want (old.md, true)", rel, inside)
		}

		// 5. PRE130B-R1-6: Staged archive OID deduplication, early stop, Phase 1 symlink
		// preflight before early stop, and ErrBatchTotalBytesExceeded aggregate byte cap.
		archRepo := newFindingsTestRepo(t, ctx, tmp, "r1_6_batched_archives", installer.InitOptions{
			Profile:      strPtr("standard"),
			ScaffoldDocs: false,
		})
		initGitRepo(t, archRepo, "main")
		runGitCmdForFindingsTest(t, archRepo, "config", "core.ignorecase", "false")
		aDropOID := hashBlob(archRepo, droppedLedger)
		aEmptyOID := hashBlob(archRepo, emptyLedgerFor("feat/r1-6"))
		aMatchOID := hashBlob(archRepo, archiveWithDropped)
		aOther1OID := hashBlob(archRepo, "# Archive 1\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n| `F-OTHER-1` | Kept | #1 | Fixed | unrelated item one |\n")
		aOther2OID := hashBlob(archRepo, "# Archive 2\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n| `F-OTHER-2` | Kept | #1 | Fixed | unrelated item two |\n")
		aSymOID := hashBlob(archRepo, "../../etc/passwd")

		runGitCmdForFindingsTest(t, archRepo, "update-index", "--add", "--cacheinfo", "100644,"+aDropOID+",docs/findings.md")
		runGitCmdForFindingsTest(t, archRepo, "commit", "-m", "commit dropped on main")
		runGitCmdForFindingsTest(t, archRepo, "checkout", "-b", "feat/r1-6")
		runGitCmdForFindingsTest(t, archRepo, "update-index", "--add", "--cacheinfo", "100644,"+aEmptyOID+",docs/findings.md")

		// (5a) 64 staged archive files sharing 1 blob OID -> OID deduplication yields filesRead == 1!
		for i := 0; i < 64; i++ {
			rel := fmt.Sprintf("docs/findings/archive/a_%02d.md", i)
			runGitCmdForFindingsTest(t, archRepo, "update-index", "--add", "--cacheinfo", "100644,"+aMatchOID+","+rel)
		}
		archSnap, err := gitutil.NewStagedSnapshot(archRepo, "", false)
		if err != nil {
			t.Fatalf("NewStagedSnapshot: %v", err)
		}
		missingDedup := map[string]bool{"f-drop-1": true}
		dedupRead, err := resolveStagedArchiveDirMissingIDs(ctx, archSnap, "docs/findings/archive", missingDedup, 4*MaxFindingsFileBytes)
		if err != nil || dedupRead != 1 || len(missingDedup) != 0 {
			t.Fatalf("PRE130B-R1-6 64-file OID dedup = (read=%d, missing=%v, err=%v), want (read=1, empty, nil)", dedupRead, missingDedup, err)
		}
		repDedup, err := CheckFindingsHygiene(ctx, archRepo, HygieneOptions{
			BaseRef:    "main",
			StagedOnly: true,
			HomeDir:    home,
		})
		if err != nil || !repDedup.OK {
			t.Fatalf("PRE130B-R1-6 CheckFindingsHygiene 64-file dedup = (%+v, %v), want OK", repDedup, err)
		}

		// (5b) 3 distinct archive blobs: 01_match.md resolves F-DROP-1 -> early stop reads ONLY 1 blob!
		runGitCmdForFindingsTest(t, archRepo, "read-tree", "--empty")
		runGitCmdForFindingsTest(t, archRepo, "update-index", "--add", "--cacheinfo", "100644,"+aEmptyOID+",docs/findings.md")
		runGitCmdForFindingsTest(t, archRepo, "update-index", "--add", "--cacheinfo", "100644,"+aMatchOID+",docs/findings/archive/01_match.md")
		runGitCmdForFindingsTest(t, archRepo, "update-index", "--add", "--cacheinfo", "100644,"+aOther1OID+",docs/findings/archive/02_other.md")
		runGitCmdForFindingsTest(t, archRepo, "update-index", "--add", "--cacheinfo", "100644,"+aOther2OID+",docs/findings/archive/03_other.md")
		archSnapEarly, _ := gitutil.NewStagedSnapshot(archRepo, "", false)
		missingEarly := map[string]bool{"f-drop-1": true}
		earlyRead, err := resolveStagedArchiveDirMissingIDs(ctx, archSnapEarly, "docs/findings/archive", missingEarly, 4*MaxFindingsFileBytes)
		if err != nil || earlyRead != 1 || len(missingEarly) != 0 {
			t.Fatalf("PRE130B-R1-6 early stop = (read=%d, missing=%v, err=%v), want (read=1, empty, nil)", earlyRead, missingEarly, err)
		}

		// (5c) Phase 1 symlink preflight STILL catches 99_link.md even when 01_match.md would resolve F-DROP-1!
		runGitCmdForFindingsTest(t, archRepo, "update-index", "--add", "--cacheinfo", "120000,"+aSymOID+",docs/findings/archive/99_link.md")
		archSnapSym, _ := gitutil.NewStagedSnapshot(archRepo, "", false)
		if _, symDirErr := resolveStagedArchiveDirMissingIDs(ctx, archSnapSym, "docs/findings/archive", map[string]bool{"f-drop-1": true}, 4*MaxFindingsFileBytes); !errors.Is(symDirErr, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("PRE130B-R1-6 Phase 1 symlink preflight err = %v, want ErrSymlinkOrJunction", symDirErr)
		}

		// (5d) Aggregate byte cap wraps gitutil.ErrBatchTotalBytesExceeded!
		runGitCmdForFindingsTest(t, archRepo, "rm", "--cached", "docs/findings/archive/01_match.md", "docs/findings/archive/99_link.md")
		archSnapCap, _ := gitutil.NewStagedSnapshot(archRepo, "", false)
		if _, capErr := resolveStagedArchiveDirMissingIDs(ctx, archSnapCap, "docs/findings/archive", map[string]bool{"f-drop-1": true}, 64); !errors.Is(capErr, gitutil.ErrBatchTotalBytesExceeded) {
			t.Fatalf("PRE130B-R1-6 aggregate byte cap err = %v, want wrapping ErrBatchTotalBytesExceeded", capErr)
		}
	})

	t.Run("IsKnownSummaryFileExtCanonicalLanguageParity", func(t *testing.T) {
		// Every extension in all 27 canonical languages and 9 companion format families must be recognized.
		for _, cap := range prescreens.CommentSyntaxLanguageRegistry {
			for _, ext := range cap.AllExtensions() {
				if !IsKnownSummaryFileExt(ext) {
					t.Errorf("canonical language %s ext %q missing from IsKnownSummaryFileExt", cap.Name, ext)
				}
			}
		}
		for _, cap := range prescreens.CommentSyntaxCompanionRegistry {
			for _, ext := range cap.AllExtensions() {
				if !IsKnownSummaryFileExt(ext) {
					t.Errorf("canonical companion %s ext %q missing from IsKnownSummaryFileExt", cap.Name, ext)
				}
			}
		}
		for _, ext := range []string{
			".cob", "COB", ".vb", ".vue", ".svelte", ".astro",
			".tofu", ".rego", ".gleam", ".wgsl", ".qml", ".xaml",
			".ipynb", ".bats", ".gdshader", ".go", ".py", ".md", ".hcl",
		} {
			if !IsKnownSummaryFileExt(ext) {
				t.Errorf("IsKnownSummaryFileExt(%q) = false, want true", ext)
			}
		}
		for _, ext := range []string{"", "   ", ".definitely_unknown_ext"} {
			if IsKnownSummaryFileExt(ext) {
				t.Errorf("IsKnownSummaryFileExt(%q) = true, want false", ext)
			}
		}
	})

	t.Run("RequireClearedActiveAndPostMergeRollover", func(t *testing.T) {
		// 0. Zero-value and nil HygieneReport marshal non-nil UnclearedActiveIDs and redact secrets.
		rawZero, err := json.Marshal(HygieneReport{})
		if err != nil {
			t.Fatalf("json.Marshal(HygieneReport{}): %v", err)
		}
		if !strings.Contains(string(rawZero), `"uncleared_active_ids":[]`) || strings.Contains(string(rawZero), `"uncleared_active_ids":null`) {
			t.Fatalf("HygieneReport{} must serialize non-nil uncleared_active_ids: %s", string(rawZero))
		}
		var nilRep *HygieneReport
		nilCopy := nilRep.RedactedCopy()
		if nilCopy.UnclearedActiveIDs == nil || nilCopy.DeletedDroppedIDs == nil {
			t.Fatalf("(*HygieneReport)(nil).RedactedCopy() returned nil slices: %+v", nilCopy)
		}
		tok := "ghp_" + strings.Repeat("A1b2C3d4", 4) + "WXYZ"
		secRep := HygieneReport{
			UnclearedActiveCount: 1,
			UnclearedActiveIDs:   []string{"F-" + tok + "<tag>"},
		}
		rawSec, err := secRep.MarshalJSON()
		if err != nil {
			t.Fatalf("secRep.MarshalJSON(): %v", err)
		}
		if strings.Contains(string(rawSec), tok) || strings.Contains(string(rawSec), `\u003c`) {
			t.Fatalf("HygieneReport.MarshalJSON leaked secret or HTML-escaped: %s", string(rawSec))
		}

		// 1. single_file: completed branch with Fixed row fails even when RequireClearedActive=false;
		//    RequireClearedActive=true fails on Fixed and Open Follow-Up rows; Dropped-only passes;
		//    post-ClearActive passes both on branch and post-merge rollover on release/next.
		sfRepo := newFindingsTestRepo(t, ctx, tmp, "hygiene_single_file_clear", installer.InitOptions{
			Profile:       strPtr("strict"),
			DefaultBranch: strPtr("release/next"),
			ScaffoldDocs:  true,
		})
		initGitRepo(t, sfRepo, "release/next")
		runGitCmdForFindingsTest(t, sfRepo, "checkout", "-b", "feat/hardening")

		sfPath := filepath.Join(sfRepo, "docs", "findings.md")
		writeSingleFile := func(doc string) {
			t.Helper()
			if err := os.WriteFile(sfPath, []byte(doc), 0o644); err != nil {
				t.Fatal(err)
			}
		}

		// 1a. Completed branch with uncleared Fixed row -> FAIL even with RequireClearedActive=false.
		writeSingleFile("# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n" +
			"| Branch | Started | Status | Next Gate |\n" +
			"| --- | --- | --- | --- |\n" +
			"| `feat/hardening` | — | Completed | Done |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n" +
			"| ID | Triage | Bar | Status | Summary |\n" +
			"| --- | --- | --- | --- | --- |\n" +
			"| `F-FIX-1` | Keep | Bug | Fixed | Fixed bug |\n" +
			"| `F-DROP-1` | Dropped | — | Dropped | Intentional design choice |\n\n" +
			"## Completed Branches\n\n" +
			"| Branch | Started | Completed | Merge Commit | Summary |\n" +
			"| --- | --- | --- | --- | --- |\n" +
			"| `feat/hardening` | — | Dec 22, 2026 | — | Completed |\n")

		repCompFixed, err := CheckFindingsHygiene(ctx, sfRepo, HygieneOptions{
			BaseRef:              "release/next",
			RequireClearedActive: false,
			HomeDir:              home,
		})
		if err != nil {
			t.Fatalf("CheckFindingsHygiene(completed+fixed): %v", err)
		}
		if repCompFixed.OK || repCompFixed.Check.Status != checks.StatusFail ||
			repCompFixed.UnclearedActiveCount != 1 || !reflect.DeepEqual(repCompFixed.UnclearedActiveIDs, []string{"F-FIX-1"}) ||
			!strings.Contains(repCompFixed.Check.Detail, "1 uncleared active finding row(s) in completed single-file ledger (open=0, closed=1, followup=0)") {
			t.Fatalf("expected FAIL for completed branch with uncleared Fixed row, got rep=%+v list=%+v", repCompFixed, repCompFixed.List)
		}

		// 1b. In-progress branch with Fixed + Open Follow-Up rows:
		//     - RequireClearedActive=false -> PASS (still in progress)
		//     - RequireClearedActive=true + RequireZeroOpen=true -> FAIL listing closed=1, followup=1
		//     - RequireClearedActive=true + RequireZeroOpen=false -> FAIL listing open=0, closed=1, followup=1
		writeSingleFile("# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n" +
			"| Branch | Started | Status | Next Gate |\n" +
			"| --- | --- | --- | --- |\n" +
			"| `feat/hardening` | — | In progress | Sweep |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n" +
			"| ID | Triage | Bar | Status | Summary |\n" +
			"| --- | --- | --- | --- | --- |\n" +
			"| `F-FIX-1` | Keep | Bug | Fixed | Fixed bug |\n" +
			"| `F-FU-1` | Keep | Bug | Open Follow-Up | Follow up later |\n" +
			"| `F-DROP-1` | Dropped | — | Dropped | Intentional design choice |\n")

		repInProg, err := CheckFindingsHygiene(ctx, sfRepo, HygieneOptions{
			BaseRef:              "release/next",
			RequireClearedActive: false,
			HomeDir:              home,
		})
		if err != nil || !repInProg.OK || repInProg.UnclearedActiveCount != 2 {
			t.Fatalf("expected in-progress single_file without RequireClearedActive to PASS with UnclearedActiveCount=2, got err=%v rep=%+v", err, repInProg)
		}

		repReqClearZeroOpen, err := CheckFindingsHygiene(ctx, sfRepo, HygieneOptions{
			BaseRef:              "release/next",
			RequireZeroOpen:      true,
			RequireClearedActive: true,
			HomeDir:              home,
		})
		if err != nil || repReqClearZeroOpen.OK ||
			!strings.Contains(repReqClearZeroOpen.Check.Detail, "2 uncleared active finding row(s) in single-file ledger (closed=1, followup=1)") {
			t.Fatalf("expected FAIL for RequireClearedActive+RequireZeroOpen, got err=%v rep=%+v", err, repReqClearZeroOpen)
		}

		repReqClearNoZeroOpen, err := CheckFindingsHygiene(ctx, sfRepo, HygieneOptions{
			BaseRef:              "release/next",
			RequireZeroOpen:      false,
			RequireClearedActive: true,
			HomeDir:              home,
		})
		if err != nil || repReqClearNoZeroOpen.OK ||
			!strings.Contains(repReqClearNoZeroOpen.Check.Detail, "2 uncleared active finding row(s) in completed single-file ledger (open=0, closed=1, followup=1)") {
			t.Fatalf("expected FAIL for RequireClearedActive without RequireZeroOpen, got err=%v rep=%+v", err, repReqClearNoZeroOpen)
		}

		// 1c. Dropped-only + ClearActive: true passes on branch AND post-merge rollover on release/next.
		if _, err := CompleteBranch(ctx, sfRepo, CompleteOptions{
			Summary:     "Completed feat/hardening cleanly",
			ClearActive: true,
			HomeDir:     home,
			Now:         &now,
		}); err != nil {
			t.Fatalf("CompleteBranch(ClearActive:true): %v", err)
		}
		repBranchClean, err := CheckFindingsHygiene(ctx, sfRepo, HygieneOptions{
			BaseRef:              "release/next",
			RequireZeroOpen:      true,
			RequireCompleted:     true,
			RequireClearedActive: true,
			HomeDir:              home,
		})
		if err != nil || !repBranchClean.OK || repBranchClean.UnclearedActiveCount != 0 || len(repBranchClean.UnclearedActiveIDs) != 0 || repBranchClean.List.DroppedCount != 1 {
			t.Fatalf("expected PASS after ClearActive=true preserving Dropped row, got err=%v rep=%+v", err, repBranchClean)
		}

		// Commit completed cleared ledger, merge to release/next, start a fresh branch -> zero mixed-branch errors!
		runGitCmdForFindingsTest(t, sfRepo, "add", "docs/findings.md")
		runGitCmdForFindingsTest(t, sfRepo, "commit", "-m", "complete feat/hardening")
		runGitCmdForFindingsTest(t, sfRepo, "checkout", "release/next")
		runGitCmdForFindingsTest(t, sfRepo, "merge", "--no-ff", "feat/hardening", "-m", "merge feat/hardening")
		repRolloverBase, err := CheckFindingsHygiene(ctx, sfRepo, HygieneOptions{
			BaseRef: "release/next",
			HomeDir: home,
		})
		if err != nil || !repRolloverBase.OK || repRolloverBase.UnclearedActiveCount != 0 {
			t.Fatalf("expected post-merge release/next rollover PASS, got err=%v rep=%+v", err, repRolloverBase)
		}
		runGitCmdForFindingsTest(t, sfRepo, "checkout", "-b", "feat/next-pr")
		repNextBranch, err := CheckFindingsHygiene(ctx, sfRepo, HygieneOptions{
			BaseRef: "release/next",
			HomeDir: home,
		})
		if err != nil || !repNextBranch.OK || len(repNextBranch.List.MixedActiveBranches) != 0 {
			t.Fatalf("expected next branch after ClearActive merge to have zero mixed-branch failures, got err=%v rep=%+v", err, repNextBranch)
		}

		// 2. per_branch_dir: passes with Fixed / Open Follow-Up rows even when RequireClearedActive=true.
		pbRepo := newFindingsTestRepo(t, ctx, tmp, "hygiene_per_branch_dir", installer.InitOptions{
			Profile:      strPtr("strict"),
			DocsFindings: strPtr("docs/findings"),
			ScaffoldDocs: true,
		})
		initGitRepo(t, pbRepo, "main")
		runGitCmdForFindingsTest(t, pbRepo, "checkout", "-b", "feat/pb-keep")
		pbFile := filepath.Join(pbRepo, "docs", "findings", "feat-pb-keep.md")
		pbDoc := "# Sweep Log: `feat/pb-keep`\n\n" +
			"| Branch | Status | Notes |\n" +
			"| --- | --- | --- |\n" +
			"| `feat/pb-keep` | Completed | Done |\n\n" +
			"## Kept Findings\n\n" +
			"| ID | Status | Summary |\n" +
			"| --- | --- | --- |\n" +
			"| `PB-1` | Fixed | Fixed in branch |\n" +
			"| `PB-2` | Open Follow-Up | Follow up |\n" +
			"| `PB-3` | Dropped | Out of bar nit |\n"
		if err := os.WriteFile(pbFile, []byte(pbDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		repPB, err := CheckFindingsHygiene(ctx, pbRepo, HygieneOptions{
			BaseRef:              "main",
			RequireZeroOpen:      true,
			RequireCompleted:     true,
			RequireClearedActive: true,
			HomeDir:              home,
		})
		if err != nil || !repPB.OK || repPB.UnclearedActiveCount != 0 || len(repPB.UnclearedActiveIDs) != 0 {
			t.Fatalf("per_branch_dir should PASS with Fixed/Follow-Up rows even under RequireClearedActive=true, got err=%v rep=%+v", err, repPB)
		}

		// 3. Global external mode: fails when uncleared active rows exist, passes after ClearActive=true.
		extHome := filepath.Join(tmp, "hygiene_ext_clear_home")
		if err := os.MkdirAll(extHome, 0o755); err != nil {
			t.Fatal(err)
		}
		ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: extHome})
		if err != nil {
			t.Fatal(err)
		}
		ucOpts := config.DefaultUserConfigInitOptions()
		ucOpts.StateMode = "external"
		ucOpts.Force = true
		if _, err := config.WriteUserConfig(ucPath, ucOpts); err != nil {
			t.Fatal(err)
		}
		extRepo := filepath.Join(tmp, "hygiene_ext_clear_repo")
		if err := os.MkdirAll(extRepo, 0o755); err != nil {
			t.Fatal(err)
		}
		initGitRepo(t, extRepo, "feat/ext-branch")
		if _, err := RecordFinding(ctx, extRepo, RecordOptions{
			FindingID: "EXT-1",
			Status:    "Fixed",
			Summary:   "Fixed external finding",
			HomeDir:   extHome,
			Now:       &now,
		}); err != nil {
			t.Fatalf("RecordFinding external: %v", err)
		}
		repExtFail, err := CheckFindingsHygiene(ctx, extRepo, HygieneOptions{
			RequireZeroOpen:      true,
			RequireClearedActive: true,
			HomeDir:              extHome,
		})
		if err != nil || repExtFail.OK || repExtFail.UnclearedActiveCount != 1 {
			t.Fatalf("expected Global external uncleared active row FAIL, got err=%v rep=%+v", err, repExtFail)
		}
		if _, err := CompleteBranch(ctx, extRepo, CompleteOptions{
			Summary:     "Completed external branch",
			ClearActive: true,
			HomeDir:     extHome,
			Now:         &now,
		}); err != nil {
			t.Fatalf("CompleteBranch external: %v", err)
		}
		repExtPass, err := CheckFindingsHygiene(ctx, extRepo, HygieneOptions{
			RequireZeroOpen:      true,
			RequireCompleted:     true,
			RequireClearedActive: true,
			HomeDir:              extHome,
		})
		if err != nil || !repExtPass.OK || repExtPass.UnclearedActiveCount != 0 {
			t.Fatalf("expected Global external PASS after ClearActive=true, got err=%v rep=%+v", err, repExtPass)
		}

		// 4. light, disabled (docs.findings = ""), Global chat, and excluded skip cleanly with non-nil UnclearedActiveIDs.
		lightRepo := newFindingsTestRepo(t, ctx, tmp, "hygiene_clear_light", installer.InitOptions{
			Profile: strPtr("light"),
		})
		disRepo := newFindingsTestRepo(t, ctx, tmp, "hygiene_clear_disabled", installer.InitOptions{
			Profile:      strPtr("standard"),
			DocsFindings: strPtr(""),
		})
		chatRepo := filepath.Join(tmp, "hygiene_clear_chat")
		if err := os.MkdirAll(chatRepo, 0o755); err != nil {
			t.Fatal(err)
		}
		exclHome := filepath.Join(tmp, "hygiene_clear_excl_home")
		if err := os.MkdirAll(exclHome, 0o755); err != nil {
			t.Fatal(err)
		}
		exclUCPath, _ := config.UserConfigPath(config.ResolveOptions{HomeDir: exclHome})
		exclOpts := config.DefaultUserConfigInitOptions()
		exclOpts.ExcludePaths = []string{chatRepo}
		exclOpts.Force = true
		if _, err := config.WriteUserConfig(exclUCPath, exclOpts); err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name string
			repo string
			home string
		}{
			{"light", lightRepo, home},
			{"disabled", disRepo, home},
			{"global_chat", chatRepo, home},
			{"excluded", chatRepo, exclHome},
		} {
			r, err := CheckFindingsHygiene(ctx, tc.repo, HygieneOptions{
				RequireZeroOpen:      true,
				RequireCompleted:     true,
				RequireClearedActive: true,
				HomeDir:              tc.home,
			})
			if err != nil || !r.OK || r.UnclearedActiveIDs == nil || len(r.UnclearedActiveIDs) != 0 {
				t.Errorf("%s: expected clean skip with non-nil empty UnclearedActiveIDs, got err=%v rep=%+v", tc.name, err, r)
			}
		}
	})

	t.Run("DetachedHeadRequireCompletedFailClosed", func(t *testing.T) {
		repo := newFindingsTestRepo(t, ctx, tmp, "hygiene_detached_head", installer.InitOptions{
			Profile:      strPtr("strict"),
			ScaffoldDocs: true,
		})
		initGitRepo(t, repo, "main")
		runGitCmdForFindingsTest(t, repo, "checkout", "-b", "feat/detach")
		findingsPath := filepath.Join(repo, "docs", "findings.md")
		doc := "# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/detach` | Completed |\n\n" +
			"## Completed Branches\n\n| Branch | Completed | Summary |\n| --- | --- |\n| `feat/detach` | Dec 22, 2026 | Done |\n"
		if err := os.WriteFile(findingsPath, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmdForFindingsTest(t, repo, "add", "docs/findings.md")
		runGitCmdForFindingsTest(t, repo, "commit", "-m", "commit completed ledger")
		headRes, err := gitutil.RunGit(ctx, repo, "rev-parse", "HEAD")
		if err != nil {
			t.Fatalf("rev-parse HEAD: %v", err)
		}
		headSHA := strings.TrimSpace(headRes.Stdout)
		runGitCmdForFindingsTest(t, repo, "checkout", "--detach", headSHA)

		repDetached, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:          "main",
			RequireCompleted: true,
			HomeDir:          home,
		})
		if err != nil {
			t.Fatalf("CheckFindingsHygiene(detached HEAD): %v", err)
		}
		if repDetached.OK || !repDetached.MissingCompletionStamp || repDetached.Check.Status != checks.StatusFail ||
			!strings.Contains(repDetached.Check.Detail, "detached HEAD") {
			t.Fatalf("expected detached HEAD under RequireCompleted to fail closed, got %+v", repDetached)
		}

		// Explicit Branch: "HEAD" also fails closed even when attached to a named branch.
		runGitCmdForFindingsTest(t, repo, "checkout", "feat/detach")
		repHeadLit, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:          "main",
			Branch:           "HEAD",
			RequireCompleted: true,
			HomeDir:          home,
		})
		if err != nil {
			t.Fatalf("CheckFindingsHygiene(Branch=HEAD): %v", err)
		}
		if repHeadLit.OK || !repHeadLit.MissingCompletionStamp || repHeadLit.Check.Status != checks.StatusFail ||
			!strings.Contains(repHeadLit.Check.Detail, "detached HEAD") {
			t.Fatalf("expected explicit Branch=HEAD under RequireCompleted to fail closed, got %+v", repHeadLit)
		}
	})

	t.Run("CommitRefInspectionArchivesSymlinksAndPerBranch", func(t *testing.T) {
		repo := newFindingsTestRepo(t, ctx, tmp, "hygiene_commit_ref", installer.InitOptions{
			Profile:      strPtr("strict"),
			ScaffoldDocs: true,
		})
		initGitRepo(t, repo, "main")
		findingsPath := filepath.Join(repo, "docs", "findings.md")
		baseDoc := "# Findings & Sweep Log\n\n" +
			"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n" +
			"| `D-BASE-1` | Dropped | — | Dropped | Retained base drop |\n"
		if err := os.WriteFile(findingsPath, []byte(baseDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmdForFindingsTest(t, repo, "add", ".")
		runGitCmdForFindingsTest(t, repo, "commit", "-m", "base dropped")

		// Reject conflicting StagedOnly + CommitRef and invalid CommitRef syntax.
		if _, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			StagedOnly: true,
			CommitRef:  "HEAD",
			HomeDir:    home,
		}); err == nil {
			t.Fatal("expected StagedOnly + CommitRef to fail closed")
		}
		if _, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			CommitRef: "HEAD:evil",
			HomeDir:   home,
		}); err == nil {
			t.Fatal("expected CommitRef containing ':' to fail closed")
		}

		// Commit an Open, uncompleted findings.md on feat/commit-check, then overwrite working tree with a clean completed ledger.
		runGitCmdForFindingsTest(t, repo, "checkout", "-b", "feat/commit-check")
		dirtyCommitted := "# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/commit-check` | In progress |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n" +
			"| `R1-1` | Keep | Bug | Open | Unresolved committed bug |\n" +
			"| `D-BASE-1` | Dropped | — | Dropped | Retained base drop |\n"
		if err := os.WriteFile(findingsPath, []byte(dirtyCommitted), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmdForFindingsTest(t, repo, "add", "docs/findings.md")
		runGitCmdForFindingsTest(t, repo, "commit", "-m", "commit open findings")
		openRes, err := gitutil.RunGit(ctx, repo, "rev-parse", "HEAD")
		if err != nil {
			t.Fatalf("rev-parse HEAD: %v", err)
		}
		openSHA := strings.TrimSpace(openRes.Stdout)

		cleanCompleted := "# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/commit-check` | Completed |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n" +
			"| `D-BASE-1` | Dropped | — | Dropped | Retained base drop |\n\n" +
			"## Completed Branches\n\n| Branch | Completed | Summary |\n| --- | --- | --- |\n| `feat/commit-check` | Dec 22, 2026 | Clean |\n"
		if err := os.WriteFile(findingsPath, []byte(cleanCompleted), 0o644); err != nil {
			t.Fatal(err)
		}

		// CommitRef must inspect openSHA and ignore clean working-tree docs/findings.md.
		repOpen, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:              "main",
			CommitRef:            openSHA,
			Branch:               "feat/commit-check",
			RequireZeroOpen:      true,
			RequireCompleted:     true,
			RequireClearedActive: true,
			HomeDir:              home,
		})
		if err != nil {
			t.Fatalf("CheckFindingsHygiene(CommitRef=openSHA): %v", err)
		}
		if repOpen.OK || !strings.Contains(repOpen.Check.Detail, "1 open finding(s)") || !repOpen.MissingCompletionStamp {
			t.Fatalf("expected CommitRef to see committed open/uncompleted ledger, got %+v", repOpen)
		}

		// Committed archive retention: remove D-BASE-1 from active ledger in a commit.
		// Uncommitted working-tree archive must NOT satisfy CommitRef, whereas committed archive MUST.
		noDropDoc := "# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/commit-check` | Completed |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n" +
			"| — | — | — | — | None |\n\n" +
			"## Completed Branches\n\n| Branch | Completed | Summary |\n| --- | --- | --- |\n| `feat/commit-check` | Dec 22, 2026 | Clean |\n"
		if err := os.WriteFile(findingsPath, []byte(noDropDoc), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmdForFindingsTest(t, repo, "add", "docs/findings.md")
		runGitCmdForFindingsTest(t, repo, "commit", "-m", "drop removed without committed archive")
		missingArchRes, err := gitutil.RunGit(ctx, repo, "rev-parse", "HEAD")
		if err != nil {
			t.Fatalf("rev-parse HEAD: %v", err)
		}
		missingArchSHA := strings.TrimSpace(missingArchRes.Stdout)

		archiveFile := filepath.Join(repo, "docs", "findings", "archive", "2026-12.md")
		if err := os.MkdirAll(filepath.Dir(archiveFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(archiveFile, []byte("## Dropped Findings\n\n| ID | Status | Reason |\n| --- | --- | --- |\n| `D-BASE-1` | Dropped | Archived |\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		repMissingArch, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:   "main",
			CommitRef: missingArchSHA,
			Branch:    "feat/commit-check",
			HomeDir:   home,
		})
		if err != nil {
			t.Fatalf("CheckFindingsHygiene(missingArchSHA): %v", err)
		}
		if repMissingArch.OK || !reflect.DeepEqual(repMissingArch.DeletedDroppedIDs, []string{"D-BASE-1"}) {
			t.Fatalf("uncommitted working-tree archive must not satisfy CommitRef, got %+v", repMissingArch)
		}

		runGitCmdForFindingsTest(t, repo, "add", "docs/findings/archive/2026-12.md")
		runGitCmdForFindingsTest(t, repo, "commit", "-m", "commit archive")
		withArchRes, err := gitutil.RunGit(ctx, repo, "rev-parse", "HEAD")
		if err != nil {
			t.Fatalf("rev-parse HEAD: %v", err)
		}
		withArchSHA := strings.TrimSpace(withArchRes.Stdout)
		// Delete working-tree archive to prove CommitRef reads committed archive tree, not disk.
		if err := os.Remove(archiveFile); err != nil {
			t.Fatal(err)
		}
		repWithArch, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:              "main",
			CommitRef:            withArchSHA,
			Branch:               "feat/commit-check",
			RequireZeroOpen:      true,
			RequireCompleted:     true,
			RequireClearedActive: true,
			HomeDir:              home,
		})
		if err != nil || !repWithArch.OK || len(repWithArch.DeletedDroppedIDs) != 0 {
			t.Fatalf("committed archive should satisfy CommitRef even after working-tree removal, got err=%v rep=%+v", err, repWithArch)
		}

		// Committed 120000 symlink at docs/findings.md fails closed with fsutil.ErrSymlinkOrJunction.
		runGitCmdForFindingsTest(t, repo, "checkout", "-b", "feat/symlink-commit", "main")
		symTargetFile := filepath.Join(tmp, "sym_target.txt")
		if err := os.WriteFile(symTargetFile, []byte("/etc/passwd"), 0o644); err != nil {
			t.Fatal(err)
		}
		symBlobRes, err := gitutil.RunGit(ctx, repo, "hash-object", "-w", symTargetFile)
		if err != nil {
			t.Fatalf("hash-object symlink target: %v", err)
		}
		symBlobOID := strings.TrimSpace(symBlobRes.Stdout)
		runGitCmdForFindingsTest(t, repo, "update-index", "--add", "--cacheinfo", "120000,"+symBlobOID+",docs/findings.md")
		runGitCmdForFindingsTest(t, repo, "commit", "-m", "commit symlink findings")
		symRes, err := gitutil.RunGit(ctx, repo, "rev-parse", "HEAD")
		if err != nil {
			t.Fatalf("rev-parse HEAD: %v", err)
		}
		symSHA := strings.TrimSpace(symRes.Stdout)
		if _, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:   "main",
			CommitRef: symSHA,
			Branch:    "feat/symlink-commit",
			HomeDir:   home,
		}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("expected fsutil.ErrSymlinkOrJunction for committed 120000 symlink, got: %v", err)
		}

		// Per-branch directory mode in CommitRef (ignoring working-tree edits).
		pbRepo := newFindingsTestRepo(t, ctx, tmp, "hygiene_commit_ref_pb", installer.InitOptions{
			Profile:      strPtr("strict"),
			DocsFindings: strPtr("docs/findings"),
			ScaffoldDocs: true,
		})
		initGitRepo(t, pbRepo, "main")
		runGitCmdForFindingsTest(t, pbRepo, "checkout", "-b", "feat/pb-commit")
		pbFile := filepath.Join(pbRepo, "docs", "findings", "feat-pb-commit.md")
		pbCompleted := "# Sweep Log: `feat/pb-commit`\n\n| Branch | Status |\n| --- | --- |\n| `feat/pb-commit` | Completed |\n\n" +
			"## Kept Findings\n\n| ID | Status | Summary |\n| --- | --- |\n| `PB-1` | Fixed | Fixed in commit |\n"
		if err := os.WriteFile(pbFile, []byte(pbCompleted), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmdForFindingsTest(t, pbRepo, "add", ".")
		runGitCmdForFindingsTest(t, pbRepo, "commit", "-m", "commit completed per-branch ledger")
		pbCommitRes, err := gitutil.RunGit(ctx, pbRepo, "rev-parse", "HEAD")
		if err != nil {
			t.Fatalf("rev-parse HEAD: %v", err)
		}
		pbCommitSHA := strings.TrimSpace(pbCommitRes.Stdout)
		// Corrupt working tree with an Open row to prove CommitRef reads committed tree.
		if err := os.WriteFile(pbFile, []byte("# Sweep Log\n\n| ID | Status | Summary |\n| --- | --- | --- |\n| `PB-OPEN` | Open | Working tree noise |\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		repPBCommit, err := CheckFindingsHygiene(ctx, pbRepo, HygieneOptions{
			BaseRef:              "main",
			CommitRef:            pbCommitSHA,
			Branch:               "feat/pb-commit",
			RequireZeroOpen:      true,
			RequireCompleted:     true,
			RequireClearedActive: true,
			HomeDir:              home,
		})
		if err != nil || !repPBCommit.OK || repPBCommit.List == nil || repPBCommit.List.StorageMode != "per_branch_dir" {
			t.Fatalf("expected CommitRef per_branch_dir PASS ignoring working-tree edits, got err=%v rep=%+v", err, repPBCommit)
		}
	})

	t.Run("InjectedEnvAndPlatformGlobalExternal", func(t *testing.T) {
		extRepo := filepath.Join(tmp, "hygiene_injected_env_repo")
		if err := os.MkdirAll(extRepo, 0o755); err != nil {
			t.Fatal(err)
		}
		initGitRepo(t, extRepo, "feat/env-ext")

		envHome := filepath.Join(tmp, "hygiene_injected_home")
		xdgCfg := filepath.Join(tmp, "hygiene_xdg_config")
		xdgState := filepath.Join(tmp, "hygiene_xdg_state")
		for _, d := range []string{envHome, xdgCfg, xdgState} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		injEnv := map[string]string{
			"HOME":            envHome,
			"XDG_CONFIG_HOME": xdgCfg,
			"XDG_STATE_HOME":  xdgState,
		}
		resolveOpts := config.ResolveOptions{HomeDir: envHome, Env: injEnv, Platform: "linux"}
		ucPath, err := config.UserConfigPath(resolveOpts)
		if err != nil {
			t.Fatal(err)
		}
		ucOpts := config.DefaultUserConfigInitOptions()
		ucOpts.StateMode = "external"
		ucOpts.Force = true
		if _, err := config.WriteUserConfig(ucPath, ucOpts); err != nil {
			t.Fatal(err)
		}
		extDir, err := config.ExternalStateDir(extRepo, resolveOpts)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(extDir, 0o755); err != nil {
			t.Fatal(err)
		}
		extLedger := filepath.Join(extDir, "findings.md")
		if err := os.WriteFile(extLedger, []byte(
			"# Findings & Sweep Log\n\n## Active Branch Steps & Kept Findings\n\n| ID | Status | Summary |\n| --- | --- | --- |\n| `ENV-1` | Open | Open in injected XDG_STATE_HOME |\n",
		), 0o644); err != nil {
			t.Fatal(err)
		}

		resolvedXDGState, err := filepath.EvalSymlinks(xdgState)
		if err != nil {
			resolvedXDGState = xdgState
		}

		// ListFindings with injected Env/Platform must resolve ledger under xdgState.
		listRes, err := ListFindings(ctx, extRepo, ListOptions{
			HomeDir:  envHome,
			Env:      injEnv,
			Platform: "linux",
		})
		if err != nil || !listRes.Exists || listRes.OpenCount != 1 || !strings.HasPrefix(listRes.File, resolvedXDGState) {
			t.Fatalf("ListFindings did not honor injected Env/Platform: err=%v res=%+v", err, listRes)
		}

		// CheckFindingsHygiene with injected Env/Platform must detect the open finding in xdgState.
		hygRes, err := CheckFindingsHygiene(ctx, extRepo, HygieneOptions{
			RequireZeroOpen: true,
			HomeDir:         envHome,
			Env:             injEnv,
			Platform:        "linux",
		})
		if err != nil || hygRes.OK || hygRes.List == nil || !strings.HasPrefix(hygRes.List.File, resolvedXDGState) {
			t.Fatalf("CheckFindingsHygiene did not honor injected Env/Platform: err=%v res=%+v", err, hygRes)
		}
	})

	t.Run("SingleParseCompletionStampLFAndCRLF", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			eol  string
		}{
			{"LF", "\n"},
			{"CRLF", "\r\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sfRepo := newFindingsTestRepo(t, ctx, tmp, "hygiene_eol_sf_"+tc.name, installer.InitOptions{
					Profile:      strPtr("strict"),
					ScaffoldDocs: true,
				})
				sfDoc := strings.Join([]string{
					"# Findings & Sweep Log",
					"",
					"## Current Branch Overview",
					"",
					"| Branch | Status |",
					"| --- | --- |",
					"| `feat/eol` | Completed |",
					"",
					"## Active Branch Steps & Kept Findings",
					"",
					"| ID | Triage | Bar | Status | Summary |",
					"| --- | --- | --- | --- | --- |",
					"| `D-EOL-1` | Dropped | — | Dropped | Intentional |",
					"",
					"## Completed Branches",
					"",
					"| Branch | Completed | Summary |",
					"| --- | --- | --- |",
					"| `feat/eol` | Dec 22, 2026 | Done |",
					"",
				}, tc.eol)
				if err := os.WriteFile(filepath.Join(sfRepo, "docs", "findings.md"), []byte(sfDoc), 0o644); err != nil {
					t.Fatal(err)
				}
				sfRep, err := CheckFindingsHygiene(ctx, sfRepo, HygieneOptions{
					Branch:               "feat/eol",
					RequireZeroOpen:      true,
					RequireCompleted:     true,
					RequireClearedActive: true,
					HomeDir:              home,
				})
				if err != nil || !sfRep.OK || sfRep.MissingCompletionStamp {
					t.Fatalf("single_file %s completion check failed: err=%v rep=%+v", tc.name, err, sfRep)
				}

				pbRepo := newFindingsTestRepo(t, ctx, tmp, "hygiene_eol_pb_"+tc.name, installer.InitOptions{
					Profile:      strPtr("strict"),
					DocsFindings: strPtr("docs/findings"),
					ScaffoldDocs: true,
				})
				pbDoc := strings.Join([]string{
					"# Sweep Log: `feat/eol`",
					"",
					"| Branch | Status |",
					"| --- | --- |",
					"| `feat/eol` | Completed |",
					"",
					"## Kept Findings",
					"",
					"| ID | Status | Summary |",
					"| --- | --- | --- |",
					"| `PB-EOL-1` | Fixed | Done |",
					"",
				}, tc.eol)
				if err := os.WriteFile(filepath.Join(pbRepo, "docs", "findings", "feat-eol.md"), []byte(pbDoc), 0o644); err != nil {
					t.Fatal(err)
				}
				pbRep, err := CheckFindingsHygiene(ctx, pbRepo, HygieneOptions{
					Branch:               "feat/eol",
					RequireZeroOpen:      true,
					RequireCompleted:     true,
					RequireClearedActive: true,
					HomeDir:              home,
				})
				if err != nil || !pbRep.OK || pbRep.MissingCompletionStamp {
					t.Fatalf("per_branch_dir %s completion check failed: err=%v rep=%+v", tc.name, err, pbRep)
				}
			})
		}
	})

	t.Run("R2_1_CommitTreeIgnorecaseStickySymlinkAndArchives", func(t *testing.T) {
		t.Parallel()
		icTmp := t.TempDir()
		icHome := filepath.Join(icTmp, "home")
		if err := os.MkdirAll(icHome, 0o755); err != nil {
			t.Fatal(err)
		}

		gitEnvOut := func(dir string, extraEnv []string, stdin string, args ...string) string {
			t.Helper()
			cmd := exec.Command("git", args...)
			cmd.Dir = dir
			cmd.Env = append(append(os.Environ(), "GIT_TERMINAL_PROMPT=0",
				"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
				"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
			), extraEnv...)
			if stdin != "" {
				cmd.Stdin = strings.NewReader(stdin)
			}
			var stdout, stderr strings.Builder
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("git %v failed: %v\nstdout=%s\nstderr=%s", args, err, stdout.String(), stderr.String())
			}
			return strings.TrimSpace(stdout.String())
		}
		hashBlob := func(dir, content string) string {
			t.Helper()
			return gitEnvOut(dir, nil, content, "-c", "core.autocrlf=false", "hash-object", "--no-filters", "-w", "--stdin")
		}
		// commitSyntheticTree creates a commit directly in the object DB using an isolated
		// GIT_INDEX_FILE with core.ignorecase=false so colliding/mixed-case tree entries
		// work identically across Linux, macOS, and Windows.
		commitSyntheticTree := func(dir, parentSHA, msg string, entries [][3]string) string {
			t.Helper()
			idxFile := filepath.Join(t.TempDir(), "synthetic.index")
			env := []string{"GIT_INDEX_FILE=" + idxFile}
			for _, ent := range entries {
				gitEnvOut(dir, env, "", "-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", ent[0]+","+ent[1]+","+ent[2])
			}
			treeOID := gitEnvOut(dir, env, "", "write-tree")
			commitArgs := []string{"commit-tree", treeOID, "-m", msg}
			if parentSHA != "" {
				commitArgs = append(commitArgs, "-p", parentSHA)
			}
			return gitEnvOut(dir, nil, "", commitArgs...)
		}

		openDoc := "# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/ic` | In progress |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n" +
			"| `IC-OPEN-1` | Keep | Bug | Open | Unresolved case-mismatched bug |\n" +
			"| `D-IC-1` | Dropped | — | Dropped | Intentional baseline drop |\n"
		cleanCompletedDoc := "# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/ic` | Completed |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n" +
			"| `D-IC-1` | Dropped | — | Dropped | Intentional baseline drop |\n\n" +
			"## Completed Branches\n\n| Branch | Completed | Summary |\n| --- | --- | --- |\n| `feat/ic` | Dec 22, 2026 | Clean |\n"
		deletedDropDoc := "# Findings & Sweep Log\n\n" +
			"## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/ic` | Completed |\n\n" +
			"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n" +
			"| — | — | — | — | None |\n\n" +
			"## Completed Branches\n\n| Branch | Completed | Summary |\n| --- | --- | --- |\n| `feat/ic` | Dec 22, 2026 | Clean |\n"
		archiveWithDrop := "## Dropped Findings\n\n| ID | Status | Reason |\n| --- | --- | --- |\n| `D-IC-1` | Dropped | Archived drop |\n"
		baseDroppedDoc := "# Findings & Sweep Log\n\n" +
			"## Active Branch Steps & Kept Findings\n\n| ID | Triage | Bar | Status | Summary |\n| --- | --- | --- | --- | --- |\n" +
			"| `D-IC-1` | Dropped | — | Dropped | Intentional baseline drop |\n"

		repo := newFindingsTestRepo(t, ctx, icTmp, "r2_1_ignorecase", installer.InitOptions{
			Profile:      strPtr("strict"),
			ScaffoldDocs: false,
		})
		initGitRepo(t, repo, "main")
		runGitCmdForFindingsTest(t, repo, "config", "core.ignorecase", "true")

		tomlBytes, err := os.ReadFile(filepath.Join(repo, ".stewardkit.toml"))
		if err != nil {
			t.Fatal(err)
		}
		tomlOID := hashBlob(repo, string(tomlBytes))
		baseDropOID := hashBlob(repo, baseDroppedDoc)
		openOID := hashBlob(repo, openDoc)
		cleanOID := hashBlob(repo, cleanCompletedDoc)
		delDropOID := hashBlob(repo, deletedDropDoc)
		archOID := hashBlob(repo, archiveWithDrop)
		symOID := hashBlob(repo, "/etc/passwd")

		// Seed main with a case-mismatched base ledger at Docs/Findings.md containing D-IC-1.
		mainParent := gitEnvOut(repo, nil, "", "rev-parse", "HEAD")
		baseCommitSHA := commitSyntheticTree(repo, mainParent, "base case-mismatched dropped ledger", [][3]string{
			{"100644", tomlOID, ".stewardkit.toml"},
			{"100644", baseDropOID, "Docs/Findings.md"},
		})
		gitEnvOut(repo, nil, "", "update-ref", "refs/heads/main", baseCommitSHA)

		// 1. Case-mismatched committed ledgers (Docs/findings.md and docs/Findings.md) fail hygiene on Open/uncompleted findings.
		for _, ledgerPath := range []string{"Docs/findings.md", "docs/Findings.md"} {
			sha := commitSyntheticTree(repo, baseCommitSHA, "open "+ledgerPath, [][3]string{
				{"100644", tomlOID, ".stewardkit.toml"},
				{"100644", openOID, ledgerPath},
			})
			rep, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
				BaseRef:              "main",
				CommitRef:            sha,
				Branch:               "feat/ic",
				RequireZeroOpen:      true,
				RequireCompleted:     true,
				RequireClearedActive: true,
				HomeDir:              icHome,
			})
			if err != nil {
				t.Fatalf("CheckFindingsHygiene(%s): unexpected err=%v", ledgerPath, err)
			}
			if rep.OK || !strings.Contains(rep.Check.Detail, "1 open finding(s)") || !rep.MissingCompletionStamp {
				t.Fatalf("expected FAIL with 1 open finding & missing completion stamp for %s, got %+v", ledgerPath, rep)
			}
		}

		// 2. Case-mismatched base-commit ledger (Docs/Findings.md on main) catches deleted committed Dropped row D-IC-1.
		delDropSHA := commitSyntheticTree(repo, baseCommitSHA, "delete dropped without archive", [][3]string{
			{"100644", tomlOID, ".stewardkit.toml"},
			{"100644", delDropOID, "Docs/findings.md"},
		})
		repDelDrop, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:              "main",
			CommitRef:            delDropSHA,
			Branch:               "feat/ic",
			RequireZeroOpen:      true,
			RequireCompleted:     true,
			RequireClearedActive: true,
			HomeDir:              icHome,
		})
		if err != nil {
			t.Fatalf("CheckFindingsHygiene(deleted drop): unexpected err=%v", err)
		}
		if repDelDrop.OK || !reflect.DeepEqual(repDelDrop.DeletedDroppedIDs, []string{"D-IC-1"}) {
			t.Fatalf("expected DeletedDroppedIDs=[D-IC-1] against case-mismatched base ledger, got %+v", repDelDrop)
		}

		// Nonexistent BaseRef still degrades gracefully when CommitRef ledger is clean.
		cleanSHA := commitSyntheticTree(repo, baseCommitSHA, "clean completed", [][3]string{
			{"100644", tomlOID, ".stewardkit.toml"},
			{"100644", cleanOID, "Docs/findings.md"},
		})
		repMissingBase, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:              "nonexistent-base-ref",
			CommitRef:            cleanSHA,
			Branch:               "feat/ic",
			RequireZeroOpen:      true,
			RequireCompleted:     true,
			RequireClearedActive: true,
			HomeDir:              icHome,
		})
		if err != nil || !repMissingBase.OK {
			t.Fatalf("nonexistent BaseRef should degrade gracefully, got err=%v rep=%+v", err, repMissingBase)
		}

		// 3. Committed 120000 symlinks (standalone AND colliding with clean exact-case docs/findings.md) fail closed with ErrSymlinkOrJunction.
		symlinkCases := []struct {
			name    string
			entries [][3]string
		}{
			{
				name: "standalone_Docs_symlink",
				entries: [][3]string{
					{"100644", tomlOID, ".stewardkit.toml"},
					{"120000", symOID, "Docs"},
				},
			},
			{
				name: "standalone_docs_Findings_symlink",
				entries: [][3]string{
					{"100644", tomlOID, ".stewardkit.toml"},
					{"120000", symOID, "docs/Findings.md"},
				},
			},
			{
				name: "colliding_Docs_symlink_and_clean_exact_case",
				entries: [][3]string{
					{"100644", tomlOID, ".stewardkit.toml"},
					{"120000", symOID, "Docs"},
					{"100644", cleanOID, "docs/findings.md"},
				},
			},
			{
				name: "colliding_docs_Findings_symlink_and_clean_exact_case",
				entries: [][3]string{
					{"100644", tomlOID, ".stewardkit.toml"},
					{"100644", cleanOID, "docs/findings.md"},
					{"120000", symOID, "docs/Findings.md"},
				},
			},
		}
		for _, tc := range symlinkCases {
			sha := commitSyntheticTree(repo, baseCommitSHA, tc.name, tc.entries)
			_, symErr := CheckFindingsHygiene(ctx, repo, HygieneOptions{
				BaseRef:   "main",
				CommitRef: sha,
				Branch:    "feat/ic",
				HomeDir:   icHome,
			})
			var fe *FindingsError
			if !errors.As(symErr, &fe) || !errors.Is(symErr, fsutil.ErrSymlinkOrJunction) {
				t.Fatalf("%s: expected *FindingsError wrapping ErrSymlinkOrJunction, got %v", tc.name, symErr)
			}
		}

		// Base commit with colliding 120000 symlink also fails closed in resolveBaseBlobOID.
		badBaseSymSHA := commitSyntheticTree(repo, mainParent, "base colliding symlink", [][3]string{
			{"100644", tomlOID, ".stewardkit.toml"},
			{"100644", baseDropOID, "docs/findings.md"},
			{"120000", symOID, "docs/Findings.md"},
		})
		if _, baseSymErr := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			DiffBase:  badBaseSymSHA,
			CommitRef: cleanSHA,
			Branch:    "feat/ic",
			HomeDir:   icHome,
		}); !errors.Is(baseSymErr, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("colliding base-commit symlink err = %v, want ErrSymlinkOrJunction", baseSymErr)
		}

		// Ambiguous non-symlink case collision fails closed with FindingsError.
		ambigSHA := commitSyntheticTree(repo, baseCommitSHA, "ambiguous non-symlink", [][3]string{
			{"100644", tomlOID, ".stewardkit.toml"},
			{"100644", cleanOID, "docs/findings.md"},
			{"100644", openOID, "docs/Findings.md"},
		})
		_, ambigErr := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:   "main",
			CommitRef: ambigSHA,
			Branch:    "feat/ic",
			HomeDir:   icHome,
		})
		var ambigFE *FindingsError
		if !errors.As(ambigErr, &ambigFE) || !strings.Contains(ambigErr.Error(), "ambiguous case-colliding") {
			t.Fatalf("ambiguous case-colliding entries err = %v, want *FindingsError mentioning ambiguous case-colliding", ambigErr)
		}

		// 4. Case-mismatched committed archives preserve Dropped IDs, skip 040000 decoy dir at single-file archive path, and reject symlinked archive dirs.
		singleArchSHA := commitSyntheticTree(repo, baseCommitSHA, "case-mismatched single archive", [][3]string{
			{"100644", tomlOID, ".stewardkit.toml"},
			{"100644", delDropOID, "Docs/findings.md"},
			{"100644", archOID, "Docs/findings-archive.md"},
		})
		repSingleArch, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:              "main",
			CommitRef:            singleArchSHA,
			Branch:               "feat/ic",
			RequireZeroOpen:      true,
			RequireCompleted:     true,
			RequireClearedActive: true,
			HomeDir:              icHome,
		})
		if err != nil || !repSingleArch.OK || len(repSingleArch.DeletedDroppedIDs) != 0 {
			t.Fatalf("case-mismatched Docs/findings-archive.md should preserve D-IC-1, got err=%v rep=%+v", err, repSingleArch)
		}

		dirArchSHA := commitSyntheticTree(repo, baseCommitSHA, "case-mismatched dir archive", [][3]string{
			{"100644", tomlOID, ".stewardkit.toml"},
			{"100644", delDropOID, "Docs/findings.md"},
			{"100644", archOID, "Docs/findings/archive/2026-12.md"},
		})
		repDirArch, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:              "main",
			CommitRef:            dirArchSHA,
			Branch:               "feat/ic",
			RequireZeroOpen:      true,
			RequireCompleted:     true,
			RequireClearedActive: true,
			HomeDir:              icHome,
		})
		if err != nil || !repDirArch.OK || len(repDirArch.DeletedDroppedIDs) != 0 {
			t.Fatalf("case-mismatched Docs/findings/archive/2026-12.md should preserve D-IC-1, got err=%v rep=%+v", err, repDirArch)
		}

		// 040000 directory at Docs/findings-archive.md is skipped gracefully (does not error, does not clear D-IC-1).
		decoyDirArchSHA := commitSyntheticTree(repo, baseCommitSHA, "decoy dir at single archive path", [][3]string{
			{"100644", tomlOID, ".stewardkit.toml"},
			{"100644", delDropOID, "Docs/findings.md"},
			{"100644", archOID, "Docs/findings-archive.md/decoy.md"},
		})
		repDecoyDir, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:   "main",
			CommitRef: decoyDirArchSHA,
			Branch:    "feat/ic",
			HomeDir:   icHome,
		})
		if err != nil {
			t.Fatalf("040000 directory at Docs/findings-archive.md should skip gracefully without error, got err=%v", err)
		}
		if repDecoyDir.OK || !reflect.DeepEqual(repDecoyDir.DeletedDroppedIDs, []string{"D-IC-1"}) {
			t.Fatalf("decoy dir at Docs/findings-archive.md must not clear D-IC-1, got %+v", repDecoyDir)
		}

		// Symlinked archive directory (Docs/findings/Archive 120000) fails closed with ErrSymlinkOrJunction.
		symArchDirSHA := commitSyntheticTree(repo, baseCommitSHA, "symlinked archive dir", [][3]string{
			{"100644", tomlOID, ".stewardkit.toml"},
			{"100644", delDropOID, "Docs/findings.md"},
			{"120000", symOID, "Docs/findings/Archive"},
		})
		if _, symArchDirErr := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:   "main",
			CommitRef: symArchDirSHA,
			Branch:    "feat/ic",
			HomeDir:   icHome,
		}); !errors.Is(symArchDirErr, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("symlinked archive dir Docs/findings/Archive err = %v, want ErrSymlinkOrJunction", symArchDirErr)
		}

		// 5. Monorepo subpath (SubDir/docs/findings.md invoked from subdir) under core.ignorecase=true.
		monoTop := filepath.Join(icTmp, "r2_1_monorepo")
		monoSub := filepath.Join(monoTop, "subdir")
		if err := os.MkdirAll(monoSub, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := installer.InitRepo(ctx, monoSub, installer.InitOptions{
			Profile:      strPtr("strict"),
			ScaffoldDocs: false,
		}); err != nil {
			t.Fatalf("InitRepo monorepo subdir: %v", err)
		}
		initGitRepo(t, monoTop, "main")
		runGitCmdForFindingsTest(t, monoTop, "config", "core.ignorecase", "true")
		monoMainParent := gitEnvOut(monoTop, nil, "", "rev-parse", "HEAD")
		monoTomlBytes, err := os.ReadFile(filepath.Join(monoSub, ".stewardkit.toml"))
		if err != nil {
			t.Fatal(err)
		}
		monoTomlOID := hashBlob(monoTop, string(monoTomlBytes))
		monoOpenOID := hashBlob(monoTop, openDoc)
		monoCommitSHA := commitSyntheticTree(monoTop, monoMainParent, "monorepo mixed-case subdir open findings", [][3]string{
			{"100644", monoTomlOID, "SubDir/.stewardkit.toml"},
			{"100644", monoOpenOID, "SubDir/docs/findings.md"},
		})
		repMono, err := CheckFindingsHygiene(ctx, monoSub, HygieneOptions{
			BaseRef:              "main",
			CommitRef:            monoCommitSHA,
			Branch:               "feat/ic",
			RequireZeroOpen:      true,
			RequireCompleted:     true,
			RequireClearedActive: true,
			HomeDir:              icHome,
		})
		if err != nil {
			t.Fatalf("monorepo CheckFindingsHygiene(SubDir/docs/findings.md): unexpected err=%v", err)
		}
		if repMono.OK || !strings.Contains(repMono.Check.Detail, "1 open finding(s)") || !repMono.MissingCompletionStamp {
			t.Fatalf("monorepo SubDir/docs/findings.md expected FAIL with open finding + missing completion, got %+v", repMono)
		}
	})

	t.Run("PRE200_SEC_3_5_StagedMissingBlobAndAncestorSymlinks", func(t *testing.T) {
		secTmp, secHome := newTempHome(t)
		repo := newFindingsTestRepo(t, ctx, secTmp, "sec_staged", installer.InitOptions{
			Profile:      strPtr("standard"),
			ScaffoldDocs: false,
		})
		initGitRepo(t, repo, "main")

		gitOut := func(stdin string, args ...string) string {
			t.Helper()
			cmd := exec.Command("git", args...)
			cmd.Dir = repo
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
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
			}
			return strings.TrimSpace(string(out))
		}
		hashBlob := func(content string) string {
			t.Helper()
			return gitOut(content, "-c", "core.autocrlf=false", "hash-object", "--no-filters", "-w", "--stdin")
		}

		// 1. PRE200-SEC-5: Staged docs/findings.md referencing a missing blob OID fails closed with ErrStagedBlobMissing.
		missingOID := "1111111111111111111111111111111111111111"
		gitOut("", "update-index", "--add", "--cacheinfo", "100644,"+missingOID+",docs/findings.md")
		if _, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:    "main",
			StagedOnly: true,
			HomeDir:    secHome,
		}); !errors.Is(err, gitutil.ErrStagedBlobMissing) {
			t.Fatalf("PRE200-SEC-5 missing staged blob OID err = %v, want ErrStagedBlobMissing", err)
		}
		gitOut("", "rm", "--cached", "docs/findings.md")

		// 2. PRE200-SEC-3: Staged 120000 ancestor symlink at `docs` fails closed with ErrSymlinkOrJunction.
		symOID := hashBlob("../../etc")
		cleanDoc := "# Findings & Sweep Log\n\n## Current Branch Overview\n\n| Branch | Status |\n| --- | --- |\n| `feat/sec` | Completed |\n\n## Completed Branches\n\n| Branch | Completed | Summary |\n| --- | --- | --- |\n| `feat/sec` | Dec 22, 2026 | Clean |\n"
		cleanOID := hashBlob(cleanDoc)

		gitOut("", "config", "core.ignorecase", "false")
		gitOut("", "update-index", "--add", "--cacheinfo", "120000,"+symOID+",docs")
		if _, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:    "main",
			StagedOnly: true,
			HomeDir:    secHome,
		}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("PRE200-SEC-3 staged 120000 ancestor `docs` err = %v, want ErrSymlinkOrJunction", err)
		}
		gitOut("", "rm", "--cached", "docs")

		// 3. PRE200-SEC-3: Under core.ignorecase=true, colliding 120000 `Docs` alongside clean `docs/findings.md`
		// fails closed with ErrSymlinkOrJunction.
		gitOut("", "config", "core.ignorecase", "true")
		gitOut("", "-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", "100644,"+cleanOID+",docs/findings.md")
		gitOut("", "-c", "core.ignorecase=false", "update-index", "--add", "--cacheinfo", "120000,"+symOID+",Docs")
		if _, err := CheckFindingsHygiene(ctx, repo, HygieneOptions{
			BaseRef:    "main",
			StagedOnly: true,
			HomeDir:    secHome,
		}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("PRE200-SEC-3 core.ignorecase=true colliding `Docs` 120000 + clean `docs/findings.md` err = %v, want ErrSymlinkOrJunction", err)
		}
	})
}

func TestHasOpenSecurityFindingAndActiveLedger(t *testing.T) {
	t.Parallel()

	t.Run("HasOpenSecurityFinding", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name  string
			items []FindingItem
			want  bool
		}{
			{
				name:  "empty",
				items: nil,
				want:  false,
			},
			{
				name: "closed_and_dropped_security_ignored",
				items: []FindingItem{
					{ID: "SEC-1", Bar: "#3", Summary: "security issue", Category: "closed"},
					{ID: "SEC-2", Bar: "safety", Summary: "security bypass", Category: "dropped"},
				},
				want: false,
			},
			{
				name: "open_bar_hash3",
				items: []FindingItem{
					{ID: "R1-1", Bar: "#3", Summary: "path check", Category: "open"},
				},
				want: true,
			},
			{
				name: "open_bar_3_with_delim",
				items: []FindingItem{
					{ID: "R1-1", Bar: "Bar #3: bypass", Summary: "check", Category: "open"},
				},
				want: true,
			},
			{
				name: "open_bar_safety_and_security",
				items: []FindingItem{
					{ID: "R1-1", Bar: "Safety bypass", Summary: "check", Category: "open"},
				},
				want: true,
			},
			{
				name: "followup_bar_security",
				items: []FindingItem{
					{ID: "R1-1", Bar: "Security gate", Summary: "follow up", Category: "followup"},
				},
				want: true,
			},
			{
				name: "open_bar_non_matching_prefix_30",
				items: []FindingItem{
					{ID: "R1-1", Bar: "30", Summary: "unrelated", Category: "open"},
				},
				want: false,
			},
			{
				name: "open_id_sec_dash",
				items: []FindingItem{
					{ID: "SEC-12", Bar: "#1", Summary: "bug", Category: "open"},
				},
				want: true,
			},
			{
				name: "open_id_sec_digit",
				items: []FindingItem{
					{ID: "SEC1", Bar: "#1", Summary: "bug", Category: "open"},
				},
				want: true,
			},
			{
				name: "followup_id_suffix_sec",
				items: []FindingItem{
					{ID: "R2-SEC", Bar: "#1", Summary: "bug", Category: "followup"},
				},
				want: true,
			},
			{
				name: "open_id_non_matching_section",
				items: []FindingItem{
					{ID: "SECTION-1", Bar: "#1", Summary: "bug", Category: "open"},
				},
				want: false,
			},
			{
				name: "open_summary_security",
				items: []FindingItem{
					{ID: "R1-4", Bar: "#1", Summary: "Hardening security boundary", Category: "open"},
				},
				want: true,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				if got := HasOpenSecurityFinding(tc.items); got != tc.want {
					t.Errorf("HasOpenSecurityFinding(%+v) = %v, want %v", tc.items, got, tc.want)
				}
			})
		}
	})

	t.Run("HasActiveLedger", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			cfg  *config.Config
			want bool
		}{
			{
				name: "nil_config",
				cfg:  nil,
				want: false,
			},
			{
				name: "project_with_findings",
				cfg: &config.Config{
					Mode: config.ModeProject,
					Docs: config.DocsConfig{Findings: "docs/findings.md"},
				},
				want: true,
			},
			{
				name: "project_empty_findings",
				cfg: &config.Config{
					Mode: config.ModeProject,
					Docs: config.DocsConfig{Findings: "   "},
				},
				want: false,
			},
			{
				name: "global_external",
				cfg: &config.Config{
					Mode:        config.ModeGlobal,
					Projectless: config.ProjectlessConfig{StateMode: "external"},
				},
				want: true,
			},
			{
				name: "global_chat",
				cfg: &config.Config{
					Mode:        config.ModeGlobal,
					Projectless: config.ProjectlessConfig{StateMode: "chat"},
				},
				want: false,
			},
			{
				name: "excluded",
				cfg: &config.Config{
					Mode:        config.ModeExcluded,
					Docs:        config.DocsConfig{Findings: "docs/findings.md"},
					Projectless: config.ProjectlessConfig{StateMode: "external"},
				},
				want: false,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				if got := HasActiveLedger(tc.cfg); got != tc.want {
					t.Errorf("HasActiveLedger(%+v) = %v, want %v", tc.cfg, got, tc.want)
				}
			})
		}
	})
}
