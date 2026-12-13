package gitutil

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func initTestRepo(t *testing.T, defaultBranch string) string {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()

	run := func(args ...string) {
		t.Helper()
		res, err := RunGit(ctx, dir, args...)
		if err != nil {
			t.Fatalf("git %v failed: %v (stderr: %s)", args, err, res.Stderr)
		}
	}

	run("init", "-b", defaultBranch)
	run("config", "user.name", "StewardKit Test")
	run("config", "user.email", "test@stewardkit.local")
	run("config", "commit.gpgsign", "false")

	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Test Repo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "README.md")
	run("commit", "-m", "initial commit")
	return dir
}

func TestGitRepoHelpersEndToEnd(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	dir := initTestRepo(t, "main")

	// RepoRoot from repo root and nested subdirectory
	sub := filepath.Join(dir, "nested", "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	rootFromSub, err := RepoRoot(ctx, sub)
	if err != nil {
		t.Fatalf("RepoRoot(sub) failed: %v", err)
	}
	wantRoot, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	gotRootResolved, err := filepath.EvalSymlinks(rootFromSub)
	if err != nil {
		t.Fatal(err)
	}
	if gotRootResolved != wantRoot {
		t.Fatalf("RepoRoot(sub) = %q, want %q", gotRootResolved, wantRoot)
	}

	// Non-git directory returns ErrNotGitRepo
	nonGit := t.TempDir()
	if _, err := RepoRoot(ctx, nonGit); !errors.Is(err, ErrNotGitRepo) {
		t.Fatalf("RepoRoot(nonGit) err = %v, want ErrNotGitRepo", err)
	}
	if _, err := InferDefaultBranch(ctx, nonGit); !errors.Is(err, ErrNotGitRepo) {
		t.Fatalf("InferDefaultBranch(nonGit) err = %v, want ErrNotGitRepo", err)
	}

	// CurrentBranch & HeadSHA & IsWorkingTreeClean
	branch, err := CurrentBranch(ctx, dir)
	if err != nil || branch != "main" {
		t.Fatalf("CurrentBranch = (%q, %v), want (main, nil)", branch, err)
	}
	baseSHA, err := HeadSHA(ctx, dir)
	if err != nil || len(baseSHA) < 40 {
		t.Fatalf("HeadSHA = (%q, %v), want 40+ char hex SHA", baseSHA, err)
	}
	clean, err := IsWorkingTreeClean(ctx, dir)
	if err != nil || !clean {
		t.Fatalf("IsWorkingTreeClean = (%v, %v), want (true, nil)", clean, err)
	}

	// InferDefaultBranch -> local main
	inferred, err := InferDefaultBranch(ctx, dir)
	if err != nil || inferred != "main" {
		t.Fatalf("InferDefaultBranch(main) = (%q, %v), want (main, nil)", inferred, err)
	}

	// HasRemote false before adding origin, true after
	hasOrigin, err := HasRemote(ctx, dir, "origin")
	if err != nil || hasOrigin {
		t.Fatalf("HasRemote(origin) before add = (%v, %v), want (false, nil)", hasOrigin, err)
	}
	if _, err := RunGit(ctx, dir, "remote", "add", "origin", "https://example.invalid/repo.git"); err != nil {
		t.Fatal(err)
	}
	hasOrigin, err = HasRemote(ctx, dir, "origin")
	if err != nil || !hasOrigin {
		t.Fatalf("HasRemote(origin) after add = (%v, %v), want (true, nil)", hasOrigin, err)
	}

	// Create remote-tracking ref and origin/HEAD symbolic ref to test NormalizeBaseBranchName & InferDefaultBranch
	if _, err := RunGit(ctx, dir, "update-ref", "refs/remotes/origin/release/next", baseSHA); err != nil {
		t.Fatal(err)
	}
	if _, err := RunGit(ctx, dir, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/release/next"); err != nil {
		t.Fatal(err)
	}
	inferred, err = InferDefaultBranch(ctx, dir)
	if err != nil || inferred != "release/next" {
		t.Fatalf("InferDefaultBranch(origin/HEAD) = (%q, %v), want (release/next, nil)", inferred, err)
	}
	norm, err := NormalizeBaseBranchName(ctx, dir, "origin/HEAD")
	if err != nil || norm != "release/next" {
		t.Fatalf("NormalizeBaseBranchName(origin/HEAD) = (%q, %v), want (release/next, nil)", norm, err)
	}
	norm, err = NormalizeBaseBranchName(ctx, dir, "refs/heads/main")
	if err != nil || norm != "main" {
		t.Fatalf("NormalizeBaseBranchName(refs/heads/main) = (%q, %v), want (main, nil)", norm, err)
	}

	// Create feature branch with changes + excluded path
	if _, err := RunGit(ctx, dir, "checkout", "-b", "feat/demo"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "docs", "nits"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.go"), []byte("package app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docs", "nits", "style.md"), []byte("# Nits\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docs", "findings.md"), []byte("# Findings\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Dirty tree check + StagedFiles
	clean, err = IsWorkingTreeClean(ctx, dir)
	if err != nil || clean {
		t.Fatalf("IsWorkingTreeClean(untracked) = (%v, %v), want (false, nil)", clean, err)
	}
	if _, err := RunGit(ctx, dir, "add", "app.go", "docs/nits/style.md", "docs/findings.md"); err != nil {
		t.Fatal(err)
	}
	staged, err := StagedFiles(ctx, dir)
	if err != nil {
		t.Fatalf("StagedFiles failed: %v", err)
	}
	wantStaged := []string{"app.go", "docs/findings.md", "docs/nits/style.md"}
	if !slices.Equal(staged, wantStaged) {
		t.Fatalf("StagedFiles = %v, want %v", staged, wantStaged)
	}

	if _, err := RunGit(ctx, dir, "commit", "-m", "add feature and docs"); err != nil {
		t.Fatal(err)
	}

	// ChangedFiles, DiffStat, Diff (with excludePaths)
	changed, err := ChangedFiles(ctx, dir, "main")
	if err != nil {
		t.Fatalf("ChangedFiles failed: %v", err)
	}
	if !slices.Equal(changed, wantStaged) {
		t.Fatalf("ChangedFiles = %v, want %v", changed, wantStaged)
	}

	stat, err := DiffStat(ctx, dir, "main")
	if err != nil {
		t.Fatalf("DiffStat failed: %v", err)
	}
	if !strings.Contains(stat, "app.go") {
		t.Fatalf("DiffStat missing app.go: %q", stat)
	}

	diffAll, err := Diff(ctx, dir, "main")
	if err != nil {
		t.Fatalf("Diff(all) failed: %v", err)
	}
	if !strings.Contains(diffAll, "a/app.go") || !strings.Contains(diffAll, "docs/findings.md") || !strings.Contains(diffAll, "docs/nits/style.md") {
		t.Fatalf("Diff(all) missing expected files: %q", diffAll)
	}

	diffFiltered, err := Diff(ctx, dir, "main", "docs/findings.md", "docs/nits")
	if err != nil {
		t.Fatalf("Diff(filtered) failed: %v", err)
	}
	if !strings.Contains(diffFiltered, "b/app.go") {
		t.Fatalf("Diff(filtered) missing app.go: %q", diffFiltered)
	}
	if strings.Contains(diffFiltered, "docs/findings.md") || strings.Contains(diffFiltered, "docs/nits/style.md") {
		t.Fatalf("Diff(filtered) failed to exclude exempt paths: %q", diffFiltered)
	}
}

func TestInferDefaultBranchMasterFallback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	dir := initTestRepo(t, "master")
	got, err := InferDefaultBranch(ctx, dir)
	if err != nil || got != "master" {
		t.Fatalf("InferDefaultBranch(master) = (%q, %v), want (master, nil)", got, err)
	}
}

func TestValidateGitRefRejectsOptionInjection(t *testing.T) {
	t.Parallel()

	badRefs := []string{
		"",
		"--upload-pack=evil",
		"-main",
		"main branch",
		"main\nHEAD",
		"main\x00",
	}
	for _, ref := range badRefs {
		if err := ValidateGitRef(ref); !errors.Is(err, ErrInvalidRef) {
			t.Errorf("ValidateGitRef(%q) err = %v, want ErrInvalidRef", ref, err)
		}
	}

	if err := ValidateGitRef("release/next"); err != nil {
		t.Errorf("ValidateGitRef(release/next) unexpected error: %v", err)
	}
}

func TestMatchBlockedStagedGlobs(t *testing.T) {
	t.Parallel()

	defaultPatterns := []string{
		".env",
		".env.*",
		"!.env.example",
		".stewardkit.local.toml",
		"*.db",
		"*.sqlite",
		"*.sqlite3",
		"*.pem",
		"*.key",
	}

	paths := []string{
		".env",
		".env.local",
		"sub/.env.prod",
		".env.example",
		"sub/.env.example",
		".stewardkit.local.toml",
		"data/app.db",
		"certs/server.PEM",
		"README.md",
		"src/main.go",
	}

	got := MatchBlockedStagedGlobs(paths, defaultPatterns)
	want := []string{
		".env",
		".env.local",
		"sub/.env.prod",
		".stewardkit.local.toml",
		"data/app.db",
		"certs/server.PEM",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("MatchBlockedStagedGlobs() = %v, want %v", got, want)
	}
}

func TestBlockedStagedGlobEdgeCases(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		path     string
		patterns []string
		want     bool
	}{
		{
			name:     "last match wins re-block after negation",
			path:     ".env.example",
			patterns: []string{".env*", "!.env.example", ".env.example"},
			want:     true,
		},
		{
			name:     "negation unblocks earlier pattern",
			path:     ".env.example",
			patterns: []string{".env*", "!.env.example"},
			want:     false,
		},
		{
			name:     "anchored pattern only matches repo root",
			path:     "sub/secret.txt",
			patterns: []string{"/secret.txt"},
			want:     false,
		},
		{
			name:     "anchored pattern matches root file",
			path:     "secret.txt",
			patterns: []string{"/secret.txt"},
			want:     true,
		},
		{
			name:     "directory-only unanchored rule matches nested file",
			path:     "a/secrets/token.txt",
			patterns: []string{"secrets/"},
			want:     true,
		},
		{
			name:     "directory-only rule does not match file at root with same name",
			path:     "secrets",
			patterns: []string{"secrets/"},
			want:     false,
		},
		{
			name:     "directory-only anchored rule matches inside root dir only",
			path:     "other/secrets/token.txt",
			patterns: []string{"/secrets/"},
			want:     false,
		},
		{
			name:     "directory-only anchored rule matches inside root dir",
			path:     "secrets/nested/token.txt",
			patterns: []string{"/secrets/"},
			want:     true,
		},
		{
			name:     "double star intermediate matches zero or more dirs",
			path:     "a/b/c/foo.key",
			patterns: []string{"a/**/*.key"},
			want:     true,
		},
		{
			name:     "double star intermediate matches zero dirs",
			path:     "a/foo.key",
			patterns: []string{"a/**/*.key"},
			want:     true,
		},
		{
			name:     "character class and negation",
			path:     "secret2.txt",
			patterns: []string{"secret[0-9].txt", "!secret[!2].txt"},
			want:     true,
		},
		{
			name:     "backslash separators normalized",
			path:     `sub\secrets\prod.env`,
			patterns: []string{`secrets\*.env`},
			want:     false, // anchored because of separator
		},
		{
			name:     "backslash anchored match",
			path:     `secrets\prod.env`,
			patterns: []string{`secrets\*.env`},
			want:     true,
		},
		{
			name:     "ReDoS stress pattern completes linearly",
			path:     strings.Repeat("a", 60) + "c",
			patterns: []string{strings.Repeat("*a", 30) + "b"},
			want:     false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := MatchesBlockedStagedGlob(tc.path, tc.patterns); got != tc.want {
				t.Fatalf("MatchesBlockedStagedGlob(%q, %v) = %v, want %v", tc.path, tc.patterns, got, tc.want)
			}
		})
	}
}
