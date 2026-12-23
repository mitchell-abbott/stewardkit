package gitutil

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/testutil"
)

func initTestGitRepoForEngines(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = CleanGitEnv()
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	run("init", "-b", "main")
	run("config", "user.name", "StewardKit Test")
	run("config", "user.email", "test@example.com")
	run("config", "commit.gpgsign", "false")
	return dir
}

func runGitForEnginesTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = CleanGitEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return string(out)
}

func writeFileForEnginesTest(t *testing.T, root, rel string, data []byte) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func TestStagedSnapshotAndChunkingHelpers(t *testing.T) {
	t.Parallel()

	t.Run("snapshot_paths_blobs_prefix_and_limits", func(t *testing.T) {
		t.Parallel()
		repo := initTestGitRepoForEngines(t)
		writeFileForEnginesTest(t, repo, "sub/docs/findings.md", []byte("# Findings\n- F-1\n"))
		writeFileForEnginesTest(t, repo, "sub/docs/nits/a.md", []byte("- nit one\n"))
		writeFileForEnginesTest(t, repo, "sub/docs/nits/b.md", []byte("- nit one\n")) // identical OID as a.md
		writeFileForEnginesTest(t, repo, "sub/docs/nits/README.md", []byte("# Nits\n"))
		writeFileForEnginesTest(t, repo, "sub/docs/bad_utf8.md", []byte{0xff, 0xfe, 0xfd})
		writeFileForEnginesTest(t, repo, "sub/dirfile/child.md", []byte("child\n"))
		runGitForEnginesTest(t, repo, "add", ".")

		subDir := filepath.Join(repo, "sub")
		ctx := context.Background()
		snap, err := OpenStagedSnapshot(ctx, subDir)
		if err != nil {
			t.Fatalf("OpenStagedSnapshot: %v", err)
		}
		if snap.RepoSubpath() != "sub" {
			t.Fatalf("RepoSubpath() = %q, want %q", snap.RepoSubpath(), "sub")
		}
		if got := snap.ToGitPath("docs/findings.md"); got != "sub/docs/findings.md" {
			t.Fatalf("ToGitPath() = %q, want sub/docs/findings.md", got)
		}
		if got, ok := snap.FromGitPath("sub/docs/findings.md"); !ok || got != "docs/findings.md" {
			t.Fatalf("FromGitPath() = (%q, %v), want (docs/findings.md, true)", got, ok)
		}
		if _, ok := snap.FromGitPath("other/file.md"); ok {
			t.Fatalf("FromGitPath(other/file.md) unexpectedly reported inside")
		}

		// LoadPaths + HasPrefixChildren detects staged directory at single-file path.
		if err := snap.LoadPaths(ctx, []string{"sub/dirfile", "sub/docs/findings.md", "sub/missing.md"}); err != nil {
			t.Fatalf("LoadPaths: %v", err)
		}
		if child, ok := snap.HasPrefixChildren("sub/dirfile"); !ok || child != "sub/dirfile/child.md" {
			t.Fatalf("HasPrefixChildren(sub/dirfile) = (%q, %v), want (sub/dirfile/child.md, true)", child, ok)
		}
		if _, ok := snap.HasPrefixChildren("sub/docs/findings.md"); ok {
			t.Fatalf("HasPrefixChildren(sub/docs/findings.md) = true, want false")
		}

		ent, ok := snap.Lookup("sub/docs/findings.md")
		if !ok || ent.OID == "" || ent.IsLink || ent.NonReg {
			t.Fatalf("Lookup(findings.md) = (%+v, %v)", ent, ok)
		}

		// ReadBlobBounded: valid, missing, oversize, and invalid ref.
		body, exists, err := snap.ReadBlobBounded(ctx, ent.OID, 1024)
		if err != nil || !exists || !strings.Contains(body, "F-1") {
			t.Fatalf("ReadBlobBounded(valid) = (%q, %v, %v)", body, exists, err)
		}
		_, exists, err = snap.ReadBlobBounded(ctx, strings.Repeat("0", 40), 1024)
		if err != nil || exists {
			t.Fatalf("ReadBlobBounded(missing) = (_, %v, %v), want (false, nil)", exists, err)
		}
		if _, _, err := snap.ReadBlobBounded(ctx, ent.OID, 4); !errors.Is(err, ErrOutputTooLarge) {
			t.Fatalf("ReadBlobBounded(oversize) err = %v, want ErrOutputTooLarge", err)
		}
		if _, _, err := snap.ReadBlobBounded(ctx, "--bad-flag", 1024); !errors.Is(err, ErrInvalidRef) {
			t.Fatalf("ReadBlobBounded(flag) err = %v, want ErrInvalidRef", err)
		}

		// ReadBlobs: valid, missing, invalid UTF-8, and oversize re-read with higher cap.
		resSmall, err := snap.ReadBlobs(ctx, []string{"sub/docs/findings.md", "sub/docs/bad_utf8.md", "sub/missing.md"}, StagedBlobValidation{
			MaxBlobBytes: 4,
			RequireUTF8:  true,
		})
		if err != nil {
			t.Fatalf("ReadBlobs(small cap): %v", err)
		}
		if !resSmall["sub/docs/findings.md"].Found || !errors.Is(resSmall["sub/docs/findings.md"].Err, ErrOutputTooLarge) {
			t.Fatalf("expected oversize for findings.md at cap=4, got %+v", resSmall["sub/docs/findings.md"])
		}
		if resSmall["sub/missing.md"].Found {
			t.Fatalf("expected missing.md Found=false, got %+v", resSmall["sub/missing.md"])
		}

		resBig, err := snap.ReadBlobs(ctx, []string{"sub/docs/findings.md", "sub/docs/bad_utf8.md"}, StagedBlobValidation{
			MaxBlobBytes: 1024,
			RequireUTF8:  true,
		})
		if err != nil {
			t.Fatalf("ReadBlobs(large cap): %v", err)
		}
		if r := resBig["sub/docs/findings.md"]; !r.Found || r.Err != nil || !strings.Contains(r.Content, "F-1") {
			t.Fatalf("ReadBlobs(findings.md) = %+v", r)
		}
		if r := resBig["sub/docs/bad_utf8.md"]; !r.Found || !errors.Is(r.Err, fsutil.ErrInvalidUTF8) {
			t.Fatalf("ReadBlobs(bad_utf8.md) = %+v, want ErrInvalidUTF8", r)
		}

		// StreamPrefixBlobs: dedupes identical OIDs across a.md + b.md, filters README.md,
		// enforces CountLogicalBytes, MaxFiles, and RejectNonDirAtPrefix.
		var seenPaths []string
		err = snap.StreamPrefixBlobs(ctx, "sub/docs/nits", StagedBlobValidation{
			MaxBlobBytes:               1024,
			MaxTotalBytes:              1024,
			RequireUTF8:                true,
			RejectNonDirAtPrefix:       true,
			RejectAnyNonRegUnderPrefix: true,
			CountLogicalBytes:          true,
		}, func(_ StagedIndexEntry, relUnder string) bool {
			return !strings.Contains(relUnder, "/") && !strings.EqualFold(relUnder, "readme.md") && strings.HasSuffix(strings.ToLower(relUnder), ".md")
		}, func(b StagedPrefixBlob) (bool, error) {
			for _, e := range b.Entries {
				seenPaths = append(seenPaths, e.GitPath)
			}
			return true, nil
		})
		if err != nil {
			t.Fatalf("StreamPrefixBlobs(nits): %v", err)
		}
		wantPaths := []string{"sub/docs/nits/a.md", "sub/docs/nits/b.md"}
		if !slices.Equal(seenPaths, wantPaths) {
			t.Fatalf("StreamPrefixBlobs paths = %v, want %v", seenPaths, wantPaths)
		}

		// CountLogicalBytes catches duplicate-OID expansion (10 bytes * 2 = 20 > 15).
		err = snap.StreamPrefixBlobs(ctx, "sub/docs/nits", StagedBlobValidation{
			MaxBlobBytes:      1024,
			MaxTotalBytes:     15,
			CountLogicalBytes: true,
		}, func(_ StagedIndexEntry, relUnder string) bool {
			return !strings.EqualFold(relUnder, "readme.md")
		}, func(StagedPrefixBlob) (bool, error) { return true, nil })
		if !errors.Is(err, ErrBatchTotalBytesExceeded) {
			t.Fatalf("StreamPrefixBlobs(logical cap) err = %v, want ErrBatchTotalBytesExceeded", err)
		}

		// MaxFiles fails closed.
		err = snap.StreamPrefixBlobs(ctx, "sub/docs/nits", StagedBlobValidation{
			MaxBlobBytes: 1024,
			MaxFiles:     1,
		}, func(_ StagedIndexEntry, relUnder string) bool {
			return !strings.EqualFold(relUnder, "readme.md")
		}, func(StagedPrefixBlob) (bool, error) { return true, nil })
		if !errors.Is(err, ErrStagedFileLimitExceeded) {
			t.Fatalf("StreamPrefixBlobs(MaxFiles) err = %v, want ErrStagedFileLimitExceeded", err)
		}

		// RejectNonDirAtPrefix fails closed when prefix is a regular file.
		err = snap.StreamPrefixBlobs(ctx, "sub/docs/findings.md", StagedBlobValidation{
			MaxBlobBytes:         1024,
			RejectNonDirAtPrefix: true,
		}, nil, func(StagedPrefixBlob) (bool, error) { return true, nil })
		if !errors.Is(err, ErrStagedPrefixNotDir) {
			t.Fatalf("StreamPrefixBlobs(file prefix) err = %v, want ErrStagedPrefixNotDir", err)
		}
	})

	t.Run("case_insensitive_sticky_symlink_taint", func(t *testing.T) {
		t.Parallel()
		snap, err := NewStagedSnapshot("/tmp/fake-top", "", true)
		if err != nil {
			t.Fatalf("NewStagedSnapshot: %v", err)
		}
		snap.recordEntries([]StagedIndexEntry{
			{GitPath: "Docs/Target.md", Mode: "100644", OID: strings.Repeat("a", 40)},
			{GitPath: "docs/target.md", Mode: "120000", OID: strings.Repeat("b", 40), IsLink: true, NonReg: true},
		})
		ent, ok := snap.Lookup("Docs/Target.md")
		if !ok || !ent.IsLink || !ent.NonReg || ent.Mode != "120000" {
			t.Fatalf("expected sticky symlink taint on case-variant Lookup, got (%+v, %v)", ent, ok)
		}
	})

	t.Run("chunking_budget_and_diff_accumulator", func(t *testing.T) {
		t.Parallel()
		if got := GitCmdBudgetBytes(); got <= 0 {
			t.Fatalf("GitCmdBudgetBytes() = %d, want > 0", got)
		}
		baseArgs := []string{"-c", "core.quotepath=false", "diff", "--"}
		budget := EstimateCmdBytes("/repo", baseArgs) + 60
		withExcl := AppendBoundedExcludePathspecs("/repo", baseArgs, []string{"a.txt", "b.txt", strings.Repeat("z", 60)}, budget)
		if len(withExcl) != len(baseArgs)+2 {
			t.Fatalf("AppendBoundedExcludePathspecs len = %d, want %d (%v)", len(withExcl), len(baseArgs)+2, withExcl)
		}

		batches := ChunkLiteralPathspecs("/repo", baseArgs, []string{"a.go", "b.go", "c.go", "d.go"}, true, EstimateCmdBytes("/repo", baseArgs)+40)
		if len(batches) < 2 {
			t.Fatalf("expected multiple pathspec batches, got %v", batches)
		}
		if batches[0][0] != ":(icase,literal)a.go" {
			t.Fatalf("batches[0][0] = %q, want :(icase,literal)a.go", batches[0][0])
		}

		var acc DiffChunkAccumulator
		acc.Append("")
		if acc.String() != "" {
			t.Fatalf("empty accumulator = %q", acc.String())
		}
		acc.Append("chunk1-no-nl")
		if acc.String() != "chunk1-no-nl" {
			t.Fatalf("single-chunk = %q", acc.String())
		}
		acc.Append("chunk2-with-nl\n")
		acc.Append("chunk3")
		want := "chunk1-no-nl\nchunk2-with-nl\nchunk3"
		if acc.String() != want {
			t.Fatalf("DiffChunkAccumulator.String() = %q, want %q", acc.String(), want)
		}
	})

	t.Run("to_repo_rel_dot_and_dot_slash_subpaths", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			gitPath string
			subpath string
			ci      bool
			wantRel string
			wantIn  bool
		}{
			{"docs/a.md", "", false, "docs/a.md", true},
			{"docs/a.md", "", true, "docs/a.md", true},
			{"docs/a.md", ".", false, "docs/a.md", true},
			{"docs/a.md", ".", true, "docs/a.md", true},
			{"docs/a.md", "./", false, "docs/a.md", true},
			{"docs/a.md", "./", true, "docs/a.md", true},
			{"docs/a.md", "./.", false, "docs/a.md", true},
			{"docs/a.md", "./.", true, "docs/a.md", true},
			{"./docs/a.md", ".", false, "docs/a.md", true},
			{"./docs/a.md", "./", true, "docs/a.md", true},
			{"sub/docs/a.md", "./sub", false, "docs/a.md", true},
			{"sub/docs/a.md", "./sub", true, "docs/a.md", true},
			{"./sub/docs/a.md", "././sub/", false, "docs/a.md", true},
			{"SUB/docs/a.md", "./sub", true, "docs/a.md", true},
			{"SUB/docs/a.md", "./sub", false, "SUB/docs/a.md", false},
			{"sub", "./sub", false, ".", true},
			{"SUB", "./sub", true, ".", true},
			{"sub_other/a.md", "./sub", false, "sub_other/a.md", false},
			{"sub_other/a.md", "./sub", true, "sub_other/a.md", false},
			{".stewardkit/skill.md", ".", false, ".stewardkit/skill.md", true},
			{".stewardkit/skill.md", "./.stewardkit", false, "skill.md", true},
		}
		for _, tc := range cases {
			gotRel, gotIn := ToRepoRel(tc.gitPath, tc.subpath, tc.ci)
			if gotRel != tc.wantRel || gotIn != tc.wantIn {
				t.Errorf("ToRepoRel(%q, %q, %v) = (%q, %v), want (%q, %v)", tc.gitPath, tc.subpath, tc.ci, gotRel, gotIn, tc.wantRel, tc.wantIn)
			}
		}
	})

	t.Run("root_dot_prefix_stream_and_has_children", func(t *testing.T) {
		t.Parallel()
		repo := initTestGitRepoForEngines(t)
		writeFileForEnginesTest(t, repo, "root.md", []byte("# Root\n"))
		writeFileForEnginesTest(t, repo, "nested/doc.md", []byte("# Nested\n"))
		runGitForEnginesTest(t, repo, "add", ".")

		ctx := context.Background()
		snap, err := OpenStagedSnapshot(ctx, repo)
		if err != nil {
			t.Fatalf("OpenStagedSnapshot: %v", err)
		}
		dotPrefix := snap.ToGitPath(".")
		if dotPrefix != "." {
			t.Fatalf("ToGitPath(\".\") = %q, want \".\"", dotPrefix)
		}

		var gotPaths []string
		var gotRels []string
		err = snap.StreamPrefixBlobs(ctx, dotPrefix, StagedBlobValidation{
			MaxBlobBytes:               1024,
			MaxTotalBytes:              4096,
			RequireUTF8:                true,
			RejectNonDirAtPrefix:       true,
			RejectAnyNonRegUnderPrefix: true,
		}, func(_ StagedIndexEntry, relUnder string) bool {
			gotRels = append(gotRels, relUnder)
			return true
		}, func(b StagedPrefixBlob) (bool, error) {
			for _, e := range b.Entries {
				gotPaths = append(gotPaths, e.GitPath)
			}
			return true, nil
		})
		if err != nil {
			t.Fatalf("StreamPrefixBlobs(ToGitPath(\".\")): %v", err)
		}
		slices.Sort(gotPaths)
		slices.Sort(gotRels)
		want := []string{"nested/doc.md", "root.md"}
		if !slices.Equal(gotPaths, want) {
			t.Fatalf("StreamPrefixBlobs(\".\") paths = %v, want %v", gotPaths, want)
		}
		if !slices.Equal(gotRels, want) {
			t.Fatalf("StreamPrefixBlobs(\".\") relUnder = %v, want %v", gotRels, want)
		}

		if child, ok := snap.HasPrefixChildren("."); !ok || child != "nested/doc.md" {
			t.Fatalf("HasPrefixChildren(\".\") = (%q, %v), want (nested/doc.md, true)", child, ok)
		}
	})

	t.Run("is_fatal_cat_file_stderr", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			stderr string
			want   bool
		}{
			{"fatal: object 1234 is corrupt", true},
			{"error: Permission Denied reading packfile", true},
			{"error: unable to read sha1 file of foo", true},
			{"fatal: bad object deadbeef", true},
			{"error: short read on loose object", true},
			{"", false},
			{"fatal: Not a valid object name deadbeef", false},
			{"deadbeef missing", false},
		}
		for _, tc := range cases {
			if got := IsFatalCatFileStderr(tc.stderr); got != tc.want {
				t.Errorf("IsFatalCatFileStderr(%q) = %v, want %v", tc.stderr, got, tc.want)
			}
		}
	})

	t.Run("PRE200_SEC3_check_ancestors_symlink_nonregular_and_ignorecase", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()

		hashBlob := func(t *testing.T, repo, body string) string {
			t.Helper()
			cmd := exec.Command("git", "-C", repo, "hash-object", "-w", "--stdin")
			cmd.Env = CleanGitEnv()
			cmd.Stdin = strings.NewReader(body)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("git hash-object failed: %v\n%s", err, string(out))
			}
			return strings.TrimSpace(string(out))
		}

		// 1. Standalone 120000 symlinks at .stewardkit, docs, docs/findings, and monorepo subpath,
		// plus 160000 gitlink at submod/dir, plus plain 100644 file at plain_parent.
		repo := initTestGitRepoForEngines(t)
		writeFileForEnginesTest(t, repo, "README.md", []byte("root\n"))
		runGitForEnginesTest(t, repo, "add", "README.md")
		runGitForEnginesTest(t, repo, "commit", "-m", "init")
		headOID := strings.TrimSpace(runGitForEnginesTest(t, repo, "rev-parse", "HEAD"))
		linkOID := hashBlob(t, repo, "/etc/passwd")
		regOID := hashBlob(t, repo, "plain file\n")

		runGitForEnginesTest(t, repo, "update-index", "--add", "--cacheinfo", "120000,"+linkOID+",.stewardkit")
		runGitForEnginesTest(t, repo, "update-index", "--add", "--cacheinfo", "120000,"+linkOID+",docs")
		runGitForEnginesTest(t, repo, "update-index", "--add", "--cacheinfo", "120000,"+linkOID+",nested/findings")
		runGitForEnginesTest(t, repo, "update-index", "--add", "--cacheinfo", "120000,"+linkOID+",monosub")
		runGitForEnginesTest(t, repo, "update-index", "--add", "--cacheinfo", "160000,"+headOID+",submod/dir")
		runGitForEnginesTest(t, repo, "update-index", "--add", "--cacheinfo", "100644,"+regOID+",plain_parent")

		snap, err := NewStagedSnapshot(repo, "", false)
		if err != nil {
			t.Fatalf("NewStagedSnapshot: %v", err)
		}

		// Plain 100644 regular file ancestor does NOT error (preserves ErrNotDirectory skip parity).
		if err := snap.CheckAncestors(ctx, []string{"plain_parent/nits.md"}); err != nil {
			t.Fatalf("CheckAncestors(plain_parent/nits.md) = %v, want nil", err)
		}

		for _, target := range []string{
			".stewardkit/specialists",
			".stewardkit/specialists/backend/SKILL.md",
			"docs/findings.md",
			"docs/nits",
			"nested/findings/archive",
			"monosub/docs/findings.md",
		} {
			if err := snap.CheckAncestors(ctx, []string{target}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
				t.Errorf("CheckAncestors(%q) = %v, want ErrSymlinkOrJunction", target, err)
			}
			if _, err := snap.LoadPrefix(ctx, target); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
				t.Errorf("LoadPrefix(%q) = %v, want ErrSymlinkOrJunction", target, err)
			}
			if _, err := snap.ReadBlobs(ctx, []string{target}, StagedBlobValidation{MaxBlobBytes: 1024}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
				t.Errorf("ReadBlobs(%q) = %v, want ErrSymlinkOrJunction", target, err)
			}
			if err := snap.StreamPrefixBlobs(ctx, target, StagedBlobValidation{MaxBlobBytes: 1024}, nil, func(StagedPrefixBlob) (bool, error) {
				return true, nil
			}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
				t.Errorf("StreamPrefixBlobs(%q) = %v, want ErrSymlinkOrJunction", target, err)
			}
		}

		// Non-regular 160000 ancestor fails closed with ErrStagedNonRegular.
		for _, target := range []string{"submod/dir/archive", "submod/dir/a.md"} {
			if err := snap.CheckAncestors(ctx, []string{target}); !errors.Is(err, ErrStagedNonRegular) {
				t.Errorf("CheckAncestors(%q) = %v, want ErrStagedNonRegular", target, err)
			}
			if _, err := snap.LoadPrefix(ctx, target); !errors.Is(err, ErrStagedNonRegular) {
				t.Errorf("LoadPrefix(%q) = %v, want ErrStagedNonRegular", target, err)
			}
			if _, err := snap.ReadBlobs(ctx, []string{target}, StagedBlobValidation{MaxBlobBytes: 1024}); !errors.Is(err, ErrStagedNonRegular) {
				t.Errorf("ReadBlobs(%q) = %v, want ErrStagedNonRegular", target, err)
			}
		}

		// 2. core.ignorecase=true colliding 120000 ancestors (.STEWARDKIT, Docs, docs/Findings)
		// alongside clean exact-case regular files.
		icRepo := initTestGitRepoForEngines(t)
		runGitForEnginesTest(t, icRepo, "config", "--local", "core.ignorecase", "true")
		writeFileForEnginesTest(t, icRepo, ".stewardkit/specialists/backend/SKILL.md", []byte("# Backend\n"))
		writeFileForEnginesTest(t, icRepo, "docs/findings.md", []byte("# Findings\n"))
		writeFileForEnginesTest(t, icRepo, "docs/findings/archive/2026.md", []byte("# Archive\n"))
		writeFileForEnginesTest(t, icRepo, "docs/nits/a.md", []byte("# Nits\n"))
		runGitForEnginesTest(t, icRepo, "add", ".")
		icLinkOID := hashBlob(t, icRepo, "/tmp/escape")
		runGitForEnginesTest(t, icRepo, "update-index", "--add", "--cacheinfo", "120000,"+icLinkOID+",.STEWARDKIT")
		runGitForEnginesTest(t, icRepo, "update-index", "--add", "--cacheinfo", "120000,"+icLinkOID+",Docs")
		runGitForEnginesTest(t, icRepo, "update-index", "--add", "--cacheinfo", "120000,"+icLinkOID+",docs/Findings")

		icSnap, err := OpenStagedSnapshot(ctx, icRepo)
		if err != nil {
			t.Fatalf("OpenStagedSnapshot(icRepo): %v", err)
		}
		if !icSnap.CaseInsensitive() {
			t.Fatalf("expected CaseInsensitive()=true under core.ignorecase=true")
		}
		for _, target := range []string{
			".stewardkit/specialists",
			".stewardkit/specialists/backend/SKILL.md",
			"docs/findings.md",
			"docs/nits",
			"docs/findings/archive",
		} {
			if err := icSnap.CheckAncestors(ctx, []string{target}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
				t.Errorf("icase CheckAncestors(%q) = %v, want ErrSymlinkOrJunction", target, err)
			}
			if _, err := icSnap.LoadPrefix(ctx, target); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
				t.Errorf("icase LoadPrefix(%q) = %v, want ErrSymlinkOrJunction", target, err)
			}
			if _, err := icSnap.ReadBlobs(ctx, []string{target}, StagedBlobValidation{MaxBlobBytes: 1024}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
				t.Errorf("icase ReadBlobs(%q) = %v, want ErrSymlinkOrJunction", target, err)
			}
			if err := icSnap.StreamPrefixBlobs(ctx, target, StagedBlobValidation{MaxBlobBytes: 1024}, nil, func(StagedPrefixBlob) (bool, error) {
				return true, nil
			}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
				t.Errorf("icase StreamPrefixBlobs(%q) = %v, want ErrSymlinkOrJunction", target, err)
			}
		}
	})

	t.Run("PERF1_CR1_exact_ancestor_query_and_noncanonical_loadprefix", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()

		hashBlob := func(t *testing.T, repo, body string) string {
			t.Helper()
			cmd := exec.Command("git", "-C", repo, "hash-object", "-w", "--stdin")
			cmd.Env = CleanGitEnv()
			cmd.Stdin = strings.NewReader(body)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("git hash-object failed: %v\n%s", err, string(out))
			}
			return strings.TrimSpace(string(out))
		}

		// 1. Normal directory with many staged children: CheckAncestors leaves
		// len(snap.entries) == 0 and does NOT break subsequent LoadPaths + HasPrefixChildren.
		repo1 := initTestGitRepoForEngines(t)
		writeFileForEnginesTest(t, repo1, "packages/svc/docs/findings.md", []byte("# Findings\n"))
		writeFileForEnginesTest(t, repo1, "packages/svc/docs/extra.md", []byte("# Extra\n"))
		writeFileForEnginesTest(t, repo1, "packages/other/a.md", []byte("a\n"))
		writeFileForEnginesTest(t, repo1, "packages/other/deep/b.md", []byte("b\n"))
		writeFileForEnginesTest(t, repo1, "packages/other/deep/sub/c.md", []byte("c\n"))
		runGitForEnginesTest(t, repo1, "add", ".")

		snap1, err := NewStagedSnapshot(repo1, "", false)
		if err != nil {
			t.Fatalf("NewStagedSnapshot(repo1): %v", err)
		}
		if err := snap1.CheckAncestors(ctx, []string{"packages/svc/docs/findings.md"}); err != nil {
			t.Fatalf("CheckAncestors(normal dir) = %v, want nil", err)
		}
		if len(snap1.entries) != 0 {
			t.Fatalf("CheckAncestors(normal dir) populated %d entries (%+v), want 0", len(snap1.entries), snap1.entries)
		}
		if snap1.queried["packages"] || snap1.queried["packages/svc"] || snap1.queried["packages/svc/docs"] {
			t.Fatalf("CheckAncestors erroneously poisoned s.queried: %+v", snap1.queried)
		}
		if !snap1.checkedAncestors["packages"] || !snap1.checkedAncestors["packages/svc"] || !snap1.checkedAncestors["packages/svc/docs"] {
			t.Fatalf("CheckAncestors did not populate checkedAncestors: %+v", snap1.checkedAncestors)
		}
		// Subsequent LoadPaths + HasPrefixChildren MUST still load directory children.
		if err := snap1.LoadPaths(ctx, []string{"packages/svc"}); err != nil {
			t.Fatalf("LoadPaths(packages/svc): %v", err)
		}
		if child, ok := snap1.HasPrefixChildren("packages/svc"); !ok || child != "packages/svc/docs/extra.md" {
			t.Fatalf("HasPrefixChildren(packages/svc) = (%q, %v), want (packages/svc/docs/extra.md, true)", child, ok)
		}

		// 2. Simultaneous multi-depth ancestors (a + a/b, m + m/n): normal dir at depth 0
		// must NOT mask a 120000 symlink at a/b or 160000 gitlink at m/n.
		repo2 := initTestGitRepoForEngines(t)
		writeFileForEnginesTest(t, repo2, "a/sibling.md", []byte("sib\n"))
		writeFileForEnginesTest(t, repo2, "a/deep/nested.md", []byte("deep\n"))
		writeFileForEnginesTest(t, repo2, "m/sibling.md", []byte("msib\n"))
		runGitForEnginesTest(t, repo2, "add", ".")
		runGitForEnginesTest(t, repo2, "commit", "-m", "init")
		headOID := strings.TrimSpace(runGitForEnginesTest(t, repo2, "rev-parse", "HEAD"))
		linkOID2 := hashBlob(t, repo2, "/etc/passwd")
		runGitForEnginesTest(t, repo2, "update-index", "--add", "--cacheinfo", "120000,"+linkOID2+",a/b")
		runGitForEnginesTest(t, repo2, "update-index", "--add", "--cacheinfo", "160000,"+headOID+",m/n")

		snap2a, err := NewStagedSnapshot(repo2, "", false)
		if err != nil {
			t.Fatalf("NewStagedSnapshot(repo2 a): %v", err)
		}
		if err := snap2a.CheckAncestors(ctx, []string{"a/b/c.md"}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("CheckAncestors(a/b/c.md) = %v, want ErrSymlinkOrJunction", err)
		}
		if _, leaked := snap2a.entries["a/sibling.md"]; leaked {
			t.Fatalf("CheckAncestors(a/b/c.md) leaked normal-dir sibling a/sibling.md")
		}

		snap2b, err := NewStagedSnapshot(repo2, "", false)
		if err != nil {
			t.Fatalf("NewStagedSnapshot(repo2 b): %v", err)
		}
		if err := snap2b.CheckAncestors(ctx, []string{"m/n/c.md"}); !errors.Is(err, ErrStagedNonRegular) {
			t.Fatalf("CheckAncestors(m/n/c.md) = %v, want ErrStagedNonRegular", err)
		}
		if _, leaked := snap2b.entries["m/sibling.md"]; leaked {
			t.Fatalf("CheckAncestors(m/n/c.md) leaked normal-dir sibling m/sibling.md")
		}

		// 3. core.ignorecase=true colliding ancestors still fail closed without dumping children.
		repo3 := initTestGitRepoForEngines(t)
		runGitForEnginesTest(t, repo3, "config", "--local", "core.ignorecase", "true")
		writeFileForEnginesTest(t, repo3, "docs/findings.md", []byte("# Findings\n"))
		writeFileForEnginesTest(t, repo3, "docs/other/file.md", []byte("# Other\n"))
		runGitForEnginesTest(t, repo3, "add", ".")
		linkOID3 := hashBlob(t, repo3, "/tmp/escape")
		runGitForEnginesTest(t, repo3, "update-index", "--add", "--cacheinfo", "120000,"+linkOID3+",Docs")

		snap3, err := OpenStagedSnapshot(ctx, repo3)
		if err != nil {
			t.Fatalf("OpenStagedSnapshot(repo3): %v", err)
		}
		if err := snap3.CheckAncestors(ctx, []string{"docs/findings.md"}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("icase CheckAncestors(docs/findings.md) = %v, want ErrSymlinkOrJunction", err)
		}
		if _, leaked := snap3.entries["docs/other/file.md"]; leaked {
			t.Fatalf("icase CheckAncestors leaked descendant docs/other/file.md")
		}

		// 4. Ancestor names with glob metacharacters (a[1], and a*b / a?b on POSIX).
		repo4 := initTestGitRepoForEngines(t)
		writeFileForEnginesTest(t, repo4, "README.md", []byte("init\n"))
		runGitForEnginesTest(t, repo4, "add", "README.md")
		runGitForEnginesTest(t, repo4, "commit", "-m", "init")
		headOID4 := strings.TrimSpace(runGitForEnginesTest(t, repo4, "rev-parse", "HEAD"))
		regOID4 := hashBlob(t, repo4, "hello\n")
		linkOID4 := hashBlob(t, repo4, "/etc/passwd")
		metaDirs := []string{"a[1]"}
		metaLinks := []string{"s[1]"}
		if runtime.GOOS != "windows" {
			metaDirs = append(metaDirs, "a*b", "a?b")
			metaLinks = append(metaLinks, "s*b", "s?b")
		}
		for _, d := range metaDirs {
			runGitForEnginesTest(t, repo4, "update-index", "--add", "--cacheinfo", "100644,"+regOID4+","+d+"/child.md")
			runGitForEnginesTest(t, repo4, "update-index", "--add", "--cacheinfo", "100644,"+regOID4+","+d+"/nested/deep.md")
			runGitForEnginesTest(t, repo4, "update-index", "--add", "--cacheinfo", "120000,"+linkOID4+","+d+"/link")
			runGitForEnginesTest(t, repo4, "update-index", "--add", "--cacheinfo", "160000,"+headOID4+","+d+"/submod")
		}
		for _, l := range metaLinks {
			runGitForEnginesTest(t, repo4, "update-index", "--add", "--cacheinfo", "120000,"+linkOID4+","+l)
		}

		snap4, err := NewStagedSnapshot(repo4, "", false)
		if err != nil {
			t.Fatalf("NewStagedSnapshot(repo4): %v", err)
		}
		for _, d := range metaDirs {
			if err := snap4.CheckAncestors(ctx, []string{d + "/nested/deep.md"}); err != nil {
				t.Fatalf("CheckAncestors(%q) = %v, want nil", d+"/nested/deep.md", err)
			}
		}
		if len(snap4.entries) != 0 {
			t.Fatalf("CheckAncestors on glob-metachar normal dirs dumped %d entries (%+v), want 0", len(snap4.entries), snap4.entries)
		}
		for _, d := range metaDirs {
			if err := snap4.CheckAncestors(ctx, []string{d + "/link/target.md"}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
				t.Fatalf("CheckAncestors(%q) = %v, want ErrSymlinkOrJunction", d+"/link/target.md", err)
			}
			if err := snap4.CheckAncestors(ctx, []string{d + "/submod/target.md"}); !errors.Is(err, ErrStagedNonRegular) {
				t.Fatalf("CheckAncestors(%q) = %v, want ErrStagedNonRegular", d+"/submod/target.md", err)
			}
		}
		for _, l := range metaLinks {
			if err := snap4.CheckAncestors(ctx, []string{l + "/target.md"}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
				t.Fatalf("CheckAncestors(%q) = %v, want ErrSymlinkOrJunction", l+"/target.md", err)
			}
		}

		// Verify atomic pair chunking never splits positive+exclude pathspecs across batches.
		baseArgs := []string{"-c", "core.quotepath=false", "ls-files", "-s", "-z", "--"}
		pairBatches := chunkAncestorPairPathspecs(
			"/repo",
			baseArgs,
			[]string{"a[1]", "a*b", "a?b", `a\b`},
			false,
			EstimateCmdBytes("/repo", baseArgs)+70,
		)
		if len(pairBatches) < 2 {
			t.Fatalf("expected multiple atomic pair batches, got %v", pairBatches)
		}
		var flattened []string
		for idx, batch := range pairBatches {
			if len(batch)%2 != 0 {
				t.Fatalf("batch[%d] split a positive+exclude pair: %v", idx, batch)
			}
			flattened = append(flattened, batch...)
		}
		wantPairs := []string{
			":(literal)a[1]", `:(exclude)a\[1]/*`,
			":(literal)a*b", `:(exclude)a\*b/*`,
			":(literal)a?b", `:(exclude)a\?b/*`,
			`:(literal)a\b`, `:(exclude)a\\b/*`,
		}
		if !slices.Equal(flattened, wantPairs) {
			t.Fatalf("chunkAncestorPairPathspecs flattened = %v, want %v", flattened, wantPairs)
		}

		// 5. CR-1: Non-canonical LoadPrefix & StreamPrefixBlobs against staged 120000 and 160000
		// do NOT poison s.queried and fail closed immediately AND on subsequent CheckAncestors/ReadBlobs.
		repo5 := initTestGitRepoForEngines(t)
		writeFileForEnginesTest(t, repo5, "README.md", []byte("root\n"))
		runGitForEnginesTest(t, repo5, "add", "README.md")
		runGitForEnginesTest(t, repo5, "commit", "-m", "init")
		headOID5 := strings.TrimSpace(runGitForEnginesTest(t, repo5, "rev-parse", "HEAD"))
		linkOID5 := hashBlob(t, repo5, "/etc/passwd")
		runGitForEnginesTest(t, repo5, "update-index", "--add", "--cacheinfo", "120000,"+linkOID5+",docs")
		runGitForEnginesTest(t, repo5, "update-index", "--add", "--cacheinfo", "160000,"+headOID5+",submod")

		checkNonCanonical := func(t *testing.T, base string, wantErr error) {
			t.Helper()
			// LoadPrefix(base + "/") and LoadPrefix("./" + base) must return the tainted entry
			// (never empty) and must not poison s.queried for subsequent CheckAncestors/ReadBlobs.
			for _, prefix := range []string{base + "/", "./" + base} {
				s, err := NewStagedSnapshot(repo5, "", false)
				if err != nil {
					t.Fatalf("NewStagedSnapshot: %v", err)
				}
				entries, err := s.LoadPrefix(ctx, prefix)
				if err != nil {
					t.Fatalf("LoadPrefix(%q) unexpected err = %v", prefix, err)
				}
				if len(entries) != 1 || entries[0].GitPath != base || !entries[0].NonReg {
					t.Fatalf("LoadPrefix(%q) = %+v, want single tainted entry for %q", prefix, entries, base)
				}
				if err := s.CheckAncestors(ctx, []string{base + "/findings.md"}); !errors.Is(err, wantErr) {
					t.Fatalf("post-LoadPrefix(%q) CheckAncestors = %v, want %v", prefix, err, wantErr)
				}
				if _, err := s.ReadBlobs(ctx, []string{base + "/findings.md"}, StagedBlobValidation{MaxBlobBytes: 1024}); !errors.Is(err, wantErr) {
					t.Fatalf("post-LoadPrefix(%q) ReadBlobs = %v, want %v", prefix, err, wantErr)
				}
			}

			// LoadPrefix(base + "//sub/") must fail closed immediately AND on subsequent calls.
			sDeep, err := NewStagedSnapshot(repo5, "", false)
			if err != nil {
				t.Fatalf("NewStagedSnapshot: %v", err)
			}
			if _, err := sDeep.LoadPrefix(ctx, base+"//sub/"); !errors.Is(err, wantErr) {
				t.Fatalf("LoadPrefix(%q) = %v, want %v", base+"//sub/", err, wantErr)
			}
			if err := sDeep.CheckAncestors(ctx, []string{base + "/findings.md"}); !errors.Is(err, wantErr) {
				t.Fatalf("post-deep-LoadPrefix CheckAncestors = %v, want %v", err, wantErr)
			}
			if _, err := sDeep.ReadBlobs(ctx, []string{base + "/findings.md"}, StagedBlobValidation{MaxBlobBytes: 1024}); !errors.Is(err, wantErr) {
				t.Fatalf("post-deep-LoadPrefix ReadBlobs = %v, want %v", err, wantErr)
			}

			// StreamPrefixBlobs(base + "/") must fail closed immediately AND on subsequent calls.
			sStream, err := NewStagedSnapshot(repo5, "", false)
			if err != nil {
				t.Fatalf("NewStagedSnapshot: %v", err)
			}
			if err := sStream.StreamPrefixBlobs(ctx, base+"/", StagedBlobValidation{MaxBlobBytes: 1024}, nil, func(StagedPrefixBlob) (bool, error) {
				return true, nil
			}); !errors.Is(err, wantErr) {
				t.Fatalf("StreamPrefixBlobs(%q) = %v, want %v", base+"/", err, wantErr)
			}
			if err := sStream.CheckAncestors(ctx, []string{base + "/findings.md"}); !errors.Is(err, wantErr) {
				t.Fatalf("post-StreamPrefixBlobs CheckAncestors = %v, want %v", err, wantErr)
			}
			if _, err := sStream.ReadBlobs(ctx, []string{base + "/findings.md"}, StagedBlobValidation{MaxBlobBytes: 1024}); !errors.Is(err, wantErr) {
				t.Fatalf("post-StreamPrefixBlobs ReadBlobs = %v, want %v", err, wantErr)
			}
		}

		checkNonCanonical(t, "docs", fsutil.ErrSymlinkOrJunction)
		checkNonCanonical(t, "submod", ErrStagedNonRegular)
	})

	t.Run("SEC_R1_1_strip_terminal_controls_multiline_with_split", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name      string
			prefix    string
			suffix    string
			wantClean string
			wantSplit int
		}{
			{
				name:      "both_empty",
				prefix:    "",
				suffix:    "",
				wantClean: "",
				wantSplit: 0,
			},
			{
				name:      "split_at_zero_clean",
				prefix:    "",
				suffix:    "hello\nworld",
				wantClean: "hello\nworld",
				wantSplit: 0,
			},
			{
				name:      "split_at_zero_dirty",
				prefix:    "",
				suffix:    "\x1b[31mred\x1b[0m",
				wantClean: "red",
				wantSplit: 0,
			},
			{
				name:      "split_at_end_clean",
				prefix:    "hello\tworld",
				suffix:    "",
				wantClean: "hello\tworld",
				wantSplit: 11,
			},
			{
				name:      "split_at_end_dirty",
				prefix:    "ab\x1b[31m",
				suffix:    "",
				wantClean: "ab",
				wantSplit: 2,
			},
			{
				name:      "clean_ascii_fast_path",
				prefix:    "hello ",
				suffix:    "world\n",
				wantClean: "hello world\n",
				wantSplit: 6,
			},
			{
				name:      "clean_prefix_dirty_suffix_at_seam",
				prefix:    "hello ",
				suffix:    "\x1b[31;1mworld",
				wantClean: "hello world",
				wantSplit: 6,
			},
			{
				name:      "clean_prefix_and_suffix_head_dirty_tail",
				prefix:    "hello ",
				suffix:    "world\x1b[0m",
				wantClean: "hello world",
				wantSplit: 6,
			},
			{
				name:      "dirty_prefix_clean_suffix",
				prefix:    "\x1b[31mhi ",
				suffix:    "there",
				wantClean: "hi there",
				wantSplit: 3,
			},
			{
				name:      "cross_seam_osc_bel",
				prefix:    "ab\x1b]8;;https://evil",
				suffix:    ".example\x07click",
				wantClean: "abclick",
				wantSplit: 2,
			},
			{
				name:      "cross_seam_osc_st",
				prefix:    "ab\x1b]8;;https://evil",
				suffix:    ".example\x1b\\click",
				wantClean: "abclick",
				wantSplit: 2,
			},
			{
				name:      "cross_seam_osc_split_st_bytes",
				prefix:    "ab\x1b]8;;https://evil\x1b",
				suffix:    "\\click",
				wantClean: "abclick",
				wantSplit: 2,
			},
			{
				name:      "cross_seam_csi_after_esc",
				prefix:    "ab\x1b",
				suffix:    "[31;1mred",
				wantClean: "abred",
				wantSplit: 2,
			},
			{
				name:      "cross_seam_csi_mid_params",
				prefix:    "ab\x1b[31;",
				suffix:    "1mred",
				wantClean: "abred",
				wantSplit: 2,
			},
			{
				name:      "cross_seam_dcs",
				prefix:    "ab\x1bP1$r",
				suffix:    "payload\x1b\\ok",
				wantClean: "abok",
				wantSplit: 2,
			},
			{
				name:      "cross_seam_unterminated_osc",
				prefix:    "ab\x1b]8;;unterminated",
				suffix:    "tail",
				wantClean: "ab",
				wantSplit: 2,
			},
			{
				name:      "cross_seam_crlf",
				prefix:    "line1\r",
				suffix:    "\nline2",
				wantClean: "line1\nline2",
				wantSplit: 6,
			},
			{
				name:      "utf8_prefix_and_suffix",
				prefix:    "héllo ",
				suffix:    "wörld",
				wantClean: "héllo wörld",
				wantSplit: len("héllo "),
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				gotClean, gotSplit := StripTerminalControlsMultilineWithSplit(tc.prefix, tc.suffix)
				if gotClean != tc.wantClean || gotSplit != tc.wantSplit {
					t.Errorf("StripTerminalControlsMultilineWithSplit(%q, %q) = (%q, %d), want (%q, %d)",
						tc.prefix, tc.suffix, gotClean, gotSplit, tc.wantClean, tc.wantSplit)
				}
				if gotSplit < 0 || gotSplit > len(gotClean) {
					t.Errorf("splitOffset %d out of bounds for len(clean)=%d", gotSplit, len(gotClean))
				}
				if singlePass := StripTerminalControlsMultiline(tc.prefix + tc.suffix); gotClean != singlePass {
					t.Errorf("clean %q != StripTerminalControlsMultiline(prefix+suffix) %q", gotClean, singlePass)
				}
			})
		}
	})
}

func TestPorcelainStatusAndParsers(t *testing.T) {
	t.Parallel()

	t.Run("parse_and_filters_with_rename_and_copy", func(t *testing.T) {
		t.Parallel()
		// Simulated `git status --porcelain -z` output including:
		// - staged rename + worktree edit (RM) with secondary NUL orig path
		// - worktree copy ( C) with secondary NUL orig path
		// - staged add (A ), worktree mod ( M), staged+worktree mod (MM),
		//   untracked (??), ignored (!!), outside subpath entry
		raw := strings.Join([]string{
			"RM sub/new_name.go",
			"sub/old_name.go",
			" C sub/copied.go",
			"sub/src.go",
			"A  sub/added.go",
			" M sub/worktree_only.go",
			"MM sub/both.go",
			"?? sub/untracked.go",
			"!! sub/ignored.log",
			" M other/outside.go",
			"",
		}, "\x00")

		entries := ParsePorcelainZ(raw)
		if len(entries) != 8 {
			t.Fatalf("ParsePorcelainZ len = %d, want 8 (%+v)", len(entries), entries)
		}
		if !entries[0].IsRenameOrCopy || entries[0].GitPath != "sub/new_name.go" || entries[0].OrigGitPath != "sub/old_name.go" {
			t.Fatalf("entries[0] = %+v", entries[0])
		}
		if !entries[1].IsRenameOrCopy || entries[1].X != ' ' || entries[1].Y != 'C' || entries[1].OrigGitPath != "sub/src.go" {
			t.Fatalf("entries[1] = %+v", entries[1])
		}

		changed := PorcelainChangedPaths(entries, "sub", false)
		wantChanged := []string{"new_name.go", "old_name.go", "copied.go", "src.go", "added.go", "worktree_only.go", "both.go", "untracked.go"}
		if !slices.Equal(changed, wantChanged) {
			t.Fatalf("PorcelainChangedPaths = %v, want %v", changed, wantChanged)
		}

		untracked := PorcelainUntrackedPaths(entries, "sub", false)
		if len(untracked) != 1 || untracked[0].Rel != "untracked.go" || untracked[0].GitPath != "sub/untracked.go" {
			t.Fatalf("PorcelainUntrackedPaths = %+v", untracked)
		}

		dirty := PorcelainDirtyFiles(entries, "sub", false)
		if !slices.Contains(dirty, "new_name.go") || !slices.Contains(dirty, "untracked.go") || !slices.Contains(dirty, "other/outside.go") {
			t.Fatalf("PorcelainDirtyFiles = %v", dirty)
		}

		wtDiv := PorcelainDivergentPaths(entries, "sub", false, PorcelainDivergentWorktree, nil)
		wtRels := make([]string, len(wtDiv))
		for i, p := range wtDiv {
			wtRels[i] = p.Rel
		}
		wantWT := []string{"new_name.go", "copied.go", "worktree_only.go", "both.go"}
		if !slices.Equal(wtRels, wantWT) {
			t.Fatalf("PorcelainDivergentWorktree = %v, want %v", wtRels, wantWT)
		}

		headDiv := PorcelainDivergentPaths(entries, "sub", false, PorcelainDivergentHead, nil)
		headRels := make([]string, len(headDiv))
		for i, p := range headDiv {
			headRels[i] = p.Rel
		}
		wantHead := []string{"new_name.go", "old_name.go", "both.go"}
		if !slices.Equal(headRels, wantHead) {
			t.Fatalf("PorcelainDivergentHead = %v, want %v", headRels, wantHead)
		}

		bothDiv := PorcelainDivergentPaths(entries, "sub", false, PorcelainDivergentStagedAndWorktree, nil)
		bothRels := make([]string, len(bothDiv))
		for i, p := range bothDiv {
			bothRels[i] = p.Rel
		}
		wantBoth := []string{"new_name.go", "old_name.go", "both.go"}
		if !slices.Equal(bothRels, wantBoth) {
			t.Fatalf("PorcelainDivergentStagedAndWorktree = %v, want %v", bothRels, wantBoth)
		}
	})

	t.Run("run_porcelain_status_z_in_git_repo", func(t *testing.T) {
		t.Parallel()
		repo := initTestGitRepoForEngines(t)
		writeFileForEnginesTest(t, repo, "a.txt", []byte("one\n"))
		runGitForEnginesTest(t, repo, "add", "a.txt")
		runGitForEnginesTest(t, repo, "commit", "-m", "init")
		writeFileForEnginesTest(t, repo, "a.txt", []byte("two\n"))
		writeFileForEnginesTest(t, repo, "new.txt", []byte("three\n"))

		raw, err := RunPorcelainStatusZ(context.Background(), repo, ".", "all")
		if err != nil {
			t.Fatalf("RunPorcelainStatusZ: %v", err)
		}
		entries := ParsePorcelainZ(raw)
		if len(entries) != 2 {
			t.Fatalf("expected 2 porcelain entries, got %+v", entries)
		}
	})

	t.Run("dot_repo_subpath_porcelain_helpers", func(t *testing.T) {
		t.Parallel()
		raw := strings.Join([]string{
			"RM new_name.go",
			"old_name.go",
			" M worktree_only.go",
			"MM both.go",
			"?? untracked.go",
			"!! ignored.log",
			"",
		}, "\x00")
		entries := ParsePorcelainZ(raw)

		for _, ci := range []bool{false, true} {
			changed := PorcelainChangedPaths(entries, ".", ci)
			wantChanged := []string{"new_name.go", "old_name.go", "worktree_only.go", "both.go", "untracked.go"}
			if !slices.Equal(changed, wantChanged) {
				t.Errorf("PorcelainChangedPaths(\".\", ci=%v) = %v, want %v", ci, changed, wantChanged)
			}

			untracked := PorcelainUntrackedPaths(entries, ".", ci)
			if len(untracked) != 1 || untracked[0].Rel != "untracked.go" || untracked[0].GitPath != "untracked.go" {
				t.Errorf("PorcelainUntrackedPaths(\".\", ci=%v) = %+v", ci, untracked)
			}

			wtDiv := PorcelainDivergentPaths(entries, ".", ci, PorcelainDivergentWorktree, nil)
			wtRels := make([]string, len(wtDiv))
			for i, p := range wtDiv {
				wtRels[i] = p.Rel
			}
			wantWT := []string{"new_name.go", "worktree_only.go", "both.go"}
			if !slices.Equal(wtRels, wantWT) {
				t.Errorf("PorcelainDivergentPaths(\".\", ci=%v, worktree) = %v, want %v", ci, wtRels, wantWT)
			}

			headDiv := PorcelainDivergentPaths(entries, ".", ci, PorcelainDivergentHead, nil)
			headRels := make([]string, len(headDiv))
			for i, p := range headDiv {
				headRels[i] = p.Rel
			}
			wantHead := []string{"new_name.go", "old_name.go", "both.go"}
			if !slices.Equal(headRels, wantHead) {
				t.Errorf("PorcelainDivergentPaths(\".\", ci=%v, head) = %v, want %v", ci, headRels, wantHead)
			}
		}
	})
}

func TestSynthesizeUntrackedDiff(t *testing.T) {
	t.Parallel()

	if got := EscapeSyntheticDiffPath("a\\b\nc\rd\te"); got != `a\\b\nc\rd\te` {
		t.Fatalf("EscapeSyntheticDiffPath() = %q", got)
	}

	root := t.TempDir()
	writeFileForEnginesTest(t, root, "hello.txt", []byte("line1\nline2\n"))
	writeFileForEnginesTest(t, root, "empty.txt", []byte(""))
	writeFileForEnginesTest(t, root, "bin.dat", []byte{0x01, 0x00, 0x02})
	writeFileForEnginesTest(t, root, "bad_utf8.txt", []byte{'a', 0xff, 'b', '\n'})
	writeFileForEnginesTest(t, root, "big_text.txt", []byte(strings.Repeat("x", 200)))
	writeFileForEnginesTest(t, root, "big_bin.dat", append([]byte{0x00}, []byte(strings.Repeat("y", 200))...))

	hasSymlink := false
	if runtime.GOOS != "windows" {
		if err := os.Symlink("hello.txt", filepath.Join(root, "link.txt")); err == nil {
			hasSymlink = true
		}
	}

	rootHandle, err := os.OpenRoot(root)
	if err != nil {
		t.Fatalf("os.OpenRoot: %v", err)
	}
	defer rootHandle.Close()

	// 1. Silent/strict UTF-8 mode (check-bar semantics).
	silentRes := SynthesizeUntrackedDiff(rootHandle, []string{"hello.txt", "empty.txt", "bin.dat", "bad_utf8.txt", "big_text.txt"}, UntrackedDiffOptions{
		MaxFileBytes: 64,
		RequireUTF8:  true,
		GitPaths:     []string{"sub/hello.txt", "sub/empty.txt", "sub/bin.dat", "sub/bad_utf8.txt", "sub/big_text.txt"},
		TransformHeaderPath: func(_, safeGit string) string {
			return safeGit + "#tag"
		},
	})
	if len(silentRes.StatLines) != 0 {
		t.Fatalf("expected no stat lines when EmitDiagnostics=false, got %v", silentRes.StatLines)
	}
	if len(silentRes.AddedRelPaths) != 5 {
		t.Fatalf("AddedRelPaths len = %d, want 5", len(silentRes.AddedRelPaths))
	}
	if !strings.Contains(silentRes.Diff, "+++ b/sub/hello.txt#tag\n@@ -0,0 +1,2 @@\n+line1\n+line2\n") {
		t.Fatalf("unexpected silent diff:\n%s", silentRes.Diff)
	}
	if strings.Contains(silentRes.Diff, "new file mode") || strings.Contains(silentRes.Diff, "bad_utf8") || strings.Contains(silentRes.Diff, "bin.dat") {
		t.Fatalf("silent mode leaked skipped entries:\n%s", silentRes.Diff)
	}

	// 2. Diagnostic mode (pre-commit semantics): binary, oversize, empty, invalid UTF-8 replacement, symlink, MaxFiles.
	diagPaths := []string{"hello.txt", "empty.txt", "bin.dat", "bad_utf8.txt", "big_text.txt", "big_bin.dat"}
	if hasSymlink {
		diagPaths = append(diagPaths, "link.txt")
	}
	diagPaths = append(diagPaths, "extra_omitted.txt")
	maxFiles := len(diagPaths) - 1

	diagRes := SynthesizeUntrackedDiff(rootHandle, diagPaths, UntrackedDiffOptions{
		MaxFiles:        maxFiles,
		MaxFileBytes:    64,
		MaxTotalBytes:   1024,
		RequireUTF8:     false,
		EmitDiagnostics: true,
	})
	for _, wantSub := range []string{
		"new file mode 100644\n--- /dev/null\n+++ b/hello.txt\n@@ -0,0 +1,2 @@\n+line1\n+line2\n",
		"diff --git a/empty.txt b/empty.txt\nnew file mode 100644\n--- /dev/null\n+++ b/empty.txt\n",
		"Binary files /dev/null and b/bin.dat differ",
		"Binary files /dev/null and b/big_bin.dat differ",
		"+a\uFFFDb\n",
		"exceeds pre-commit diff byte cap",
		"additional untracked file(s) omitted",
	} {
		if !strings.Contains(diagRes.Diff, wantSub) {
			t.Errorf("diagnostic diff missing %q:\n%s", wantSub, diagRes.Diff)
		}
	}
	if hasSymlink && !strings.Contains(diagRes.Diff, "symlink or non-regular file skipped for safety") {
		t.Errorf("diagnostic diff missing symlink skip notice:\n%s", diagRes.Diff)
	}
}

func TestDoublestarBlockedAndIgnoreGlobs(t *testing.T) {
	t.Parallel()

	t.Run("sanitize_doublestar_linear_and_edge_cases", func(t *testing.T) {
		t.Parallel()
		for _, raw := range []string{
			"*.env",
			"file{a,b}.txt",
			"file[abc.txt",
			"file[].txt",
			"file[!].txt",
			"file[]a].txt",
			"file[!]a].txt",
			`a\b[c\d]`,
			"*" + strings.Repeat("[", 400) + "z",
		} {
			sanitized := SanitizeDoublestarPattern(raw)
			if !doublestar.ValidatePattern(sanitized) {
				t.Errorf("SanitizeDoublestarPattern(%q) = %q failed ValidatePattern", raw, sanitized)
			}
		}
		// Braces must match literally, never expand alternatives.
		if MatchesBlockedStagedGlob("filea.txt", []string{"file{a,b}.txt"}) {
			t.Fatalf("braces unexpectedly expanded in BlockedGlobMatcher")
		}
		if !MatchesBlockedStagedGlob("file{a,b}.txt", []string{"file{a,b}.txt"}) {
			t.Fatalf("literal braces failed to match in BlockedGlobMatcher")
		}
		// dirOnly must NEVER match a regular file literally named "foo" or "a/foo".
		for _, p := range []string{"foo", "a/foo", "a/b/foo"} {
			if MatchesBlockedStagedGlob(p, []string{"foo/"}) {
				t.Errorf("dirOnly foo/ erroneously matched file %q", p)
			}
		}
		for _, p := range []string{"foo/bar", "a/foo/bar", "a/foo/b/c"} {
			if !MatchesBlockedStagedGlob(p, []string{"foo/"}) {
				t.Errorf("dirOnly foo/ failed to match nested file %q", p)
			}
		}
		// Stress linear time on unclosed brackets + braces.
		start := time.Now()
		_ = SanitizeDoublestarPattern("*" + strings.Repeat("[{", 5000) + "z")
		if elapsed := time.Since(start); elapsed > testutil.LinearBudget(time.Second) {
			t.Fatalf("SanitizeDoublestarPattern stress took %v", elapsed)
		}
	})

	t.Run("posix_path_match_and_ignore_glob_matcher", func(t *testing.T) {
		t.Parallel()
		posixCases := []struct {
			normRel string
			pattern string
			want    bool
		}{
			{"src/foo/bar.py", "*.py", true},
			{"src/foo/bar.py", "foo/bar.py", true},
			{"src/foo/bar.py", "foo/b?r.py", true},
			{"src/foo/bar.py", "foo/b[a-c]r.py", true},
			{"src/foo/bar.py", "foo/b[!a-c]r.py", false},
			{"src/foo/bar.py", "/src/foo/bar.py", false},
			{"src/foo/bar.py", "foo/bar.py/", true},
			{"a/b", "**", true},
			{"a/b", "**/**", true},
			{"foo", "**/foo", true},
			{"a/b/foo", "**/foo", true},
			{"bar/foo", "foo/**", true},
			{"bar/foo/baz/qux", "foo/**", true},
			{"x/a/y/z/b", "a/**/b", true},
			{"a/b/c", "a/**/b", false},
			{"p/a/q/b/r/c", "a/**/b/**/c", true},
			{"p/a/b/c", "a/**/b/**/c", true},
			{"p/a/q/b/r/d", "a/**/b/**/c", false},
			{"tests/fixtures/deep/sub/test_x.py", "**/fixtures/**/*.py", true},
			{"tests/fixtures/test_x.py", "**/fixtures/**/*.py", true},
			{"tests/fixtures/sub/keep_test.go", "fixtures/*", false},
			{"tests/fixtures/widget.test.ts", "fixtures/*", true},
		}
		for _, tc := range posixCases {
			if got := PosixPathMatch(tc.normRel, tc.pattern); got != tc.want {
				t.Errorf("PosixPathMatch(%q, %q) = %v, want %v", tc.normRel, tc.pattern, got, tc.want)
			}
			m := CompileIgnoreGlobs([]string{tc.pattern})
			if got := m.MatchPosixSuffix(tc.normRel); got != tc.want {
				t.Errorf("MatchPosixSuffix(%q, %q) = %v, want %v", tc.normRel, tc.pattern, got, tc.want)
			}
		}

		// ShouldPruneDir must never over-prune on consecutive slashes, leading slash,
		// relative single-level globs, or non-matching trailing-slash/repeated-** globs.
		for _, glob := range []string{
			"tests//**",
			"tests///**",
			"a/**//**",
			"tests/sub///**",
			"/**",
			"fixtures/*",
			"tests/fixtures/*.py",
			"tests*fixtures/**/",
			"tests*fixtures/**/**",
		} {
			m := CompileIgnoreGlobs([]string{glob})
			for _, dir := range []string{"tests", "tests/sub", "tests/fixtures", "tests/sub/fixtures", "tests/a"} {
				if m.ShouldPruneDir(dir) {
					t.Errorf("glob %q erroneously pruned dir %q", glob, dir)
				}
			}
			if glob == "tests*fixtures/**/" || glob == "tests*fixtures/**/**" {
				if m.Match("tests/sub/fixtures/test_a.py") {
					t.Errorf("glob %q erroneously matched tests/sub/fixtures/test_a.py", glob)
				}
			}
		}

		// Valid directory-wide ignore globs DO prune matching subtrees.
		pruneMatcher := CompileIgnoreGlobs([]string{"**/generated/**", "tests/vendor/*"})
		if !pruneMatcher.ShouldPruneDir("tests/deep/generated") {
			t.Errorf("expected **/generated/** to prune tests/deep/generated")
		}
		if !pruneMatcher.ShouldPruneDir("tests/vendor") {
			t.Errorf("expected tests/vendor/* to prune tests/vendor")
		}
		if pruneMatcher.ShouldPruneDir("tests/unit") {
			t.Errorf("did not expect tests/unit to be pruned")
		}

		// Case-insensitive fnmatch option folds case on full-path/basename match.
		ciTrue := true
		ciFalse := false
		if !CompileIgnoreGlobsWithOptions([]string{"TESTS/FIXTURES/*"}, IgnoreGlobOptions{CaseInsensitiveFnmatch: &ciTrue}).Match("tests/fixtures/a.py") {
			t.Errorf("expected case-insensitive fnmatch to match")
		}
		if CompileIgnoreGlobsWithOptions([]string{"TESTS/FIXTURES/*"}, IgnoreGlobOptions{CaseInsensitiveFnmatch: &ciFalse}).Match("tests/fixtures/a.py") {
			t.Errorf("expected case-sensitive fnmatch not to match")
		}
	})

	t.Run("match_audit_path_pattern", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			path string
			pat  string
			ci   bool
			want bool
		}{
			{"internal/billing/ledger.go", "internal/billing/**", false, true},
			{"internal/billing/sub/ledger.go", "internal/billing/**", false, true},
			{"internal/billing", "internal/billing/**", false, true},
			{"custom/OldGuard.go", "custom/oldguard.go", true, true},
			{"custom/OldGuard.go", "custom/oldguard.go", false, false},
			{"docs/bench_notes.md", "docs/bench_*.md", false, true},
			{"docs/sub/bench_notes.md", "docs/bench_*.md", false, false},
			{"db/migrations/001.sql", "*.sql", false, true},
			{"internal/auth/jwt.go", "internal/auth", false, true},
			{"internal/authz/jwt.go", "internal/auth", false, false},
			{"src/file{a,b}.go", "src/file{a,b}.go", false, true},
			{"src/filea.go", "src/file{a,b}.go", false, false},
		}
		for _, tc := range cases {
			if got := MatchAuditPathPattern(tc.path, tc.pat, tc.ci); got != tc.want {
				t.Errorf("MatchAuditPathPattern(%q, %q, %v) = %v, want %v", tc.path, tc.pat, tc.ci, got, tc.want)
			}
		}
	})
}
