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
