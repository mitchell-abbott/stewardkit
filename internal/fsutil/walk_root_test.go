package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func mustWriteWalkFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func openWalkTestRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot(%s): %v", dir, err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func TestWalkRootBounded(t *testing.T) {
	t.Parallel()

	t.Run("deterministic_order_start_rel_dir_and_skip_dir", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		mustWriteWalkFile(t, filepath.Join(root, "z.txt"), []byte("z"))
		mustWriteWalkFile(t, filepath.Join(root, "a.txt"), []byte("a"))
		mustWriteWalkFile(t, filepath.Join(root, "sub", "b.txt"), []byte("b"))
		mustWriteWalkFile(t, filepath.Join(root, "sub", "a.txt"), []byte("a"))
		mustWriteWalkFile(t, filepath.Join(root, "vendor", "skip.txt"), []byte("skip"))
		mustWriteWalkFile(t, filepath.Join(root, "node_modules", "skip2.txt"), []byte("skip2"))

		r := openWalkTestRoot(t, root)
		state := NewRootWalkState(RootWalkBudget{
			MaxFiles:      100,
			MaxDirs:       100,
			MaxEntries:    100,
			MaxDirDepth:   8,
			MaxFileBytes:  1024,
			MaxTotalBytes: 4096,
		}, false)

		var visited []string
		WalkRootBounded(r, BoundedWalkOptions{
			StartRelDir: "pkg/",
			State:       state,
			SkipDir: func(name, _ string) bool {
				return IsDefaultSkipDir(name)
			},
			VisitFile: func(_ *os.Root, _, relPath string, _ os.FileInfo) {
				visited = append(visited, relPath)
			},
		})

		want := []string{"pkg/a.txt", "pkg/sub/a.txt", "pkg/sub/b.txt", "pkg/z.txt"}
		if !reflect.DeepEqual(visited, want) {
			t.Fatalf("visited = %v, want %v", visited, want)
		}
		if state.VisitedDirs != 2 {
			t.Fatalf("VisitedDirs = %d, want 2 (root + sub; skipped dirs must not count)", state.VisitedDirs)
		}
		if state.Truncated {
			t.Fatalf("expected Truncated=false, got true")
		}
	})

	t.Run("depth_dir_and_entry_budget_caps", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		mustWriteWalkFile(t, filepath.Join(root, "d0.txt"), []byte("0"))
		mustWriteWalkFile(t, filepath.Join(root, "l1", "d1.txt"), []byte("1"))
		mustWriteWalkFile(t, filepath.Join(root, "l1", "l2", "d2.txt"), []byte("2"))
		mustWriteWalkFile(t, filepath.Join(root, "l1", "l2", "l3", "d3.txt"), []byte("3"))

		r := openWalkTestRoot(t, root)

		// Depth cap: MaxDirDepth=1 visits depth 0 and depth 1, stops before depth 2.
		depthState := NewRootWalkState(RootWalkBudget{
			MaxFiles:      100,
			MaxDirs:       100,
			MaxEntries:    100,
			MaxDirDepth:   1,
			MaxFileBytes:  1024,
			MaxTotalBytes: 4096,
		}, false)
		var depthVisited []string
		WalkRootBounded(r, BoundedWalkOptions{
			State: depthState,
			VisitFile: func(_ *os.Root, _, relPath string, _ os.FileInfo) {
				depthVisited = append(depthVisited, relPath)
			},
		})
		wantDepth := []string{"d0.txt", "l1/d1.txt"}
		if !reflect.DeepEqual(depthVisited, wantDepth) {
			t.Fatalf("depthVisited = %v, want %v", depthVisited, wantDepth)
		}
		if !depthState.Truncated {
			t.Fatalf("expected depth cap to set Truncated=true")
		}
		if depthState.VisitedDirs != 2 {
			t.Fatalf("depthState.VisitedDirs = %d, want 2", depthState.VisitedDirs)
		}

		// MaxDirs cap: MaxDirs=1 visits only root directory.
		dirState := NewRootWalkState(RootWalkBudget{
			MaxFiles:      100,
			MaxDirs:       1,
			MaxEntries:    100,
			MaxDirDepth:   8,
			MaxFileBytes:  1024,
			MaxTotalBytes: 4096,
		}, false)
		var dirVisited []string
		WalkRootBounded(r, BoundedWalkOptions{
			State: dirState,
			VisitFile: func(_ *os.Root, _, relPath string, _ os.FileInfo) {
				dirVisited = append(dirVisited, relPath)
			},
		})
		if !reflect.DeepEqual(dirVisited, []string{"d0.txt"}) {
			t.Fatalf("dirVisited = %v, want [d0.txt]", dirVisited)
		}
		if !dirState.Truncated || dirState.VisitedDirs != 1 {
			t.Fatalf("expected Truncated=true and VisitedDirs=1, got truncated=%v dirs=%d", dirState.Truncated, dirState.VisitedDirs)
		}

		// MaxEntries cap: wide directory with 20 files capped at 5 entries.
		wideDir := t.TempDir()
		for i := 0; i < 20; i++ {
			mustWriteWalkFile(t, filepath.Join(wideDir, fmt.Sprintf("f_%02d.txt", i)), []byte("x"))
		}
		wideRoot := openWalkTestRoot(t, wideDir)
		entryState := NewRootWalkState(RootWalkBudget{
			MaxFiles:      100,
			MaxDirs:       100,
			MaxEntries:    5,
			MaxDirDepth:   8,
			MaxFileBytes:  1024,
			MaxTotalBytes: 4096,
		}, false)
		entryCount := 0
		WalkRootBounded(wideRoot, BoundedWalkOptions{
			State: entryState,
			VisitFile: func(_ *os.Root, _, _ string, _ os.FileInfo) {
				entryCount++
			},
		})
		if entryState.VisitedEntries != 5 || entryCount != 5 || !entryState.Truncated {
			t.Fatalf("expected VisitedEntries=5 count=5 Truncated=true, got entries=%d count=%d truncated=%v",
				entryState.VisitedEntries, entryCount, entryState.Truncated)
		}
	})

	t.Run("file_and_byte_budget_caps", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		for i := 0; i < 5; i++ {
			mustWriteWalkFile(t, filepath.Join(root, fmt.Sprintf("file_%d.txt", i)), []byte("0123456789"))
		}
		r := openWalkTestRoot(t, root)

		// MaxFiles cap = 2.
		fileState := NewRootWalkState(RootWalkBudget{
			MaxFiles:      2,
			MaxDirs:       10,
			MaxEntries:    100,
			MaxDirDepth:   4,
			MaxFileBytes:  100,
			MaxTotalBytes: 1000,
		}, false)
		var readFiles []string
		WalkRootBounded(r, BoundedWalkOptions{
			State: fileState,
			VisitFile: func(dirRoot *os.Root, name, relPath string, linfo os.FileInfo) {
				if _, ok := ReadBudgetedRegularUTF8InOpenRoot(dirRoot, name, relPath, linfo, fileState, nil); ok {
					readFiles = append(readFiles, relPath)
				}
			},
		})
		if len(readFiles) != 2 || fileState.FileCount != 2 || !fileState.Truncated {
			t.Fatalf("file cap failed: read=%v count=%d truncated=%v", readFiles, fileState.FileCount, fileState.Truncated)
		}

		// MaxTotalBytes cap = 25 (two 10-byte files fit; third 10-byte file exceeds 5 remaining bytes).
		byteState := NewRootWalkState(RootWalkBudget{
			MaxFiles:      10,
			MaxDirs:       10,
			MaxEntries:    100,
			MaxDirDepth:   4,
			MaxFileBytes:  100,
			MaxTotalBytes: 25,
		}, false)
		var readByBytes []string
		WalkRootBounded(r, BoundedWalkOptions{
			State: byteState,
			VisitFile: func(dirRoot *os.Root, name, relPath string, linfo os.FileInfo) {
				if _, ok := ReadBudgetedRegularUTF8InOpenRoot(dirRoot, name, relPath, linfo, byteState, nil); ok {
					readByBytes = append(readByBytes, relPath)
				}
			},
		})
		if len(readByBytes) != 2 || byteState.TotalBytes != 20 || !byteState.Truncated {
			t.Fatalf("byte cap failed: read=%v totalBytes=%d truncated=%v", readByBytes, byteState.TotalBytes, byteState.Truncated)
		}
	})

	t.Run("rejects_symlink_dirs_and_files", func(t *testing.T) {
		t.Parallel()
		outside := t.TempDir()
		mustWriteWalkFile(t, filepath.Join(outside, "secret.txt"), []byte("outside"))
		outsideDir := filepath.Join(outside, "extdir")
		mustWriteWalkFile(t, filepath.Join(outsideDir, "nested.txt"), []byte("outside-dir"))

		root := t.TempDir()
		mustWriteWalkFile(t, filepath.Join(root, "real.txt"), []byte("real"))
		mustWriteWalkFile(t, filepath.Join(root, "realdir", "inside.txt"), []byte("inside"))

		if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "link_file.txt")); err != nil {
			t.Skipf("symlinks unsupported in this environment: %v", err)
		}
		if err := os.Symlink(outsideDir, filepath.Join(root, "link_dir")); err != nil {
			t.Skipf("directory symlinks unsupported in this environment: %v", err)
		}
		if err := os.Symlink(filepath.Join(root, "realdir"), filepath.Join(root, "internal_link_dir")); err != nil {
			t.Skipf("internal directory symlinks unsupported in this environment: %v", err)
		}

		r := openWalkTestRoot(t, root)
		state := NewRootWalkState(RootWalkBudget{
			MaxFiles:      100,
			MaxDirs:       100,
			MaxEntries:    100,
			MaxDirDepth:   8,
			MaxFileBytes:  1024,
			MaxTotalBytes: 4096,
		}, false)

		var visited []string
		WalkRootBounded(r, BoundedWalkOptions{
			State: state,
			VisitFile: func(dirRoot *os.Root, name, relPath string, linfo os.FileInfo) {
				if _, ok := ReadBudgetedRegularUTF8InOpenRoot(dirRoot, name, relPath, linfo, state, nil); ok {
					visited = append(visited, relPath)
				}
			},
		})
		want := []string{"real.txt", "realdir/inside.txt"}
		if !reflect.DeepEqual(visited, want) {
			t.Fatalf("visited = %v, want %v (symlinks must be rejected)", visited, want)
		}

		// Direct read with symlink knownLinfo must also reject without charging budget.
		linfo, err := r.Lstat("link_file.txt")
		if err != nil {
			t.Fatalf("Lstat(link_file.txt): %v", err)
		}
		beforeFiles := state.FileCount
		if data, ok := ReadBudgetedRegularUTF8InOpenRoot(r, "link_file.txt", "link_file.txt", linfo, state, nil); ok || data != nil {
			t.Fatalf("expected symlink file read to be rejected")
		}
		if state.FileCount != beforeFiles {
			t.Fatalf("expected rejected symlink pre-check not to increment FileCount (%d -> %d)", beforeFiles, state.FileCount)
		}
	})

	t.Run("nil_guards_and_zero_budget_fail_closed", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		mustWriteWalkFile(t, filepath.Join(root, "a.txt"), []byte("hello"))
		r := openWalkTestRoot(t, root)

		// Nil root or nil state must not panic.
		WalkRootBounded(nil, BoundedWalkOptions{State: NewRootWalkState(RootWalkBudget{MaxFiles: 1, MaxTotalBytes: 10}, false)})
		WalkRootBounded(r, BoundedWalkOptions{})

		var nilState *RootWalkState
		if !nilState.BudgetExhausted() {
			t.Fatalf("expected nil state BudgetExhausted()=true")
		}
		if nilState.IsLoaded("a.txt", nil) {
			t.Fatalf("expected nil state IsLoaded()=false")
		}
		nilState.MarkLoaded("a.txt", nil) // must not panic

		// Zero budget fails closed immediately.
		zeroState := NewRootWalkState(RootWalkBudget{}, false)
		called := false
		WalkRootBounded(r, BoundedWalkOptions{
			State: zeroState,
			VisitFile: func(_ *os.Root, _, _ string, _ os.FileInfo) {
				called = true
			},
		})
		if called || !zeroState.Truncated {
			t.Fatalf("expected zero budget to fail closed without visiting files: called=%v truncated=%v", called, zeroState.Truncated)
		}
	})

	t.Run("classify_child_root_err_symlink_escape_loop_and_not_dir", func(t *testing.T) {
		t.Parallel()
		if isRootPathEscapeErr(nil) {
			t.Fatalf("isRootPathEscapeErr(nil) = true, want false")
		}
		if !isRootPathEscapeErr(errors.New("open link: Path Escapes From Parent")) {
			t.Fatalf("expected isRootPathEscapeErr to match case-insensitively")
		}
		if isRootPathEscapeErr(errors.New("permission denied")) {
			t.Fatalf("unexpected isRootPathEscapeErr match on permission denied")
		}

		escapeOrig := errors.New("openat link: path escapes from parent")
		escapeWrapped := classifyChildRootErr("open directory", "link", escapeOrig)
		if !errors.Is(escapeWrapped, ErrSymlinkOrJunction) || !errors.Is(escapeWrapped, escapeOrig) {
			t.Fatalf("escape error = %v, want both ErrSymlinkOrJunction and original error", escapeWrapped)
		}

		loopOrig := errors.New("lstat loop: too many links")
		loopWrapped := classifyChildRootErr("inspect directory", "loop", loopOrig)
		if !errors.Is(loopWrapped, ErrSymlinkOrJunction) || !errors.Is(loopWrapped, loopOrig) {
			t.Fatalf("loop error = %v, want both ErrSymlinkOrJunction and original error", loopWrapped)
		}

		notExistWrapped := classifyChildRootErr("open directory", "missing", os.ErrNotExist)
		if !errors.Is(notExistWrapped, os.ErrNotExist) || errors.Is(notExistWrapped, ErrSymlinkOrJunction) || errors.Is(notExistWrapped, ErrNotDirectory) {
			t.Fatalf("not-exist error = %v, want plain os.ErrNotExist", notExistWrapped)
		}

		permWrapped := classifyChildRootErr("open directory", "locked", os.ErrPermission)
		if !errors.Is(permWrapped, os.ErrPermission) || errors.Is(permWrapped, ErrSymlinkOrJunction) || errors.Is(permWrapped, ErrNotDirectory) {
			t.Fatalf("permission error = %v, want wrapped os.ErrPermission only", permWrapped)
		}

		root := t.TempDir()
		mustWriteWalkFile(t, filepath.Join(root, "plain.txt"), []byte("hi"))
		r := openWalkTestRoot(t, root)
		if _, err := OpenVerifiedChildRoot(r, "plain.txt"); !errors.Is(err, ErrNotDirectory) {
			t.Fatalf("OpenVerifiedChildRoot(plain.txt) err = %v, want ErrNotDirectory", err)
		}
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(root, "escape_dir")); err == nil {
			if _, err := OpenVerifiedChildRoot(r, "escape_dir"); !errors.Is(err, ErrSymlinkOrJunction) {
				t.Fatalf("OpenVerifiedChildRoot(escape_dir) err = %v, want ErrSymlinkOrJunction", err)
			}
		}
	})
}

func TestReadBudgetedRegularUTF8InOpenRoot(t *testing.T) {
	t.Parallel()

	t.Run("valid_utf8_and_on_read_timing", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		mustWriteWalkFile(t, filepath.Join(root, "ok.txt"), []byte("hello utf-8 世界"))
		r := openWalkTestRoot(t, root)

		state := NewRootWalkState(RootWalkBudget{
			MaxFiles:      10,
			MaxDirs:       10,
			MaxEntries:    100,
			MaxDirDepth:   4,
			MaxFileBytes:  1024,
			MaxTotalBytes: 4096,
		}, false)

		onReadCalls := 0
		observedFileCountAtOnRead := -1
		raw, ok := ReadBudgetedRegularUTF8InOpenRoot(r, "ok.txt", "ok.txt", nil, state, func() {
			onReadCalls++
			// onRead fires immediately after io.ReadAll, before FileCount is incremented.
			observedFileCountAtOnRead = state.FileCount
		})
		if !ok || string(raw) != "hello utf-8 世界" {
			t.Fatalf("got (%q, %v), want (%q, true)", string(raw), ok, "hello utf-8 世界")
		}
		if onReadCalls != 1 || observedFileCountAtOnRead != 0 {
			t.Fatalf("onRead timing mismatch: calls=%d fileCountAtHook=%d", onReadCalls, observedFileCountAtOnRead)
		}
		if state.FileCount != 1 || state.TotalBytes != int64(len("hello utf-8 世界")) {
			t.Fatalf("unexpected accounting: FileCount=%d TotalBytes=%d", state.FileCount, state.TotalBytes)
		}

		// Re-reading an already-loaded file skips without calling onRead or double-charging.
		if _, ok2 := ReadBudgetedRegularUTF8InOpenRoot(r, "ok.txt", "ok.txt", nil, state, func() {
			onReadCalls++
		}); ok2 {
			t.Fatalf("expected second read of already-loaded path to return false")
		}
		if onReadCalls != 1 || state.FileCount != 1 {
			t.Fatalf("expected already-loaded skip without onRead/charge, got calls=%d count=%d", onReadCalls, state.FileCount)
		}
	})

	t.Run("charges_budget_on_nul_invalid_utf8_and_oversize", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		nulData := []byte("abc\x00def")
		badUTF8 := []byte{0xff, 0xfe, 0xfd}
		bigData := []byte(strings.Repeat("x", 50))
		emptyData := []byte{}

		mustWriteWalkFile(t, filepath.Join(root, "nul.bin"), nulData)
		mustWriteWalkFile(t, filepath.Join(root, "bad.bin"), badUTF8)
		mustWriteWalkFile(t, filepath.Join(root, "big.txt"), bigData)
		mustWriteWalkFile(t, filepath.Join(root, "empty.txt"), emptyData)

		r := openWalkTestRoot(t, root)
		state := NewRootWalkState(RootWalkBudget{
			MaxFiles:      10,
			MaxDirs:       10,
			MaxEntries:    100,
			MaxDirDepth:   4,
			MaxFileBytes:  20,
			MaxTotalBytes: 200,
		}, false)

		onReadCount := 0
		hook := func() { onReadCount++ }

		if _, ok := ReadBudgetedRegularUTF8InOpenRoot(r, "nul.bin", "nul.bin", nil, state, hook); ok {
			t.Fatalf("expected NUL file to be rejected")
		}
		if _, ok := ReadBudgetedRegularUTF8InOpenRoot(r, "bad.bin", "bad.bin", nil, state, hook); ok {
			t.Fatalf("expected invalid-UTF-8 file to be rejected")
		}
		if _, ok := ReadBudgetedRegularUTF8InOpenRoot(r, "empty.txt", "empty.txt", nil, state, hook); ok {
			t.Fatalf("expected empty file to be rejected")
		}
		// Oversize without knownLinfo hits finfo.Size() > limitBytes: charges FileCount + min(size, limitBytes) and sets Truncated.
		if _, ok := ReadBudgetedRegularUTF8InOpenRoot(r, "big.txt", "big.txt", nil, state, hook); ok {
			t.Fatalf("expected oversize file to be rejected")
		}

		// onRead fires for nul.bin, bad.bin, and empty.txt (not big.txt which failed finfo.Size() > limitBytes before ReadAll).
		if onReadCount != 3 {
			t.Fatalf("onReadCount = %d, want 3", onReadCount)
		}
		if state.FileCount != 4 {
			t.Fatalf("FileCount = %d, want 4", state.FileCount)
		}
		wantBytes := int64(len(nulData)) + int64(len(badUTF8)) + 0 + 20
		if state.TotalBytes != wantBytes {
			t.Fatalf("TotalBytes = %d, want %d", state.TotalBytes, wantBytes)
		}
		if !state.Truncated {
			t.Fatalf("expected Truncated=true after oversize file")
		}
	})

	t.Run("known_linfo_prefilters_and_oversize_truncation", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		mustWriteWalkFile(t, filepath.Join(root, "empty.txt"), []byte{})
		mustWriteWalkFile(t, filepath.Join(root, "oversize.txt"), []byte("123456789012345"))
		r := openWalkTestRoot(t, root)

		state := NewRootWalkState(RootWalkBudget{
			MaxFiles:      10,
			MaxDirs:       10,
			MaxEntries:    100,
			MaxDirDepth:   4,
			MaxFileBytes:  10,
			MaxTotalBytes: 100,
		}, false)

		onReadCalled := false
		emptyInfo, err := r.Lstat("empty.txt")
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := ReadBudgetedRegularUTF8InOpenRoot(r, "empty.txt", "empty.txt", emptyInfo, state, func() { onReadCalled = true }); ok {
			t.Fatalf("expected 0-byte knownLinfo file to be skipped")
		}
		if onReadCalled || state.FileCount != 0 || state.Truncated {
			t.Fatalf("0-byte knownLinfo should skip cleanly without charging or truncating: onRead=%v count=%d truncated=%v",
				onReadCalled, state.FileCount, state.Truncated)
		}

		bigInfo, err := r.Lstat("oversize.txt")
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := ReadBudgetedRegularUTF8InOpenRoot(r, "oversize.txt", "oversize.txt", bigInfo, state, func() { onReadCalled = true }); ok {
			t.Fatalf("expected oversize knownLinfo file to be rejected")
		}
		if onReadCalled || state.FileCount != 0 || !state.Truncated {
			t.Fatalf("oversize knownLinfo should truncate without opening/charging: onRead=%v count=%d truncated=%v",
				onReadCalled, state.FileCount, state.Truncated)
		}
	})

	t.Run("case_insensitive_and_same_file_loaded_aliasing", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		p1 := filepath.Join(root, "Alpha.go")
		p2 := filepath.Join(root, "beta.go")
		mustWriteWalkFile(t, p1, []byte("package a"))
		mustWriteWalkFile(t, p2, []byte("package b"))

		info1, err := os.Stat(p1)
		if err != nil {
			t.Fatal(err)
		}
		info2, err := os.Stat(p2)
		if err != nil {
			t.Fatal(err)
		}

		// Case-insensitive mode aliases differing case even with nil FileInfo.
		ciState := NewRootWalkState(RootWalkBudget{MaxFiles: 10, MaxTotalBytes: 1000}, true)
		ciState.MarkLoaded("pkg/Alpha.go", nil)
		if !ciState.IsLoaded("pkg/Alpha.go", nil) {
			t.Fatalf("expected exact path match with nil FileInfo")
		}
		if !ciState.IsLoaded("pkg/alpha.go", nil) {
			t.Fatalf("expected case-insensitive alias match")
		}

		// Case-sensitive mode matches exact path or same underlying file (os.SameFile),
		// but distinguishes different files whose names only differ in case.
		csState := NewRootWalkState(RootWalkBudget{MaxFiles: 10, MaxTotalBytes: 1000}, false)
		csState.MarkLoaded("pkg/Alpha.go", info1)
		if !csState.IsLoaded("pkg/Alpha.go", nil) {
			t.Fatalf("expected exact path match in case-sensitive mode")
		}
		if !csState.IsLoaded("pkg/alpha.go", info1) {
			t.Fatalf("expected os.SameFile match in case-sensitive mode")
		}
		if csState.IsLoaded("pkg/alpha.go", info2) {
			t.Fatalf("expected distinct FileInfo with different case NOT to alias in case-sensitive mode")
		}
		if csState.IsLoaded("pkg/alpha.go", nil) {
			t.Fatalf("expected nil FileInfo with different case NOT to alias in case-sensitive mode")
		}
	})
}

func TestDefaultSkipDirsAndNormalizeLineEndings(t *testing.T) {
	t.Parallel()

	t.Run("default_skip_dir_case_insensitive_vs_exact", func(t *testing.T) {
		t.Parallel()
		canonical := []string{
			".git", "vendor", "node_modules", "dist", "build", "target",
			".venv", "venv", "__pycache__", ".pytest_cache", ".terraform",
			".next", ".nuxt", ".dart_tool", ".gradle", ".zig-cache",
			"zig-out", "_build", "bin", "obj", "deps", "out", "coverage",
		}
		if len(defaultSkipDirs) != len(canonical) {
			t.Fatalf("defaultSkipDirs has %d entries, want %d", len(defaultSkipDirs), len(canonical))
		}
		for _, dir := range canonical {
			if !IsDefaultSkipDir(dir) {
				t.Errorf("IsDefaultSkipDir(%q) = false, want true", dir)
			}
			if !IsDefaultSkipDirExact(dir) {
				t.Errorf("IsDefaultSkipDirExact(%q) = false, want true", dir)
			}
			upper := strings.ToUpper(dir)
			if !IsDefaultSkipDir(upper) {
				t.Errorf("IsDefaultSkipDir(%q) = false, want true", upper)
			}
			if IsDefaultSkipDirExact(upper) {
				t.Errorf("IsDefaultSkipDirExact(%q) = true, want false", upper)
			}
		}

		for _, keep := range []string{"src", "internal", "cmd", "pkg", "docs", "tests", ""} {
			if IsDefaultSkipDir(keep) {
				t.Errorf("IsDefaultSkipDir(%q) = true, want false", keep)
			}
			if IsDefaultSkipDirExact(keep) {
				t.Errorf("IsDefaultSkipDirExact(%q) = true, want false", keep)
			}
		}
	})

	t.Run("normalize_line_endings", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			in   string
			want string
		}{
			{name: "empty", in: "", want: ""},
			{name: "lf_only", in: "a\nb\nc\n", want: "a\nb\nc\n"},
			{name: "crlf", in: "a\r\nb\r\nc\r\n", want: "a\nb\nc\n"},
			{name: "lone_cr", in: "a\rb\rc", want: "a\nb\nc"},
			{name: "mixed", in: "a\r\nb\rc\nd\r\n\r", want: "a\nb\nc\nd\n\n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := NormalizeLineEndings(tc.in); got != tc.want {
					t.Fatalf("NormalizeLineEndings(%q) = %q, want %q", tc.in, got, tc.want)
				}
			})
		}
	})
}
