package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/testutil"
)

func TestIsSymlinkOrJunction(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	regular := filepath.Join(tmp, "file.txt")
	if err := os.WriteFile(regular, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	if got, err := IsSymlinkOrJunction(regular); err != nil || got {
		t.Fatalf("IsSymlinkOrJunction(regular) = (%v, %v), want (false, nil)", got, err)
	}
	if IsInfoSymlinkOrJunction(nil) {
		t.Fatal("IsInfoSymlinkOrJunction(nil) = true, want false")
	}
	if regInfo, err := os.Lstat(regular); err != nil || IsInfoSymlinkOrJunction(regInfo) {
		t.Fatalf("IsInfoSymlinkOrJunction(regular) = true (err=%v), want false", err)
	}

	missing := filepath.Join(tmp, "does-not-exist.txt")
	if got, err := IsSymlinkOrJunction(missing); err != nil || got {
		t.Fatalf("IsSymlinkOrJunction(missing) = (%v, %v), want (false, nil)", got, err)
	}

	link := filepath.Join(tmp, "link.txt")
	if err := os.Symlink(regular, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if got, err := IsSymlinkOrJunction(link); err != nil || !got {
		t.Fatalf("IsSymlinkOrJunction(link) = (%v, %v), want (true, nil)", got, err)
	}
	if linkInfo, err := os.Lstat(link); err != nil || !IsInfoSymlinkOrJunction(linkInfo) {
		t.Fatalf("IsInfoSymlinkOrJunction(link) = false (err=%v), want true", err)
	}

	dangling := filepath.Join(tmp, "dangling.txt")
	if err := os.Symlink(filepath.Join(tmp, "nonexistent"), dangling); err != nil {
		t.Fatal(err)
	}
	if got, err := IsSymlinkOrJunction(dangling); err != nil || !got {
		t.Fatalf("IsSymlinkOrJunction(dangling) = (%v, %v), want (true, nil)", got, err)
	}
}

func TestIsWithinRootForOS(t *testing.T) {
	t.Parallel()

	winCases := []struct {
		name   string
		root   string
		target string
		want   bool
	}{
		{
			name:   "windows case-folded drive and folder match",
			root:   `C:\Users\Alice\Private`,
			target: `c:\users\alice\private\sub`,
			want:   true,
		},
		{
			name:   "windows exact match differing case and trailing slash",
			root:   `C:\Users\Alice\Private`,
			target: `c:\users\alice\PRIVATE\`,
			want:   true,
		},
		{
			name:   "windows sibling prefix is not contained",
			root:   `C:\Users\Alice\Private`,
			target: `C:\Users\Alice\Private2`,
			want:   false,
		},
		{
			name:   "windows different drives",
			root:   `C:\Users\Alice\Private`,
			target: `D:\Users\Alice\Private\sub`,
			want:   false,
		},
		{
			name:   "windows dotdot escapes root",
			root:   `C:\Users\Alice\Private`,
			target: `c:\users\alice\private\..\other`,
			want:   false,
		},
		{
			name:   "windows mixed slashes inside drive root",
			root:   `C:\`,
			target: `c:/Users/Alice/file.txt`,
			want:   true,
		},
		{
			name:   "windows UNC case-folded match",
			root:   `\\Server\Share\Private`,
			target: `\\server\share\private\nested\doc.md`,
			want:   true,
		},
		{
			name:   "windows UNC different share rejected",
			root:   `\\Server\Share\Private`,
			target: `\\server\other\private\nested`,
			want:   false,
		},
		{
			name:   "windows extended prefix match",
			root:   `\\?\C:\Users\Alice\Private`,
			target: `c:\users\alice\private\sub`,
			want:   true,
		},
		{
			name:   "windows mixed-case extended UNC prefix match",
			root:   `\\?\Unc\Server\Share\Private`,
			target: `\\server\share\private\sub`,
			want:   true,
		},
		{
			name:   "windows device-namespace drive prefix match",
			root:   `C:\Users\Alice\Repo`,
			target: `\\.\C:\Users\Alice\Repo\git.exe`,
			want:   true,
		},
		{
			name:   "windows device-namespace drive prefix respects boundary",
			root:   `C:\Users\Alice\Repo`,
			target: `\\.\C:\Users\Alice\Repo2\git.exe`,
			want:   false,
		},
		{
			name:   "windows forward-slash extended drive prefix match",
			root:   `C:\Users\Alice\Repo`,
			target: "//?/C:/Users/Alice/Repo/git.exe",
			want:   true,
		},
		{
			name:   "windows forward-slash device drive prefix match",
			root:   `C:\Users\Alice\Repo`,
			target: "//./C:/Users/Alice/Repo/git.exe",
			want:   true,
		},
		{
			name:   "windows forward-slash device drive prefix respects boundary",
			root:   `C:\Users\Alice\Repo`,
			target: "//./C:/Users/Alice/Repo2/git.exe",
			want:   false,
		},
		{
			name:   "windows device-namespace UNC prefix match",
			root:   `\\Server\Share\Repo`,
			target: `\\.\UNC\server\share\repo\git.exe`,
			want:   true,
		},
		{
			name:   "windows mixed-slash extended UNC prefix match",
			root:   `\\Server\Share\Repo`,
			target: `\\?\UNC/server/share/repo/git.exe`,
			want:   true,
		},
		{
			name:   "windows forward-slash extended UNC prefix match",
			root:   `\\Server\Share\Repo`,
			target: "//?/UNC/server/share/repo/git.exe",
			want:   true,
		},
		{
			name:   "windows forward-slash device UNC prefix match",
			root:   `\\Server\Share\Repo`,
			target: "//./UNC/server/share/repo/git.exe",
			want:   true,
		},
		{
			name:   "windows forward-slash device UNC prefix respects boundary",
			root:   `\\Server\Share\Repo`,
			target: "//./UNC/server/share/repo2/git.exe",
			want:   false,
		},
		{
			name:   "windows bare extended UNC prefix does not contain drive-relative path",
			root:   `\\?\UNC\`,
			target: `\foo`,
			want:   false,
		},
		{
			name:   "windows bare device UNC prefix does not contain drive-relative path",
			root:   `\\.\UNC\`,
			target: `\foo`,
			want:   false,
		},
		{
			name:   "windows shareless extended UNC does not contain drive-relative path",
			root:   `\\?\UNC\server`,
			target: `\server\foo`,
			want:   false,
		},
		{
			name:   "windows dot-server extended UNC pipe does not match bare pipe",
			root:   `\\?\UNC\.\pipe\foo`,
			target: `\\.\pipe\foo`,
			want:   false,
		},
		{
			name:   "windows named pipe device path untouched",
			root:   `\\.\pipe\foo`,
			target: `\\.\pipe\foo\bar`,
			want:   true,
		},
		{
			name:   "windows named pipe device path boundary rejected",
			root:   `\\.\pipe\foo`,
			target: `\\.\pipe\foo2`,
			want:   false,
		},
		{
			name:   "windows volume GUID root contains child",
			root:   `\\?\Volume{1234}\`,
			target: `\\?\Volume{1234}\sub`,
			want:   true,
		},
		{
			name:   "windows volume GUID different volume rejected",
			root:   `\\?\Volume{1234}\`,
			target: `\\?\Volume{5678}\sub`,
			want:   false,
		},
		{
			name:   "windows empty-share double-slash does not swallow full path into volume",
			root:   `\\Server\\Share\Dir`,
			target: `\\server\\share\dir\sub`,
			want:   true,
		},
		{
			name:   "windows empty-share double-slash respects path boundary",
			root:   `\\Server\\Share\Dir`,
			target: `\\server\\share\dir2\sub`,
			want:   false,
		},
		{
			name:   "windows UNC root without trailing slash contains child",
			root:   `\\Server\Share`,
			target: `\\server\share\sub`,
			want:   true,
		},
		{
			name:   "windows UNC root with trailing slash matches bare share",
			root:   `\\Server\Share\`,
			target: `\\server\share`,
			want:   true,
		},
		{
			name:   "windows drive-relative root contains drive-relative child",
			root:   "C:",
			target: "C:sub",
			want:   true,
		},
		{
			name:   "windows drive-relative root does not contain rooted path",
			root:   "C:",
			target: `C:\sub`,
			want:   false,
		},
		{
			name:   "windows rooted vs drive-relative mismatch",
			root:   `C:\Users\Alice`,
			target: `C:Users\Alice\sub`,
			want:   false,
		},
		{
			name:   "empty root rejected",
			root:   "",
			target: `C:\Users\Alice`,
			want:   false,
		},
	}

	for _, tc := range winCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isWithinRootForOS(tc.root, tc.target, "windows"); got != tc.want {
				t.Fatalf("isWithinRootForOS(%q, %q, \"windows\") = %v, want %v", tc.root, tc.target, got, tc.want)
			}
		})
	}

	// Verify stripWinExtendedPrefixAlways strips drive/UNC forms and leaves device/bare-UNC paths untouched.
	for _, tc := range []struct{ in, want string }{
		{`\\?\C:\sub`, `C:\sub`},
		{`\\.\C:\sub`, `C:\sub`},
		{`\\.\C:/sub`, `C:/sub`},
		{`\\?\C:`, `C:`},
		{`\\.\C:`, `C:`},
		{`\\?\Unc\server\share\sub`, `\\server\share\sub`},
		{`\\.\UNC\server\share\sub`, `\\server\share\sub`},
		{`\\?\UNC/server/share/sub`, `\\server/share/sub`},
		{`\\?\UNC\`, `\\?\UNC\`},
		{`\\.\UNC\`, `\\.\UNC\`},
		{`\\?\UNC\.`, `\\?\UNC\.`},
		{`\\?\UNC\..`, `\\?\UNC\..`},
		{`\\?\UNC\.\`, `\\?\UNC\.\`},
		{`\\.\UNC\.`, `\\.\UNC\.`},
		{`\\?\UNC\server`, `\\?\UNC\server`},
		{`\\?\UNC\server\\share`, `\\?\UNC\server\\share`},
		{`\\?\UNC\.\pipe\foo`, `\\?\UNC\.\pipe\foo`},
		{`\\?\UNC\\server\share`, `\\?\UNC\\server\share`},
		{`\\.\pipe\foo`, `\\.\pipe\foo`},
		{`\\.\PhysicalDrive0`, `\\.\PhysicalDrive0`},
		{`\\?\Volume{1234}\`, `\\?\Volume{1234}\`},
		{`\\.\COM1`, `\\.\COM1`},
	} {
		if got := stripWinExtendedPrefixAlways(tc.in); got != tc.want {
			t.Errorf("stripWinExtendedPrefixAlways(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	tmp := t.TempDir()
	if !IsWithinRoot(tmp, filepath.Join(tmp, "a", "b")) {
		t.Fatalf("IsWithinRoot(%q, child) = false, want true", tmp)
	}
	if IsWithinRoot(tmp, filepath.Join(tmp, "..", "outside")) {
		t.Fatalf("IsWithinRoot(%q, outside) = true, want false", tmp)
	}

	t.Run("IsTrulyAbsoluteEnvPath", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			in   string
			want bool
		}{
			{"", false},
			{"/tmp/dir", true},
			{"/tmp/\x00bad", false},
			{"relative/dir", false},
			{`\rootrel`, false},
			{`C:rel`, false},
			{`C:\Users\Alice`, true},
			{`c:/Users/Alice`, true},
			{`\\server\share`, true},
			{`\\server\share\sub`, true},
			{`\\server`, false},
			{`\\\server\share`, false},
			{`\\/server/share`, false},
		} {
			if got := IsTrulyAbsoluteEnvPath(tc.in); got != tc.want {
				t.Errorf("IsTrulyAbsoluteEnvPath(%q) = %v, want %v", tc.in, got, tc.want)
			}
		}
	})
}

func TestEnsureContained(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	root := filepath.Join(tmp, "repo")
	outside := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(filepath.Join(root, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	insideFile := filepath.Join(root, "docs", "intent.md")
	if err := os.WriteFile(insideFile, []byte("# Intent\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}

	rootResolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}

	// Valid relative existing file
	got, err := EnsureContained(root, filepath.Join("docs", "intent.md"))
	if err != nil {
		t.Fatalf("EnsureContained(valid rel) failed: %v", err)
	}
	if want := filepath.Join(rootResolved, "docs", "intent.md"); got != want {
		t.Fatalf("EnsureContained(valid rel) = %q, want %q", got, want)
	}

	// Valid absolute existing file (even via un-canonicalized root alias on macOS)
	got, err = EnsureContained(root, insideFile)
	if err != nil {
		t.Fatalf("EnsureContained(valid abs) failed: %v", err)
	}
	if want := filepath.Join(rootResolved, "docs", "intent.md"); got != want {
		t.Fatalf("EnsureContained(valid abs) = %q, want %q", got, want)
	}

	// Valid non-existent nested target (before creation)
	got, err = EnsureContained(root, filepath.Join("docs", "newdir", "findings.md"))
	if err != nil {
		t.Fatalf("EnsureContained(non-existent) failed: %v", err)
	}
	if want := filepath.Join(rootResolved, "docs", "newdir", "findings.md"); got != want {
		t.Fatalf("EnsureContained(non-existent) = %q, want %q", got, want)
	}

	// Traversal escape via ..
	for _, bad := range []string{
		"../outside/secret.txt",
		"docs/../../outside/secret.txt",
		outsideFile,
	} {
		if _, err := EnsureContained(root, bad); !errors.Is(err, ErrPathEscapesRoot) {
			t.Fatalf("EnsureContained(%q) err = %v, want ErrPathEscapesRoot", bad, err)
		}
	}

	// Symlink file inside root
	linkFile := filepath.Join(root, "docs", "link.md")
	if err := os.Symlink(outsideFile, linkFile); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if _, err := EnsureContained(root, filepath.Join("docs", "link.md")); !errors.Is(err, ErrSymlinkOrJunction) {
		t.Fatalf("EnsureContained(linkFile) err = %v, want ErrSymlinkOrJunction", err)
	}

	// Symlink directory inside root, even when followed by ".." back inside root!
	linkDir := filepath.Join(root, "escape_dir")
	if err := os.Symlink(outside, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureContained(root, filepath.Join("escape_dir", "secret.txt")); !errors.Is(err, ErrSymlinkOrJunction) {
		t.Fatalf("EnsureContained(escape_dir/secret.txt) err = %v, want ErrSymlinkOrJunction", err)
	}
	if _, err := EnsureContained(root, "escape_dir/../docs/intent.md"); !errors.Is(err, ErrSymlinkOrJunction) {
		t.Fatalf("EnsureContained(escape_dir/../docs/intent.md) err = %v, want ErrSymlinkOrJunction", err)
	}

	// Internal symlink (pointing inside root) must ALSO be rejected
	internalLink := filepath.Join(root, "internal_link.md")
	if err := os.Symlink(insideFile, internalLink); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureContained(root, "internal_link.md"); !errors.Is(err, ErrSymlinkOrJunction) {
		t.Fatalf("EnsureContained(internal_link.md) err = %v, want ErrSymlinkOrJunction", err)
	}
}

func TestResolvePathStrictCycles(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	tmpResolved, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		t.Fatal(err)
	}
	tmpResolved = filepath.Clean(tmpResolved)

	t.Run("deep_nonexistent_linear", func(t *testing.T) {
		const depth = 50000
		sep := string(os.PathSeparator)
		deepTail := strings.Repeat(sep+"a", depth)

		deepPath := tmp + deepTail
		start := time.Now()
		got, err := ResolvePathStrictCycles(deepPath)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("ResolvePathStrictCycles(deep 50k path) failed: %v", err)
		}
		want := tmpResolved + deepTail
		if got != want {
			t.Fatalf("ResolvePathStrictCycles(deep 50k path) mismatch: got len %d, want len %d", len(got), len(want))
		}
		if elapsed > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("ResolvePathStrictCycles(deep 50k path) took %v, want <= %v", elapsed, testutil.LinearBudget(2*time.Second))
		}

		// Climb partway back with ".." inside the non-existent tail.
		const popCount = 25000
		partwayPath := tmp + deepTail + strings.Repeat(sep+"..", popCount) + sep + "leaf"
		start = time.Now()
		gotPartway, err := ResolvePathStrictCycles(partwayPath)
		elapsed = time.Since(start)
		if err != nil {
			t.Fatalf("ResolvePathStrictCycles(deep partway dotdot) failed: %v", err)
		}
		wantPartway := tmpResolved + strings.Repeat(sep+"a", depth-popCount) + sep + "leaf"
		if gotPartway != wantPartway {
			t.Fatalf("ResolvePathStrictCycles(deep partway dotdot) mismatch: got len %d, want len %d", len(gotPartway), len(wantPartway))
		}
		if elapsed > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("ResolvePathStrictCycles(deep partway dotdot) took %v, want <= %v", elapsed, testutil.LinearBudget(2*time.Second))
		}

		// Deep non-existent tail after an existing regular file (ENOTDIR / path-not-found).
		plainFile := filepath.Join(tmp, "plain.txt")
		if err := os.WriteFile(plainFile, []byte("ok"), 0o644); err != nil {
			t.Fatal(err)
		}
		underFilePath := plainFile + deepTail
		start = time.Now()
		gotUnderFile, err := ResolvePathStrictCycles(underFilePath)
		elapsed = time.Since(start)
		if err != nil {
			t.Fatalf("ResolvePathStrictCycles(deep under regular file) failed: %v", err)
		}
		wantUnderFile := filepath.Join(tmpResolved, "plain.txt") + deepTail
		if gotUnderFile != wantUnderFile {
			t.Fatalf("ResolvePathStrictCycles(deep under regular file) mismatch: got len %d, want len %d", len(gotUnderFile), len(wantUnderFile))
		}
		if elapsed > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("ResolvePathStrictCycles(deep under regular file) took %v, want <= %v", elapsed, testutil.LinearBudget(2*time.Second))
		}
	})

	loopA := filepath.Join(tmp, "loop_a")
	loopB := filepath.Join(tmp, "loop_b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}

	if _, err := ResolvePathStrictCycles(loopA); !errors.Is(err, ErrSymlinkLoop) {
		t.Fatalf("ResolvePathStrictCycles(loopA) err = %v, want ErrSymlinkLoop", err)
	}
	if _, err := ResolvePathStrictCycles(filepath.Join(loopA, "trailing", "file.txt")); !errors.Is(err, ErrSymlinkLoop) {
		t.Fatalf("ResolvePathStrictCycles(loopA/trailing/file.txt) err = %v, want ErrSymlinkLoop", err)
	}

	// CR-1 regression: raw ".." after cyclic symlink must NOT be lexically collapsed
	// before symlink traversal.
	rawLoopDotDot := loopA + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "other"
	if _, err := ResolvePathStrictCycles(rawLoopDotDot); !errors.Is(err, ErrSymlinkLoop) {
		t.Fatalf("ResolvePathStrictCycles(%q) err = %v, want ErrSymlinkLoop", rawLoopDotDot, err)
	}

	// CR-1 regression: raw ".." after directory symlink must traverse the symlink
	// target BEFORE applying "..", resolving to <tmp>/other/missing (NOT <tmp>/missing).
	otherNested := filepath.Join(tmp, "other", "nested")
	if err := os.MkdirAll(otherNested, 0o755); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(tmp, "dir_link")
	if err := os.Symlink(otherNested, dirLink); err != nil {
		t.Fatal(err)
	}
	rawDirLinkDotDot := dirLink + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "missing"
	got, err := ResolvePathStrictCycles(rawDirLinkDotDot)
	if err != nil {
		t.Fatalf("ResolvePathStrictCycles(%q) failed: %v", rawDirLinkDotDot, err)
	}
	want := filepath.Join(tmpResolved, "other", "missing")
	if got != want {
		t.Fatalf("ResolvePathStrictCycles(%q) = %q, want %q", rawDirLinkDotDot, got, want)
	}

	t.Run("deep_nonexistent_dotdot_climbs_back_to_symlink_and_cycle", func(t *testing.T) {
		const depth = 50000
		sep := string(os.PathSeparator)
		deepDown := strings.Repeat(sep+"a", depth)
		deepUp := strings.Repeat(sep+"..", depth)

		// Climb all the way out of 50k missing segments back to tmp, then into dir_link and up one level.
		climbToSymlink := tmp + deepDown + deepUp + sep + "dir_link" + sep + ".." + sep + "leaf"
		start := time.Now()
		gotSym, err := ResolvePathStrictCycles(climbToSymlink)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("ResolvePathStrictCycles(deep climb to dir_link) failed: %v", err)
		}
		wantSym := filepath.Join(tmpResolved, "other", "leaf")
		if gotSym != wantSym {
			t.Fatalf("ResolvePathStrictCycles(deep climb to dir_link) = %q, want %q", gotSym, wantSym)
		}
		if elapsed > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("ResolvePathStrictCycles(deep climb to dir_link) took %v, want <= %v", elapsed, testutil.LinearBudget(2*time.Second))
		}

		// Climb all the way out of 50k missing segments back to tmp, then into loop_a (must detect cycle).
		climbToCycle := tmp + deepDown + deepUp + sep + "loop_a"
		start = time.Now()
		_, err = ResolvePathStrictCycles(climbToCycle)
		elapsed = time.Since(start)
		if !errors.Is(err, ErrSymlinkLoop) {
			t.Fatalf("ResolvePathStrictCycles(deep climb to loop_a) err = %v, want ErrSymlinkLoop", err)
		}
		if elapsed > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("ResolvePathStrictCycles(deep climb to loop_a) took %v, want <= %v", elapsed, testutil.LinearBudget(2*time.Second))
		}

		// Traverse dir_link first, descend 50k missing segments, then climb 50,001 levels (must pop nested from target).
		throughSymlinkAndBack := dirLink + deepDown + deepUp + sep + ".." + sep + "leaf"
		start = time.Now()
		gotThrough, err := ResolvePathStrictCycles(throughSymlinkAndBack)
		elapsed = time.Since(start)
		if err != nil {
			t.Fatalf("ResolvePathStrictCycles(dir_link + deep + dotdot) failed: %v", err)
		}
		if gotThrough != wantSym {
			t.Fatalf("ResolvePathStrictCycles(dir_link + deep + dotdot) = %q, want %q", gotThrough, wantSym)
		}
		if elapsed > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("ResolvePathStrictCycles(dir_link + deep + dotdot) took %v, want <= %v", elapsed, testutil.LinearBudget(2*time.Second))
		}

		// Dangling symlink whose target has missing segments: popping past them must still hit loop_a,
		// and repeated hits on the cached symlink must preserve its missing tail.
		danglingNested := filepath.Join(tmp, "dangling_nested")
		if err := os.Symlink(filepath.Join(tmp, "missing_1", "missing_2"), danglingNested); err != nil {
			t.Fatal(err)
		}
		danglingToCycle := danglingNested + sep + "a" + sep + "b" + strings.Repeat(sep+"..", 4) + sep + "loop_a"
		if _, err := ResolvePathStrictCycles(danglingToCycle); !errors.Is(err, ErrSymlinkLoop) {
			t.Fatalf("ResolvePathStrictCycles(dangling nested climb to loop_a) err = %v, want ErrSymlinkLoop", err)
		}
		danglingTwice := danglingNested + sep + ".." + sep + ".." + sep + "dangling_nested" + sep + "tail"
		gotTwice, err := ResolvePathStrictCycles(danglingTwice)
		if err != nil {
			t.Fatalf("ResolvePathStrictCycles(dangling cached twice) failed: %v", err)
		}
		wantTwice := filepath.Join(tmpResolved, "missing_1", "missing_2", "tail")
		if gotTwice != wantTwice {
			t.Fatalf("ResolvePathStrictCycles(dangling cached twice) = %q, want %q", gotTwice, wantTwice)
		}
	})
}

func TestCanonicalizeExistingPrefix(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	tmpResolved, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		t.Fatal(err)
	}
	tmpResolved = filepath.Clean(tmpResolved)

	existingDir := filepath.Join(tmp, "existing")
	if err := os.MkdirAll(existingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	existingFile := filepath.Join(existingDir, "plain.txt")
	if err := os.WriteFile(existingFile, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Existing directory and file canonicalize fully.
	if got, want := canonicalizeExistingPrefix(existingDir), filepath.Join(tmpResolved, "existing"); got != want {
		t.Fatalf("canonicalizeExistingPrefix(existingDir) = %q, want %q", got, want)
	}
	if got, want := canonicalizeExistingPrefix(existingFile), filepath.Join(tmpResolved, "existing", "plain.txt"); got != want {
		t.Fatalf("canonicalizeExistingPrefix(existingFile) = %q, want %q", got, want)
	}

	// Single and multi-segment non-existent tails preserve trailing names verbatim.
	if got, want := canonicalizeExistingPrefix(filepath.Join(existingDir, "missing")), filepath.Join(tmpResolved, "existing", "missing"); got != want {
		t.Fatalf("canonicalizeExistingPrefix(single missing) = %q, want %q", got, want)
	}
	if got, want := canonicalizeExistingPrefix(filepath.Join(existingDir, "a", "b", "c.txt")), filepath.Join(tmpResolved, "existing", "a", "b", "c.txt"); got != want {
		t.Fatalf("canonicalizeExistingPrefix(multi missing) = %q, want %q", got, want)
	}

	// Trailing segment after a regular file canonicalizes the file prefix and preserves the tail.
	if got, want := canonicalizeExistingPrefix(filepath.Join(existingFile, "child")), filepath.Join(tmpResolved, "existing", "plain.txt", "child"); got != want {
		t.Fatalf("canonicalizeExistingPrefix(file/child) = %q, want %q", got, want)
	}

	// Symlink ancestor with non-existent trailing segments resolves the existing prefix.
	dirLink := filepath.Join(tmp, "dir_link")
	if err := os.Symlink(existingDir, dirLink); err == nil {
		if got, want := canonicalizeExistingPrefix(filepath.Join(dirLink, "sub", "missing.txt")), filepath.Join(tmpResolved, "existing", "sub", "missing.txt"); got != want {
			t.Fatalf("canonicalizeExistingPrefix(dirLink/sub/missing.txt) = %q, want %q", got, want)
		}
	}

	// Volume/root path terminates cleanly.
	volRoot := filepath.VolumeName(tmpResolved) + string(os.PathSeparator)
	if got := canonicalizeExistingPrefix(volRoot); got == "" {
		t.Fatalf("canonicalizeExistingPrefix(%q) returned empty string", volRoot)
	}

	t.Run("deep_nonexistent_prefix_linear", func(t *testing.T) {
		const depth = 50000
		deepTail := strings.Repeat(string(os.PathSeparator)+"a", depth)
		deepPath := existingDir + deepTail
		start := time.Now()
		got := canonicalizeExistingPrefix(deepPath)
		elapsed := time.Since(start)
		want := filepath.Join(tmpResolved, "existing") + deepTail
		if got != want {
			t.Fatalf("canonicalizeExistingPrefix(deep 50k) mismatch: got len %d, want len %d", len(got), len(want))
		}
		if elapsed > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("canonicalizeExistingPrefix(deep 50k) took %v, want <= %v", elapsed, testutil.LinearBudget(2*time.Second))
		}
	})
}

func TestReadRegularUTF8Bounded(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()

	// Valid UTF-8 file
	okFile := filepath.Join(tmp, "ok.txt")
	content := "hello stewardkit ✓\n"
	if err := os.WriteFile(okFile, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRegularUTF8Bounded(okFile, int64(len(content)))
	if err != nil {
		t.Fatalf("ReadRegularUTF8Bounded(exact limit) failed: %v", err)
	}
	if got != content {
		t.Fatalf("ReadRegularUTF8Bounded() = %q, want %q", got, content)
	}

	// Exceeds maxBytes -> typed *FileTooLargeError and ErrFileTooLarge
	_, err = ReadRegularUTF8Bounded(okFile, int64(len(content)-1))
	if !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("ReadRegularUTF8Bounded(over limit) err = %v, want ErrFileTooLarge", err)
	}
	var tooLarge *FileTooLargeError
	if !errors.As(err, &tooLarge) || tooLarge.MaxBytes != int64(len(content)-1) {
		t.Fatalf("expected *FileTooLargeError with MaxBytes=%d, got %v", len(content)-1, err)
	}

	// Invalid UTF-8 rejected
	badUTF8 := filepath.Join(tmp, "bad.bin")
	if err := os.WriteFile(badUTF8, []byte{0xff, 0xfe, 0xfd}, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularUTF8Bounded(badUTF8, 1024); !errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("ReadRegularUTF8Bounded(badUTF8) err = %v, want ErrInvalidUTF8", err)
	}

	// Directory rejected as non-regular file
	if _, err := ReadRegularUTF8Bounded(tmp, 1024); !errors.Is(err, ErrNotRegularFile) {
		t.Fatalf("ReadRegularUTF8Bounded(dir) err = %v, want ErrNotRegularFile", err)
	}

	// Symlink rejected
	link := filepath.Join(tmp, "sym.txt")
	if err := os.Symlink(okFile, link); err == nil {
		if _, err := ReadRegularUTF8Bounded(link, 1024); !errors.Is(err, ErrSymlinkOrJunction) {
			t.Fatalf("ReadRegularUTF8Bounded(symlink) err = %v, want ErrSymlinkOrJunction", err)
		}
	}

	// Negative maxBytes rejected
	if _, err := ReadRegularUTF8Bounded(okFile, -1); err == nil {
		t.Fatal("ReadRegularUTF8Bounded(maxBytes=-1) unexpectedly succeeded")
	}
}

func TestReadRegularUTF8InRootAndOpenInRoot(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	root := filepath.Join(tmp, "repo")
	outside := filepath.Join(tmp, "outside")
	file := filepath.Join(root, "sub", "note.txt")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("inside root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := ReadRegularUTF8InRoot(root, "sub/note.txt", 1024)
	if err != nil {
		t.Fatalf("ReadRegularUTF8InRoot failed: %v", err)
	}
	if got != "inside root\n" {
		t.Fatalf("ReadRegularUTF8InRoot = %q, want %q", got, "inside root\n")
	}

	f, err := OpenInRoot(root, "sub/note.txt")
	if err != nil {
		t.Fatalf("OpenInRoot failed: %v", err)
	}
	_ = f.Close()

	// Directory rejected as non-regular file in OpenInRoot & ReadRegularUTF8InRoot
	if f, err := OpenInRoot(root, "sub"); !errors.Is(err, ErrNotRegularFile) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("OpenInRoot(dir) err = %v, want ErrNotRegularFile", err)
	}
	if _, err := ReadRegularUTF8InRoot(root, "sub", 1024); !errors.Is(err, ErrNotRegularFile) {
		t.Fatalf("ReadRegularUTF8InRoot(dir) err = %v, want ErrNotRegularFile", err)
	}

	// Missing file returns os.ErrNotExist
	if f, err := OpenInRoot(root, "sub/missing.txt"); !errors.Is(err, os.ErrNotExist) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("OpenInRoot(missing) err = %v, want os.ErrNotExist", err)
	}

	// Escape via .. rejected
	if f, err := OpenInRoot(root, "../outside/secret.txt"); !errors.Is(err, ErrPathEscapesRoot) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("OpenInRoot(escape) err = %v, want ErrPathEscapesRoot", err)
	}

	// Symlink intermediate directory (both internal and external) & leaf symlinks rejected
	internalDirLink := filepath.Join(root, "int_dir_link")
	if err := os.Symlink(filepath.Join(root, "sub"), internalDirLink); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	externalDirLink := filepath.Join(root, "ext_dir_link")
	if err := os.Symlink(outside, externalDirLink); err != nil {
		t.Fatal(err)
	}
	internalFileLink := filepath.Join(root, "int_file_link.txt")
	if err := os.Symlink(file, internalFileLink); err != nil {
		t.Fatal(err)
	}

	for _, rel := range []string{
		"int_dir_link/note.txt",
		"int_dir_link/../sub/note.txt",
		"ext_dir_link/secret.txt",
		"int_file_link.txt",
	} {
		if f, err := OpenInRoot(root, rel); !errors.Is(err, ErrSymlinkOrJunction) {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("OpenInRoot(%q) err = %v, want ErrSymlinkOrJunction", rel, err)
		}
		if _, err := ReadRegularUTF8InRoot(root, rel, 1024); !errors.Is(err, ErrSymlinkOrJunction) {
			t.Fatalf("ReadRegularUTF8InRoot(%q) err = %v, want ErrSymlinkOrJunction", rel, err)
		}
	}

	t.Run("OpenRegularInOpenRootAndReadRegularUTF8InOpenRoot", func(t *testing.T) {
		rootHandle, err := os.OpenRoot(root)
		if err != nil {
			t.Fatalf("os.OpenRoot: %v", err)
		}
		defer rootHandle.Close()

		// Regular file reads via OpenRegularInOpenRoot & ReadRegularUTF8InOpenRoot.
		for _, okRel := range []string{"sub/note.txt", "./sub/note.txt", "sub/../sub/note.txt"} {
			f, info, err := OpenRegularInOpenRoot(rootHandle, okRel)
			if err != nil {
				t.Fatalf("OpenRegularInOpenRoot(%q) failed: %v", okRel, err)
			}
			if !info.Mode().IsRegular() {
				_ = f.Close()
				t.Fatalf("OpenRegularInOpenRoot(%q) returned non-regular info", okRel)
			}
			_ = f.Close()

			text, err := ReadRegularUTF8InOpenRoot(rootHandle, okRel, okRel, 1024)
			if err != nil || text != "inside root\n" {
				t.Fatalf("ReadRegularUTF8InOpenRoot(%q) = (%q, %v), want (%q, nil)", okRel, text, err, "inside root\n")
			}
		}

		// Invalid / escaping / non-regular / missing paths.
		if f, _, err := OpenRegularInOpenRoot(nil, "sub/note.txt"); !errors.Is(err, ErrInvalidPath) {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("OpenRegularInOpenRoot(nil) err = %v, want ErrInvalidPath", err)
		}
		for _, badRel := range []string{"", "sub\x00note.txt", "sub/note.txt/"} {
			if f, _, err := OpenRegularInOpenRoot(rootHandle, badRel); !errors.Is(err, ErrInvalidPath) {
				if f != nil {
					_ = f.Close()
				}
				t.Fatalf("OpenRegularInOpenRoot(%q) err = %v, want ErrInvalidPath", badRel, err)
			}
		}
		for _, escRel := range []string{"../outside/secret.txt", "sub/../../outside/secret.txt", "/etc/passwd", "C:note.txt"} {
			if f, _, err := OpenRegularInOpenRoot(rootHandle, escRel); !errors.Is(err, ErrPathEscapesRoot) {
				if f != nil {
					_ = f.Close()
				}
				t.Fatalf("OpenRegularInOpenRoot(%q) err = %v, want ErrPathEscapesRoot", escRel, err)
			}
		}
		for _, nonRegRel := range []string{".", "sub", "sub/..", "sub/note.txt/child"} {
			if f, _, err := OpenRegularInOpenRoot(rootHandle, nonRegRel); !errors.Is(err, ErrNotRegularFile) {
				if f != nil {
					_ = f.Close()
				}
				t.Fatalf("OpenRegularInOpenRoot(%q) err = %v, want ErrNotRegularFile", nonRegRel, err)
			}
		}
		if f, _, err := OpenRegularInOpenRoot(rootHandle, "sub/missing.txt"); !errors.Is(err, os.ErrNotExist) {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("OpenRegularInOpenRoot(missing) err = %v, want os.ErrNotExist", err)
		}

		// Intermediate and leaf symlinks rejected.
		for _, symRel := range []string{
			"int_dir_link/note.txt",
			"int_dir_link/../sub/note.txt",
			"ext_dir_link/secret.txt",
			"int_file_link.txt",
		} {
			if f, _, err := OpenRegularInOpenRoot(rootHandle, symRel); !errors.Is(err, ErrSymlinkOrJunction) {
				if f != nil {
					_ = f.Close()
				}
				t.Fatalf("OpenRegularInOpenRoot(%q) err = %v, want ErrSymlinkOrJunction", symRel, err)
			}
			if _, err := ReadRegularUTF8InOpenRoot(rootHandle, symRel, symRel, 1024); !errors.Is(err, ErrSymlinkOrJunction) {
				t.Fatalf("ReadRegularUTF8InOpenRoot(%q) err = %v, want ErrSymlinkOrJunction", symRel, err)
			}
		}

		// Size limit and UTF-8 validation in ReadRegularUTF8InOpenRoot.
		var tooLarge *FileTooLargeError
		if _, err := ReadRegularUTF8InOpenRoot(rootHandle, "sub/note.txt", "display/note.txt", 4); !errors.As(err, &tooLarge) || tooLarge.Path != "display/note.txt" {
			t.Fatalf("ReadRegularUTF8InOpenRoot(maxBytes=4) err = %v, want *FileTooLargeError with display path", err)
		}
		badUTF8Path := filepath.Join(root, "sub", "bad_utf8.bin")
		if err := os.WriteFile(badUTF8Path, []byte{0xff, 0xfe, 0xfd}, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadRegularUTF8InOpenRoot(rootHandle, "sub/bad_utf8.bin", "sub/bad_utf8.bin", 1024); !errors.Is(err, ErrInvalidUTF8) {
			t.Fatalf("ReadRegularUTF8InOpenRoot(bad UTF-8) err = %v, want ErrInvalidUTF8", err)
		}
		if _, err := ReadRegularUTF8InOpenRoot(rootHandle, "sub/note.txt", "sub/note.txt", -1); err == nil {
			t.Fatal("ReadRegularUTF8InOpenRoot(maxBytes=-1) unexpectedly succeeded")
		}

		// Unreadable regular file propagates os.ErrPermission untouched (never ErrSymlinkOrJunction).
		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			unreadable := filepath.Join(root, "sub", "unreadable.txt")
			if err := os.WriteFile(unreadable, []byte("secret\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(unreadable, 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(unreadable, 0o600) })

			f, _, err := OpenRegularInOpenRoot(rootHandle, "sub/unreadable.txt")
			if f != nil {
				_ = f.Close()
			}
			if !errors.Is(err, os.ErrPermission) {
				t.Fatalf("OpenRegularInOpenRoot(unreadable) err = %v, want os.ErrPermission", err)
			}
			if errors.Is(err, ErrSymlinkOrJunction) {
				t.Fatalf("OpenRegularInOpenRoot(unreadable) erroneously wrapped ErrSymlinkOrJunction: %v", err)
			}
		}

		// Caller-owned rootHandle must remain open and usable after all calls above.
		if f, _, err := OpenRegularInOpenRoot(rootHandle, "sub/note.txt"); err != nil {
			t.Fatalf("rootHandle unexpectedly unusable after OpenRegularInOpenRoot calls: %v", err)
		} else {
			_ = f.Close()
		}
	})
}

func TestRawParentDir(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw  string
		want string
	}{
		{raw: `C:\file.toml`, want: `C:\`},
		{raw: `C:/file.toml`, want: `C:/`},
		{raw: `C:file.toml`, want: `C:`},
		{raw: `c:file.toml`, want: `c:`},
		{raw: `1:/foo`, want: `1:`},
		{raw: `1:file.toml`, want: `.`},
		{raw: `/file.toml`, want: `/`},
		{raw: `file.toml`, want: `.`},
		{raw: `C:\dir\file.toml`, want: `C:\dir`},
		{raw: `\\Server\Share\file.toml`, want: `\\Server\Share`},
		{raw: `/tmp/dir_link/../.stewardkit.toml`, want: `/tmp/dir_link/..`},
	}
	for _, tc := range cases {
		if got := RawParentDir(tc.raw); got != tc.want {
			t.Errorf("RawParentDir(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	t.Run("split_raw_segments_and_join_preserving_raw", func(t *testing.T) {
		splitCases := []struct {
			in   string
			want []string
		}{
			{in: "", want: nil},
			{in: `///\\\`, want: nil},
			{in: "a/b/c", want: []string{"a", "b", "c"}},
			{in: `a\b/c\`, want: []string{"a", "b", "c"}},
			{in: `../docs/./tests\..\intent.md`, want: []string{"..", "docs", ".", "tests", "..", "intent.md"}},
		}
		for _, tc := range splitCases {
			if got := SplitRawSegments(tc.in); !slices.Equal(got, tc.want) {
				t.Errorf("SplitRawSegments(%q) = %#v, want %#v", tc.in, got, tc.want)
			}
		}

		sep := string(os.PathSeparator)
		joinCases := []struct {
			base string
			rel  string
			want string
		}{
			{base: "/repo", rel: "", want: "/repo"},
			{base: "/repo", rel: `//\\`, want: "/repo"},
			{base: "/repo", rel: `docs/tests.md`, want: "/repo" + sep + "docs" + sep + "tests.md"},
			{base: "/repo/", rel: `..\docs/tests.md`, want: "/repo" + sep + ".." + sep + "docs" + sep + "tests.md"},
			{base: `/repo///\`, rel: `a\b/./..`, want: "/repo" + sep + "a" + sep + "b" + sep + "." + sep + ".."},
			{base: "/", rel: `a/b`, want: sep + "a" + sep + "b"},
			{base: `///\`, rel: `a\b`, want: sep + "a" + sep + "b"},
			{base: "", rel: `a/b`, want: sep + "a" + sep + "b"},
			{base: `C:\repo\`, rel: `sub/file.txt`, want: `C:\repo` + sep + "sub" + sep + "file.txt"},
		}
		for _, tc := range joinCases {
			if got := JoinPreservingRaw(tc.base, tc.rel); got != tc.want {
				t.Errorf("JoinPreservingRaw(%q, %q) = %q, want %q", tc.base, tc.rel, got, tc.want)
			}
		}
	})

	t.Run("join_preserving_raw_segments", func(t *testing.T) {
		sep := string(os.PathSeparator)
		segCases := []struct {
			base  string
			parts []string
			want  string
		}{
			{base: "/repo", parts: nil, want: "/repo"},
			{base: "", parts: nil, want: ""},
			{base: "", parts: []string{"a", "b"}, want: "a" + sep + "b"},
			{base: "/", parts: []string{"a", "b"}, want: sep + "a" + sep + "b"},
			{base: `///\`, parts: []string{"a", "b"}, want: sep + "a" + sep + "b"},
			{base: "/repo/", parts: []string{"..", "docs", ".", "tests.md"}, want: "/repo" + sep + ".." + sep + "docs" + sep + "." + sep + "tests.md"},
			{base: "/repo", parts: []string{"stewardkit", "config.toml"}, want: "/repo" + sep + "stewardkit" + sep + "config.toml"},
			{base: `C:\repo\`, parts: []string{"sub", "file.txt"}, want: `C:\repo` + sep + "sub" + sep + "file.txt"},
		}
		for _, tc := range segCases {
			if got := JoinPreservingRawSegments(tc.base, tc.parts); got != tc.want {
				t.Errorf("JoinPreservingRawSegments(%q, %#v) = %q, want %q", tc.base, tc.parts, got, tc.want)
			}
		}
	})
}

func TestResolveDirStrictCycles(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	tmpResolved, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		t.Fatal(err)
	}

	otherNested := filepath.Join(tmp, "other", "nested")
	if err := os.MkdirAll(otherNested, 0o755); err != nil {
		t.Fatal(err)
	}
	regularFile := filepath.Join(tmp, "plain.txt")
	if err := os.WriteFile(regularFile, []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Non-directory fails closed
	if _, err := ResolveDirStrictCycles(regularFile); err == nil {
		t.Fatal("ResolveDirStrictCycles(regularFile) unexpectedly succeeded")
	}

	// Non-existent intermediate before ".." fails closed with os.ErrNotExist
	nonexistentDotDot := filepath.Join(tmp, "nonexistent") + string(os.PathSeparator) + ".."
	if _, err := ResolveDirStrictCycles(nonexistentDotDot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ResolveDirStrictCycles(%q) err = %v, want os.ErrNotExist", nonexistentDotDot, err)
	}

	t.Run("deep_nonexistent_dir_and_dotdot_fail_closed", func(t *testing.T) {
		const depth = 50000
		sep := string(os.PathSeparator)
		deepTail := strings.Repeat(sep+"a", depth)

		start := time.Now()
		gotDeep, err := ResolveDirStrictCycles(tmp + deepTail)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("ResolveDirStrictCycles(deep 50k path) failed: %v", err)
		}
		wantDeep := filepath.Clean(tmpResolved) + deepTail
		if gotDeep != wantDeep {
			t.Fatalf("ResolveDirStrictCycles(deep 50k path) mismatch: got len %d, want len %d", len(gotDeep), len(wantDeep))
		}
		if elapsed > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("ResolveDirStrictCycles(deep 50k path) took %v, want <= %v", elapsed, testutil.LinearBudget(2*time.Second))
		}

		start = time.Now()
		_, err = ResolveDirStrictCycles(tmp + deepTail + sep + "..")
		elapsed = time.Since(start)
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ResolveDirStrictCycles(deep 50k + dotdot) err = %v, want os.ErrNotExist", err)
		}
		if elapsed > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("ResolveDirStrictCycles(deep 50k + dotdot) took %v, want <= %v", elapsed, testutil.LinearBudget(2*time.Second))
		}
	})

	dirLink := filepath.Join(tmp, "dir_link")
	if err := os.Symlink(otherNested, dirLink); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}

	// Raw ".." after symlink traverses symlink target before popping parent
	rawDirLinkDotDot := dirLink + string(os.PathSeparator) + ".."
	got, err := ResolveDirStrictCycles(rawDirLinkDotDot)
	if err != nil {
		t.Fatalf("ResolveDirStrictCycles(%q) failed: %v", rawDirLinkDotDot, err)
	}
	want := filepath.Join(tmpResolved, "other")
	if got != want {
		t.Fatalf("ResolveDirStrictCycles(%q) = %q, want %q", rawDirLinkDotDot, got, want)
	}

	// Cyclic symlink before ".." fails closed with ErrSymlinkLoop
	loopA := filepath.Join(tmp, "loop_a")
	loopB := filepath.Join(tmp, "loop_b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}
	rawLoopDotDot := loopA + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "real"
	if _, err := ResolveDirStrictCycles(rawLoopDotDot); !errors.Is(err, ErrSymlinkLoop) {
		t.Fatalf("ResolveDirStrictCycles(%q) err = %v, want ErrSymlinkLoop", rawLoopDotDot, err)
	}

	// Dangling symlink fails closed (both direct and before "..")
	dangling := filepath.Join(tmp, "dangling_link")
	if err := os.Symlink(filepath.Join(tmp, "missing_target"), dangling); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveDirStrictCycles(dangling); err == nil {
		t.Fatalf("ResolveDirStrictCycles(%q) unexpectedly succeeded", dangling)
	}
	rawDanglingDotDot := dangling + string(os.PathSeparator) + ".."
	if _, err := ResolveDirStrictCycles(rawDanglingDotDot); err == nil {
		t.Fatalf("ResolveDirStrictCycles(%q) unexpectedly succeeded", rawDanglingDotDot)
	}
}

func TestRootSymlinkDotDotContainment(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	tmpResolved, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		t.Fatal(err)
	}

	otherDir := filepath.Join(tmp, "other")
	otherNested := filepath.Join(otherDir, "nested")
	if err := os.MkdirAll(otherNested, 0o755); err != nil {
		t.Fatal(err)
	}
	realDir := filepath.Join(tmp, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}

	decoySecret := filepath.Join(tmp, "secret.txt")
	if err := os.WriteFile(decoySecret, []byte("top-secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	otherFile := filepath.Join(otherDir, "file.txt")
	if err := os.WriteFile(otherFile, []byte("inside-other\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dirLink := filepath.Join(tmp, "dir_link")
	if err := os.Symlink(otherNested, dirLink); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}

	// root = "<tmp>/dir_link/.." resolves canonically to <tmpResolved>/other (NOT <tmp>).
	rootViaSymlinkDotDot := dirLink + string(os.PathSeparator) + ".."

	// 1. Decoy <tmp>/secret.txt MUST be rejected with ErrPathEscapesRoot across all rooted helpers.
	if _, err := EnsureContained(rootViaSymlinkDotDot, decoySecret); !errors.Is(err, ErrPathEscapesRoot) {
		t.Fatalf("EnsureContained(dir_link/.., decoySecret) err = %v, want ErrPathEscapesRoot", err)
	}
	if f, err := OpenInRoot(rootViaSymlinkDotDot, decoySecret); !errors.Is(err, ErrPathEscapesRoot) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("OpenInRoot(dir_link/.., decoySecret) err = %v, want ErrPathEscapesRoot", err)
	}
	if _, err := ReadRegularUTF8InRoot(rootViaSymlinkDotDot, decoySecret, 1024); !errors.Is(err, ErrPathEscapesRoot) {
		t.Fatalf("ReadRegularUTF8InRoot(dir_link/.., decoySecret) err = %v, want ErrPathEscapesRoot", err)
	}
	if err := WriteFileAtomicInRoot(rootViaSymlinkDotDot, decoySecret, []byte("pwn\n"), 0o600); !errors.Is(err, ErrPathEscapesRoot) {
		t.Fatalf("WriteFileAtomicInRoot(dir_link/.., decoySecret) err = %v, want ErrPathEscapesRoot", err)
	}
	if got, _ := os.ReadFile(decoySecret); string(got) != "top-secret\n" {
		t.Fatalf("decoySecret was modified: %q", string(got))
	}

	// 2. Relative "secret.txt" (which only exists in <tmp>, NOT <tmp>/other) MUST resolve
	//    into <tmpResolved>/other, fail ErrNotExist on reads, and write into <tmp>/other/.
	gotContained, err := EnsureContained(rootViaSymlinkDotDot, "secret.txt")
	if err != nil {
		t.Fatalf("EnsureContained(dir_link/.., rel secret.txt) failed: %v", err)
	}
	if want := filepath.Join(tmpResolved, "other", "secret.txt"); gotContained != want {
		t.Fatalf("EnsureContained(dir_link/.., rel secret.txt) = %q, want %q", gotContained, want)
	}
	if f, err := OpenInRoot(rootViaSymlinkDotDot, "secret.txt"); !errors.Is(err, os.ErrNotExist) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("OpenInRoot(dir_link/.., rel secret.txt) err = %v, want os.ErrNotExist", err)
	}
	if _, err := ReadRegularUTF8InRoot(rootViaSymlinkDotDot, "secret.txt", 1024); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadRegularUTF8InRoot(dir_link/.., rel secret.txt) err = %v, want os.ErrNotExist", err)
	}
	if err := WriteFileAtomicInRoot(rootViaSymlinkDotDot, "rel_written.txt", []byte("in-other\n"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomicInRoot(dir_link/.., rel_written.txt) failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(otherDir, "rel_written.txt")); err != nil || string(got) != "in-other\n" {
		t.Fatalf("read <tmp>/other/rel_written.txt = (%q, %v), want (%q, nil)", string(got), err, "in-other\n")
	}
	if _, err := os.Lstat(filepath.Join(tmp, "rel_written.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected file created at <tmp>/rel_written.txt: err=%v", err)
	}

	// 3. Legitimate <tmp>/other/file.txt MUST succeed across all rooted helpers.
	gotContained, err = EnsureContained(rootViaSymlinkDotDot, otherFile)
	if err != nil {
		t.Fatalf("EnsureContained(dir_link/.., otherFile) failed: %v", err)
	}
	if want := filepath.Join(tmpResolved, "other", "file.txt"); gotContained != want {
		t.Fatalf("EnsureContained(dir_link/.., otherFile) = %q, want %q", gotContained, want)
	}
	f, err := OpenInRoot(rootViaSymlinkDotDot, otherFile)
	if err != nil {
		t.Fatalf("OpenInRoot(dir_link/.., otherFile) failed: %v", err)
	}
	_ = f.Close()
	text, err := ReadRegularUTF8InRoot(rootViaSymlinkDotDot, otherFile, 1024)
	if err != nil || text != "inside-other\n" {
		t.Fatalf("ReadRegularUTF8InRoot(dir_link/.., otherFile) = (%q, %v), want (%q, nil)", text, err, "inside-other\n")
	}
	otherWriteAbs := filepath.Join(otherDir, "abs_written.txt")
	if err := WriteFileAtomicInRoot(rootViaSymlinkDotDot, otherWriteAbs, []byte("abs-ok\n"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomicInRoot(dir_link/.., otherWriteAbs) failed: %v", err)
	}
	if got, err := os.ReadFile(otherWriteAbs); err != nil || string(got) != "abs-ok\n" {
		t.Fatalf("read otherWriteAbs = (%q, %v), want (%q, nil)", string(got), err, "abs-ok\n")
	}

	// 4. Cyclic root "<tmp>/loop_a/../real" MUST fail closed with ErrSymlinkLoop.
	loopA := filepath.Join(tmp, "loop_a")
	loopB := filepath.Join(tmp, "loop_b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}
	cyclicRoot := loopA + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "real"
	if _, err := EnsureContained(cyclicRoot, "file.txt"); !errors.Is(err, ErrSymlinkLoop) {
		t.Fatalf("EnsureContained(cyclicRoot) err = %v, want ErrSymlinkLoop", err)
	}
	if f, err := OpenInRoot(cyclicRoot, "file.txt"); !errors.Is(err, ErrSymlinkLoop) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("OpenInRoot(cyclicRoot) err = %v, want ErrSymlinkLoop", err)
	}
	if _, err := ReadRegularUTF8InRoot(cyclicRoot, "file.txt", 1024); !errors.Is(err, ErrSymlinkLoop) {
		t.Fatalf("ReadRegularUTF8InRoot(cyclicRoot) err = %v, want ErrSymlinkLoop", err)
	}
	if err := WriteFileAtomicInRoot(cyclicRoot, "file.txt", []byte("x"), 0o600); !errors.Is(err, ErrSymlinkLoop) {
		t.Fatalf("WriteFileAtomicInRoot(cyclicRoot) err = %v, want ErrSymlinkLoop", err)
	}

	// 5. Dangling symlink root "<tmp>/dangling_link/.." MUST fail closed.
	danglingLink := filepath.Join(tmp, "dangling_link")
	if err := os.Symlink(filepath.Join(tmp, "missing_dir"), danglingLink); err != nil {
		t.Fatal(err)
	}
	danglingRoot := danglingLink + string(os.PathSeparator) + ".."
	if _, err := EnsureContained(danglingRoot, "secret.txt"); err == nil {
		t.Fatal("EnsureContained(danglingRoot) unexpectedly succeeded")
	}
	if f, err := OpenInRoot(danglingRoot, "secret.txt"); err == nil {
		_ = f.Close()
		t.Fatal("OpenInRoot(danglingRoot) unexpectedly succeeded")
	}
	if _, err := ReadRegularUTF8InRoot(danglingRoot, "secret.txt", 1024); err == nil {
		t.Fatal("ReadRegularUTF8InRoot(danglingRoot) unexpectedly succeeded")
	}
	if err := WriteFileAtomicInRoot(danglingRoot, "out.txt", []byte("x"), 0o600); err == nil {
		t.Fatal("WriteFileAtomicInRoot(danglingRoot) unexpectedly succeeded")
	}

	// 6. Non-existent intermediate before ".." in root ("<tmp>/nonexistent/..") MUST fail closed with os.ErrNotExist.
	nonexistentRoot := filepath.Join(tmp, "nonexistent") + string(os.PathSeparator) + ".."
	if _, err := EnsureContained(nonexistentRoot, "secret.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("EnsureContained(nonexistentRoot) err = %v, want os.ErrNotExist", err)
	}
	if f, err := OpenInRoot(nonexistentRoot, "secret.txt"); !errors.Is(err, os.ErrNotExist) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("OpenInRoot(nonexistentRoot) err = %v, want os.ErrNotExist", err)
	}
	if _, err := ReadRegularUTF8InRoot(nonexistentRoot, "secret.txt", 1024); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadRegularUTF8InRoot(nonexistentRoot) err = %v, want os.ErrNotExist", err)
	}
	if err := WriteFileAtomicInRoot(nonexistentRoot, "out.txt", []byte("x"), 0o600); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("WriteFileAtomicInRoot(nonexistentRoot) err = %v, want os.ErrNotExist", err)
	}
}

func TestWriteFileAtomic(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	target := filepath.Join(tmp, "nested", "data.txt")

	assertFileContentAndMode := func(label, wantContent string, wantPerm os.FileMode) {
		t.Helper()
		got, err := os.ReadFile(target)
		if err != nil || string(got) != wantContent {
			t.Fatalf("read after %s = (%q, %v), want (%q, nil)", label, string(got), err, wantContent)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != wantPerm {
				t.Fatalf("mode after %s = %o, want %04o", label, info.Mode().Perm(), wantPerm)
			}
		}
	}

	// Initial atomic creation with explicit permissions
	if err := WriteFileAtomic(target, []byte("v1\n"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic(create) failed: %v", err)
	}
	assertFileContentAndMode("create", "v1\n", 0o600)

	// Overwrite with perm=0 preserves existing mode (0600)
	if err := WriteFileAtomic(target, []byte("v2\n"), 0); err != nil {
		t.Fatalf("WriteFileAtomic(preserve mode) failed: %v", err)
	}
	assertFileContentAndMode("preserve update", "v2\n", 0o600)

	// Overwrite with explicit non-zero perm updates mode
	if err := WriteFileAtomic(target, []byte("v3\n"), 0o644); err != nil {
		t.Fatalf("WriteFileAtomic(override mode) failed: %v", err)
	}
	assertFileContentAndMode("override", "v3\n", 0o644)

	// Ensure no leftover temp files exist in parent dir
	entries, err := os.ReadDir(filepath.Dir(target))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatalf("leftover temp file found: %s", entry.Name())
		}
	}

	// Symlink target leaf MUST still be rejected
	outside := filepath.Join(tmp, "outside.txt")
	if err := os.WriteFile(outside, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	linkTarget := filepath.Join(tmp, "sym_target.txt")
	if err := os.Symlink(outside, linkTarget); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if err := WriteFileAtomic(linkTarget, []byte("pwn"), 0o644); !errors.Is(err, ErrSymlinkOrJunction) {
		t.Fatalf("WriteFileAtomic(symlink target) err = %v, want ErrSymlinkOrJunction", err)
	}
	orig, _ := os.ReadFile(outside)
	if string(orig) != "keep" {
		t.Fatalf("outside file was modified through symlink: %q", string(orig))
	}

	// CR-3: Unrooted WriteFileAtomic MUST succeed through a valid symlinked parent
	// directory (simulating macOS /tmp -> private/tmp and dotfiles ~/.config -> ~/dotfiles/.config).
	realParent := filepath.Join(tmp, "dotfiles_config")
	if err := os.MkdirAll(realParent, 0o755); err != nil {
		t.Fatal(err)
	}
	symParent := filepath.Join(tmp, "sym_parent")
	if err := os.Symlink(realParent, symParent); err != nil {
		t.Fatal(err)
	}
	viaSymParent := filepath.Join(symParent, "new_sub", "config.toml")
	if err := WriteFileAtomic(viaSymParent, []byte("ok = true\n"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic(through valid symlink parent) failed: %v", err)
	}
	written, err := os.ReadFile(filepath.Join(realParent, "new_sub", "config.toml"))
	if err != nil || string(written) != "ok = true\n" {
		t.Fatalf("file written through symlink parent = (%q, %v), want (%q, nil)", string(written), err, "ok = true\n")
	}

	// Cyclic symlink parent MUST fail closed with ErrSymlinkLoop
	loopA := filepath.Join(tmp, "loop_a")
	loopB := filepath.Join(tmp, "loop_b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(loopA, "sub", "file.txt"), []byte("x"), 0o644); !errors.Is(err, ErrSymlinkLoop) {
		t.Fatalf("WriteFileAtomic(cyclic symlink parent) err = %v, want ErrSymlinkLoop", err)
	}
	rawLoopParent := loopA + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "file.txt"
	if err := WriteFileAtomic(rawLoopParent, []byte("x"), 0o644); !errors.Is(err, ErrSymlinkLoop) {
		t.Fatalf("WriteFileAtomic(%q) err = %v, want ErrSymlinkLoop", rawLoopParent, err)
	}

	// CR-1 regression: WriteFileAtomic("<tmp>/dir_link/../out.txt") must traverse
	// dir_link -> <tmp>/other/nested BEFORE applying "..", writing to <tmp>/other/out.txt
	// (NOT <tmp>/out.txt), and still reject a symlink leaf at <tmp>/other/sym_leaf.
	otherNested := filepath.Join(tmp, "other", "nested")
	if err := os.MkdirAll(otherNested, 0o755); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(tmp, "dir_link")
	if err := os.Symlink(otherNested, dirLink); err != nil {
		t.Fatal(err)
	}
	viaDirLinkDotDot := dirLink + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "out.txt"
	if err := WriteFileAtomic(viaDirLinkDotDot, []byte("from-symlink-dotdot\n"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic(%q) failed: %v", viaDirLinkDotDot, err)
	}
	gotOther, err := os.ReadFile(filepath.Join(tmp, "other", "out.txt"))
	if err != nil || string(gotOther) != "from-symlink-dotdot\n" {
		t.Fatalf("read <tmp>/other/out.txt = (%q, %v), want (%q, nil)", string(gotOther), err, "from-symlink-dotdot\n")
	}
	if _, err := os.Lstat(filepath.Join(tmp, "out.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected file created at <tmp>/out.txt (lexical '..' collapse bug): err=%v", err)
	}

	otherSymLeaf := filepath.Join(tmp, "other", "sym_leaf")
	if err := os.Symlink(outside, otherSymLeaf); err != nil {
		t.Fatal(err)
	}
	viaDirLinkDotDotSym := dirLink + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "sym_leaf"
	if err := WriteFileAtomic(viaDirLinkDotDotSym, []byte("pwn"), 0o644); !errors.Is(err, ErrSymlinkOrJunction) {
		t.Fatalf("WriteFileAtomic(%q) err = %v, want ErrSymlinkOrJunction", viaDirLinkDotDotSym, err)
	}
	origAfterDotDot, _ := os.ReadFile(outside)
	if string(origAfterDotDot) != "keep" {
		t.Fatalf("outside file modified through symlink leaf after dotdot: %q", string(origAfterDotDot))
	}

	// Dangling symlink parent MUST fail closed without creating the dangling target
	danglingTarget := filepath.Join(tmp, "nonexistent_dir")
	danglingParent := filepath.Join(tmp, "dangling_parent")
	if err := os.Symlink(danglingTarget, danglingParent); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(danglingParent, "file.txt"), []byte("x"), 0o644); err == nil {
		t.Fatal("WriteFileAtomic(dangling symlink parent) unexpectedly succeeded")
	}
	if _, err := os.Lstat(danglingTarget); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("WriteFileAtomic(dangling symlink parent) created dangling target %q: err=%v", danglingTarget, err)
	}
	rawDanglingDotDot := danglingParent + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "should_not_exist.txt"
	if err := WriteFileAtomic(rawDanglingDotDot, []byte("x"), 0o644); err == nil {
		t.Fatalf("WriteFileAtomic(%q) unexpectedly succeeded", rawDanglingDotDot)
	}
	if _, err := os.Lstat(filepath.Join(tmp, "should_not_exist.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("WriteFileAtomic(%q) created file past dangling symlink: err=%v", rawDanglingDotDot, err)
	}
}

func TestWriteFileAtomicInRoot(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	realRoot := filepath.Join(tmp, "real_repo")
	outside := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(realRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(outside, "existing_sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Simulate an OS-level symlink ancestor ABOVE root (like macOS /tmp -> /private/tmp)
	rootAlias := filepath.Join(tmp, "os_alias_repo")
	if err := os.Symlink(realRoot, rootAlias); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}

	// Succeeds on real nested subdirs inside root even when root itself is reached
	// through an OS-level symlink ancestor
	if err := WriteFileAtomicInRoot(rootAlias, "docs/nested/out.md", []byte("hello\n"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomicInRoot(real subdirs via root alias) failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(realRoot, "docs", "nested", "out.md"))
	if err != nil || string(got) != "hello\n" {
		t.Fatalf("read after WriteFileAtomicInRoot = (%q, %v), want (%q, nil)", string(got), err, "hello\n")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(realRoot, "docs", "nested", "out.md"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode after WriteFileAtomicInRoot create = %o, want 0600", info.Mode().Perm())
		}
	}

	// Overwrite with perm=0 preserves existing mode (0600)
	if err := WriteFileAtomicInRoot(rootAlias, "docs/nested/out.md", []byte("v2\n"), 0); err != nil {
		t.Fatalf("WriteFileAtomicInRoot(preserve mode) failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(realRoot, "docs", "nested", "out.md"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode after preserve update = %o, want 0600", info.Mode().Perm())
		}
	}

	// Ensure no leftover temp files exist
	entries, err := os.ReadDir(filepath.Join(realRoot, "docs", "nested"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatalf("leftover temp file found in root: %s", entry.Name())
		}
	}

	// FS-2: Strictly reject symlinks INSIDE root (existing_sub, new_sub, leaf, and dotdot)
	symParent := filepath.Join(realRoot, "sym_parent")
	if err := os.Symlink(outside, symParent); err != nil {
		t.Fatal(err)
	}
	symLeaf := filepath.Join(realRoot, "sym_leaf")
	if err := os.Symlink(outsideFile, symLeaf); err != nil {
		t.Fatal(err)
	}

	for _, rel := range []string{
		"sym_parent/existing_sub/file.txt",
		"sym_parent/new_sub/file.txt",
		"sym_parent/../real.txt",
		"sym_leaf",
	} {
		if err := WriteFileAtomicInRoot(rootAlias, rel, []byte("pwn"), 0o644); !errors.Is(err, ErrSymlinkOrJunction) {
			t.Fatalf("WriteFileAtomicInRoot(%q) err = %v, want ErrSymlinkOrJunction", rel, err)
		}
	}

	// Confirm outside file untouched and no dir created inside outside
	orig, _ := os.ReadFile(outsideFile)
	if string(orig) != "keep" {
		t.Fatalf("outside file modified through root symlink: %q", string(orig))
	}
	if _, err := os.Stat(filepath.Join(outside, "new_sub")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected directory created outside root via symlink: err=%v", err)
	}

	// Root escape via .. rejected
	if err := WriteFileAtomicInRoot(rootAlias, "../outside/escaped.txt", []byte("pwn"), 0o644); !errors.Is(err, ErrPathEscapesRoot) {
		t.Fatalf("WriteFileAtomicInRoot(escape) err = %v, want ErrPathEscapesRoot", err)
	}
}

func TestFreeDiskGB(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	gb, err := FreeDiskGB(tmp)
	if err != nil {
		t.Fatalf("FreeDiskGB(%q) failed: %v", tmp, err)
	}
	if gb <= 0 {
		t.Fatalf("FreeDiskGB(%q) = %v, want > 0", tmp, gb)
	}

	if _, err := FreeDiskGB(filepath.Join(tmp, "nonexistent-path")); err == nil {
		t.Fatal("FreeDiskGB(nonexistent) unexpectedly succeeded")
	}
}

func TestVerifiedDirRootAndSymlinkLeafHelpers(t *testing.T) {
	t.Parallel()

	t.Run("StripTrailingDirMarkersForOS_and_volumeNameForOS", func(t *testing.T) {
		t.Parallel()

		stripCases := []struct {
			goos string
			in   string
			want string
		}{
			{"linux", "", ""},
			{"linux", "/", "/"},
			{"linux", "///", "/"},
			{"linux", "/.", "/"},
			{"linux", "/./.", "/"},
			{"linux", "/tmp/link/", "/tmp/link"},
			{"linux", "/tmp/link/.", "/tmp/link"},
			{"linux", "/tmp/link/./", "/tmp/link"},
			{"linux", `/tmp/link\`, `/tmp/link\`},
			{"linux", `/tmp/link\/.`, `/tmp/link\`},
			{"windows", `C:\`, `C:\`},
			{"windows", `C:\.`, `C:\`},
			{"windows", `C:\tmp\link\`, `C:\tmp\link`},
			{"windows", `C:\tmp\link\.`, `C:\tmp\link`},
			{"windows", `\\server\share\`, `\\server\share\`},
			{"windows", `\\?\C:\`, `\\?\C:\`},
			{"windows", `\\?\UNC\server\share\`, `\\?\UNC\server\share\`},
			{"windows", `\\?\UNC\server\share\sub\`, `\\?\UNC\server\share\sub`},
			{"windows", `\\?\UNC\server\share\sub\.`, `\\?\UNC\server\share\sub`},
			{"windows", `\\.\UNC\server\share\sub\`, `\\.\UNC\server\share\sub`},
		}
		for _, tc := range stripCases {
			if got := StripTrailingDirMarkersForOS(tc.in, tc.goos); got != tc.want {
				t.Errorf("StripTrailingDirMarkersForOS(%q, %q) = %q, want %q", tc.in, tc.goos, got, tc.want)
			}
		}

		volCases := []struct {
			goos string
			in   string
			want string
		}{
			{"linux", `C:\foo`, ""},
			{"windows", `C:\foo`, `C:`},
			{"windows", `\\server\share\sub`, `\\server\share`},
			{"windows", `\\?\UNC\server\share\sub`, `\\?\UNC\server\share`},
			{"windows", `\\.\UNC\server\share\sub`, `\\.\UNC\server\share`},
		}
		for _, tc := range volCases {
			if got := volumeNameForOS(tc.in, tc.goos); got != tc.want {
				t.Errorf("volumeNameForOS(%q, %q) = %q, want %q", tc.in, tc.goos, got, tc.want)
			}
		}

		if PathHasDotDotSegmentForOS(`a\..\b`, "linux") {
			t.Error("linux PathHasDotDotSegmentForOS must not split on literal backslash")
		}
		if !PathHasDotDotSegmentForOS(`a\..\b`, "windows") {
			t.Error("windows PathHasDotDotSegmentForOS must detect backslash-separated '..'")
		}
		if !PathHasDotDotSegmentForOS(`a/../b`, "linux") {
			t.Error("linux PathHasDotDotSegmentForOS must detect slash-separated '..'")
		}
	})

	t.Run("VerifyExistingDirNotSymlink_and_ValidateDirPathNoSymlinkLeaf", func(t *testing.T) {
		t.Parallel()

		tmp := t.TempDir()
		realParent := filepath.Join(tmp, "real")
		realSub := filepath.Join(realParent, "sub")
		outside := filepath.Join(tmp, "outside")
		if err := os.MkdirAll(filepath.Join(realSub, "nested"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(outside, 0o755); err != nil {
			t.Fatal(err)
		}
		regFile := filepath.Join(tmp, "regular.txt")
		if err := os.WriteFile(regFile, []byte("ok"), 0o644); err != nil {
			t.Fatal(err)
		}

		if err := VerifyExistingDirNotSymlink(filepath.Join(tmp, "missing")); err != nil {
			t.Fatalf("VerifyExistingDirNotSymlink(missing) = %v, want nil", err)
		}
		if err := VerifyExistingDirNotSymlink(realSub); err != nil {
			t.Fatalf("VerifyExistingDirNotSymlink(realSub) = %v, want nil", err)
		}
		if err := VerifyExistingDirNotSymlink(regFile); err == nil {
			t.Fatal("VerifyExistingDirNotSymlink(regular file) unexpectedly succeeded")
		}

		resolvedClean, err := ValidateDirPathNoSymlinkLeaf(realSub)
		if err != nil {
			t.Fatalf("ValidateDirPathNoSymlinkLeaf(realSub) failed: %v", err)
		}
		wantResolved, err := ResolveDirStrictCycles(realSub)
		if err != nil {
			t.Fatal(err)
		}
		if resolvedClean != wantResolved {
			t.Fatalf("ValidateDirPathNoSymlinkLeaf(realSub) = %q, want %q", resolvedClean, wantResolved)
		}

		if _, err := ValidateDirPathNoSymlinkLeaf(""); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("ValidateDirPathNoSymlinkLeaf(empty) err = %v, want ErrInvalidPath", err)
		}
		if _, err := ValidateDirPathNoSymlinkLeaf(tmp + "\x00bad"); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("ValidateDirPathNoSymlinkLeaf(NUL) err = %v, want ErrInvalidPath", err)
		}
		if _, err := ValidateDirPathNoSymlinkLeaf(regFile); err == nil {
			t.Fatal("ValidateDirPathNoSymlinkLeaf(regular file) unexpectedly succeeded")
		}

		linkOutside := filepath.Join(realParent, "link_outside")
		if err := os.Symlink(outside, linkOutside); err != nil {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		linkSameParent := filepath.Join(realParent, "link_sub")
		if err := os.Symlink(realSub, linkSameParent); err != nil {
			t.Fatal(err)
		}

		for _, bad := range []string{
			linkOutside,
			linkOutside + string(os.PathSeparator),
			filepath.Join(linkOutside, "."),
			linkOutside + string(os.PathSeparator) + "..",
			linkSameParent + string(os.PathSeparator) + "..",
			linkSameParent + string(os.PathSeparator) + "nested" + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "..",
		} {
			if got, err := ValidateDirPathNoSymlinkLeaf(bad); !errors.Is(err, ErrSymlinkOrJunction) {
				t.Errorf("ValidateDirPathNoSymlinkLeaf(%q) = (%q, %v), want ErrSymlinkOrJunction", bad, got, err)
			}
		}
		for _, bad := range []string{
			linkOutside,
			linkOutside + string(os.PathSeparator),
			filepath.Join(linkOutside, "."),
		} {
			if err := VerifyExistingDirNotSymlink(bad); !errors.Is(err, ErrSymlinkOrJunction) {
				t.Errorf("VerifyExistingDirNotSymlink(%q) = %v, want ErrSymlinkOrJunction", bad, err)
			}
		}
	})

	t.Run("OpenVerifiedDirRoot_and_OpenVerifiedSegmentsInRoot", func(t *testing.T) {
		t.Parallel()

		tmp := t.TempDir()
		base := filepath.Join(tmp, "base")
		leaf := filepath.Join(base, "alpha", "beta")
		if err := os.MkdirAll(leaf, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(leaf, "probe.txt"), []byte("hello"), 0o644); err != nil {
			t.Fatal(err)
		}
		regSeg := filepath.Join(base, "notadir")
		if err := os.WriteFile(regSeg, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Happy path OpenVerifiedDirRoot.
		baseRoot, err := OpenVerifiedDirRoot(base)
		if err != nil {
			t.Fatalf("OpenVerifiedDirRoot(base) failed: %v", err)
		}
		_ = baseRoot.Close()

		if _, err := OpenVerifiedDirRoot(filepath.Join(tmp, "does-not-exist")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("OpenVerifiedDirRoot(missing) err = %v, want os.ErrNotExist", err)
		}
		if _, err := OpenVerifiedDirRoot(regSeg); err == nil {
			t.Fatal("OpenVerifiedDirRoot(regular file) unexpectedly succeeded")
		}

		// Happy path OpenVerifiedSegmentsInRoot.
		leafRoot, gotPath, err := OpenVerifiedSegmentsInRoot(base, []string{"alpha", "beta"})
		if err != nil {
			t.Fatalf("OpenVerifiedSegmentsInRoot(alpha, beta) failed: %v", err)
		}
		text, readErr := ReadRegularUTF8InOpenRoot(leafRoot, "probe.txt", filepath.Join(gotPath, "probe.txt"), 1024)
		_ = leafRoot.Close()
		if readErr != nil || text != "hello" {
			t.Fatalf("ReadRegularUTF8InOpenRoot = (%q, %v), want (%q, nil)", text, readErr, "hello")
		}

		// Missing segment and missing base return os.ErrNotExist.
		if _, _, err := OpenVerifiedSegmentsInRoot(base, []string{"alpha", "missing"}); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("OpenVerifiedSegmentsInRoot(missing seg) err = %v, want os.ErrNotExist", err)
		}
		if _, _, err := OpenVerifiedSegmentsInRoot(filepath.Join(tmp, "missing-base"), []string{"alpha"}); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("OpenVerifiedSegmentsInRoot(missing base) err = %v, want os.ErrNotExist", err)
		}

		// Invalid segments rejected with ErrInvalidPath.
		for _, badSeg := range []string{"", ".", "..", "a/b", `a\b`, "bad\x00seg"} {
			if _, _, err := OpenVerifiedSegmentsInRoot(base, []string{"alpha", badSeg}); !errors.Is(err, ErrInvalidPath) {
				t.Errorf("OpenVerifiedSegmentsInRoot(badSeg=%q) err = %v, want ErrInvalidPath", badSeg, err)
			}
		}

		// Non-directory segment rejected.
		if _, _, err := OpenVerifiedSegmentsInRoot(base, []string{"notadir"}); err == nil {
			t.Fatal("OpenVerifiedSegmentsInRoot(regular file seg) unexpectedly succeeded")
		}

		// Symlink base and symlink segment rejected with ErrSymlinkOrJunction.
		outside := filepath.Join(tmp, "outside")
		if err := os.MkdirAll(filepath.Join(outside, "beta"), 0o755); err != nil {
			t.Fatal(err)
		}
		symSeg := filepath.Join(base, "sym_alpha")
		if err := os.Symlink(outside, symSeg); err != nil {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		symBase := filepath.Join(tmp, "sym_base")
		if err := os.Symlink(base, symBase); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenVerifiedDirRoot(symBase); !errors.Is(err, ErrSymlinkOrJunction) {
			t.Fatalf("OpenVerifiedDirRoot(symBase) err = %v, want ErrSymlinkOrJunction", err)
		}
		if _, _, err := OpenVerifiedSegmentsInRoot(base, []string{"sym_alpha", "beta"}); !errors.Is(err, ErrSymlinkOrJunction) {
			t.Fatalf("OpenVerifiedSegmentsInRoot(sym intermediate) err = %v, want ErrSymlinkOrJunction", err)
		}
		if _, _, err := OpenVerifiedSegmentsInRoot(base, []string{"sym_alpha"}); !errors.Is(err, ErrSymlinkOrJunction) {
			t.Fatalf("OpenVerifiedSegmentsInRoot(sym leaf) err = %v, want ErrSymlinkOrJunction", err)
		}
		if _, _, err := OpenVerifiedSegmentsInRoot(symBase+string(os.PathSeparator), []string{"alpha"}); !errors.Is(err, ErrSymlinkOrJunction) {
			t.Fatalf("OpenVerifiedSegmentsInRoot(symBase/) err = %v, want ErrSymlinkOrJunction", err)
		}
	})

	t.Run("EnsureVerifiedSegmentsInRoot", func(t *testing.T) {
		t.Parallel()

		tmp := t.TempDir()
		newBase := filepath.Join(tmp, "fresh_cache_base")

		leafRoot, leafPath, err := EnsureVerifiedSegmentsInRoot(newBase, []string{"stewardkit", "tailored", "repo123"}, 0o700)
		if err != nil {
			t.Fatalf("EnsureVerifiedSegmentsInRoot failed: %v", err)
		}
		_ = leafRoot.Close()

		wantLeaf, err := ResolveDirStrictCycles(filepath.Join(newBase, "stewardkit", "tailored", "repo123"))
		if err != nil {
			t.Fatal(err)
		}
		if leafPath != wantLeaf {
			t.Fatalf("EnsureVerifiedSegmentsInRoot path = %q, want %q", leafPath, wantLeaf)
		}
		if runtime.GOOS != "windows" {
			for _, p := range []string{
				newBase,
				filepath.Join(newBase, "stewardkit"),
				filepath.Join(newBase, "stewardkit", "tailored"),
				filepath.Join(newBase, "stewardkit", "tailored", "repo123"),
			} {
				info, statErr := os.Stat(p)
				if statErr != nil {
					t.Fatalf("os.Stat(%q) failed: %v", p, statErr)
				}
				if info.Mode().Perm() != 0o700 {
					t.Errorf("dir %q perm = %o, want 0700", p, info.Mode().Perm())
				}
			}
		}

		// Idempotent re-call on already-created chain.
		leafRoot2, leafPath2, err := EnsureVerifiedSegmentsInRoot(newBase, []string{"stewardkit", "tailored", "repo123"}, 0o700)
		if err != nil {
			t.Fatalf("EnsureVerifiedSegmentsInRoot(idempotent) failed: %v", err)
		}
		_ = leafRoot2.Close()
		if leafPath2 != leafPath {
			t.Fatalf("idempotent path = %q, want %q", leafPath2, leafPath)
		}

		// Invalid segment fails upfront before creating any new directory.
		noCreateBase := filepath.Join(tmp, "should_not_create")
		for _, badSeg := range []string{"", ".", "..", "a/b", `a\b`} {
			if _, _, err := EnsureVerifiedSegmentsInRoot(noCreateBase, []string{"good", badSeg}, 0o700); !errors.Is(err, ErrInvalidPath) {
				t.Errorf("EnsureVerifiedSegmentsInRoot(badSeg=%q) err = %v, want ErrInvalidPath", badSeg, err)
			}
		}
		if _, err := os.Stat(noCreateBase); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid segment created base dir unexpectedly: stat err = %v", err)
		}

		// Symlink segment and symlink base rejected with ErrSymlinkOrJunction.
		outside := filepath.Join(tmp, "outside_ensure")
		if err := os.MkdirAll(outside, 0o755); err != nil {
			t.Fatal(err)
		}
		symSeg := filepath.Join(newBase, "stewardkit", "sym_tailored")
		if err := os.Symlink(outside, symSeg); err != nil {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		if _, _, err := EnsureVerifiedSegmentsInRoot(newBase, []string{"stewardkit", "sym_tailored", "child"}, 0o700); !errors.Is(err, ErrSymlinkOrJunction) {
			t.Fatalf("EnsureVerifiedSegmentsInRoot(sym intermediate) err = %v, want ErrSymlinkOrJunction", err)
		}
		if _, err := os.Stat(filepath.Join(outside, "child")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("directory created inside symlink target outside root: err=%v", err)
		}

		symBase := filepath.Join(tmp, "sym_ensure_base")
		if err := os.Symlink(outside, symBase); err != nil {
			t.Fatal(err)
		}
		if _, _, err := EnsureVerifiedSegmentsInRoot(symBase, []string{"child"}, 0o700); !errors.Is(err, ErrSymlinkOrJunction) {
			t.Fatalf("EnsureVerifiedSegmentsInRoot(symBase) err = %v, want ErrSymlinkOrJunction", err)
		}
	})
}

func TestOpenRootAncestorWalkers(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	outside := t.TempDir()

	if err := os.MkdirAll(filepath.Join(tmp, "a", "b", "c"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "top.txt"), []byte("top"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "a", "file.txt"), []byte("mid"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "a", "b", "c", "leaf.txt"), []byte("leaf"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "ext.txt"), []byte("ext"), 0o644); err != nil {
		t.Fatal(err)
	}

	hasSymlinks := false
	if err := os.Symlink(outside, filepath.Join(tmp, "a", "sym_dir")); err == nil {
		hasSymlinks = true
		if err := os.Symlink(filepath.Join(outside, "ext.txt"), filepath.Join(tmp, "a", "sym_file")); err != nil {
			t.Fatal(err)
		}
	}

	rootHandle, err := OpenVerifiedDirRoot(tmp)
	if err != nil {
		t.Fatalf("OpenVerifiedDirRoot: %v", err)
	}
	t.Cleanup(func() { _ = rootHandle.Close() })

	t.Run("OpenVerifiedChildRoot", func(t *testing.T) {
		if _, err := OpenVerifiedChildRoot(nil, "a"); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("nil parent err = %v, want ErrInvalidPath", err)
		}
		for _, bad := range []string{"", ".", "..", "a/b", "a\x00b"} {
			if _, err := OpenVerifiedChildRoot(rootHandle, bad); !errors.Is(err, ErrInvalidPath) {
				t.Errorf("OpenVerifiedChildRoot(%q) err = %v, want ErrInvalidPath", bad, err)
			}
		}
		if _, err := OpenVerifiedChildRoot(rootHandle, "missing"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("missing child err = %v, want os.ErrNotExist", err)
		}
		if _, err := OpenVerifiedChildRoot(rootHandle, "top.txt"); !errors.Is(err, ErrNotDirectory) {
			t.Errorf("file child err = %v, want ErrNotDirectory", err)
		}

		childA, err := OpenVerifiedChildRoot(rootHandle, "a")
		if err != nil {
			t.Fatalf("OpenVerifiedChildRoot(a) failed: %v", err)
		}
		defer childA.Close()
		if _, err := childA.Lstat("file.txt"); err != nil {
			t.Errorf("childA.Lstat(file.txt) failed: %v", err)
		}
		if hasSymlinks {
			if _, err := OpenVerifiedChildRoot(childA, "sym_dir"); !errors.Is(err, ErrSymlinkOrJunction) {
				t.Errorf("symlink child err = %v, want ErrSymlinkOrJunction", err)
			}
		}
	})

	t.Run("OpenVerifiedSegmentsInOpenRoot", func(t *testing.T) {
		if _, _, err := OpenVerifiedSegmentsInOpenRoot(nil, []string{"a"}); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("nil root err = %v, want ErrInvalidPath", err)
		}
		gotRoot, owned, err := OpenVerifiedSegmentsInOpenRoot(rootHandle, nil)
		if err != nil || owned || gotRoot != rootHandle {
			t.Fatalf("empty segments = (%v, %v, %v), want (rootHandle, false, nil)", gotRoot, owned, err)
		}
		for _, bad := range [][]string{{"a", ".."}, {"a", ""}, {"a", "."}, {"a", "b/c"}} {
			if _, _, err := OpenVerifiedSegmentsInOpenRoot(rootHandle, bad); !errors.Is(err, ErrInvalidPath) {
				t.Errorf("OpenVerifiedSegmentsInOpenRoot(%v) err = %v, want ErrInvalidPath", bad, err)
			}
		}
		if _, _, err := OpenVerifiedSegmentsInOpenRoot(rootHandle, []string{"a", "missing", "c"}); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("missing intermediate err = %v, want os.ErrNotExist", err)
		}
		if _, _, err := OpenVerifiedSegmentsInOpenRoot(rootHandle, []string{"a", "file.txt", "c"}); !errors.Is(err, ErrNotDirectory) {
			t.Errorf("non-dir intermediate err = %v, want ErrNotDirectory", err)
		}
		if hasSymlinks {
			if _, _, err := OpenVerifiedSegmentsInOpenRoot(rootHandle, []string{"a", "sym_dir"}); !errors.Is(err, ErrSymlinkOrJunction) {
				t.Errorf("symlink segment err = %v, want ErrSymlinkOrJunction", err)
			}
		}
		leafRoot, owned, err := OpenVerifiedSegmentsInOpenRoot(rootHandle, []string{"a", "b", "c"})
		if err != nil {
			t.Fatalf("OpenVerifiedSegmentsInOpenRoot([a b c]) failed: %v", err)
		}
		if !owned || leafRoot == nil || leafRoot == rootHandle {
			t.Fatalf("expected owned leaf *os.Root, got (%v, owned=%v)", leafRoot, owned)
		}
		defer leafRoot.Close()
		content, err := ReadRegularUTF8InOpenRoot(leafRoot, "leaf.txt", "a/b/c/leaf.txt", 1024)
		if err != nil || content != "leaf" {
			t.Errorf("ReadRegularUTF8InOpenRoot(leaf.txt) = (%q, %v), want (\"leaf\", nil)", content, err)
		}
	})

	t.Run("ValidateExistingAncestorsInOpenRoot", func(t *testing.T) {
		if err := ValidateExistingAncestorsInOpenRoot(nil, "a/b.txt"); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("nil root err = %v, want ErrInvalidPath", err)
		}
		for _, bad := range []string{"/abs/file.md", "../escape.md", "a/../b.md", "a/b\x00c.md"} {
			if err := ValidateExistingAncestorsInOpenRoot(rootHandle, bad); !errors.Is(err, ErrInvalidPath) {
				t.Errorf("ValidateExistingAncestorsInOpenRoot(%q) err = %v, want ErrInvalidPath", bad, err)
			}
		}
		for _, okPath := range []string{"", ".", "top.txt", "a/b/c/leaf.txt", "a/missing/deep/file.md", "missing/file.md"} {
			if err := ValidateExistingAncestorsInOpenRoot(rootHandle, okPath); err != nil {
				t.Errorf("ValidateExistingAncestorsInOpenRoot(%q) unexpected err = %v", okPath, err)
			}
		}
		if err := ValidateExistingAncestorsInOpenRoot(rootHandle, "a/file.txt/child.md"); !errors.Is(err, ErrNotDirectory) {
			t.Errorf("non-dir ancestor err = %v, want ErrNotDirectory", err)
		}
		if hasSymlinks {
			if err := ValidateExistingAncestorsInOpenRoot(rootHandle, "a/sym_dir/child.md"); !errors.Is(err, ErrSymlinkOrJunction) {
				t.Errorf("symlink ancestor err = %v, want ErrSymlinkOrJunction", err)
			}
		}
	})

	t.Run("InspectRelPathInOpenRoot", func(t *testing.T) {
		if _, err := InspectRelPathInOpenRoot(nil, "top.txt"); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("nil root err = %v, want ErrInvalidPath", err)
		}
		for _, bad := range []string{"", ".", "./", "/abs/x", "../x", "a/../b", "a/b\x00c"} {
			if _, err := InspectRelPathInOpenRoot(rootHandle, bad); !errors.Is(err, ErrInvalidPath) {
				t.Errorf("InspectRelPathInOpenRoot(%q) err = %v, want ErrInvalidPath", bad, err)
			}
		}

		// Top-level regular file: ParentRoot is shared rootHandle (ParentOwned=false).
		topRes, err := InspectRelPathInOpenRoot(rootHandle, "top.txt")
		if err != nil {
			t.Fatalf("InspectRelPathInOpenRoot(top.txt) failed: %v", err)
		}
		if !topRes.Exists || !topRes.IsRegular || topRes.IsDir || topRes.IsSymlinkOrJunction || topRes.ParentOwned || topRes.ParentRoot != rootHandle || topRes.LeafName != "top.txt" {
			t.Errorf("unexpected top.txt result: %+v", topRes)
		}
		if err := topRes.Close(); err != nil {
			t.Errorf("topRes.Close() err = %v", err)
		}

		// Nested regular file: ParentRoot is owned and must close cleanly.
		leafRes, err := InspectRelPathInOpenRoot(rootHandle, "a/b/c/leaf.txt")
		if err != nil {
			t.Fatalf("InspectRelPathInOpenRoot(a/b/c/leaf.txt) failed: %v", err)
		}
		if !leafRes.Exists || !leafRes.IsRegular || leafRes.IsDir || leafRes.IsSymlinkOrJunction || !leafRes.ParentOwned || leafRes.LeafName != "leaf.txt" {
			t.Errorf("unexpected nested file result: %+v", leafRes)
		}
		f, finfo, oerr := OpenRegularInOpenRoot(leafRes.ParentRoot, leafRes.LeafName)
		if oerr != nil {
			t.Fatalf("OpenRegularInOpenRoot from InspectRelPathInOpenRoot failed: %v", oerr)
		}
		_ = f.Close()
		if !os.SameFile(leafRes.Info, finfo) {
			t.Errorf("os.SameFile mismatch for inspected leaf.txt")
		}
		if err := leafRes.Close(); err != nil {
			t.Errorf("leafRes.Close() err = %v", err)
		}

		// Nested directory.
		dirRes, err := InspectRelPathInOpenRoot(rootHandle, "a/b/c")
		if err != nil {
			t.Fatalf("InspectRelPathInOpenRoot(a/b/c) failed: %v", err)
		}
		if !dirRes.Exists || !dirRes.IsDir || dirRes.IsRegular || dirRes.IsSymlinkOrJunction || !dirRes.ParentOwned || dirRes.LeafName != "c" {
			t.Errorf("unexpected nested dir result: %+v", dirRes)
		}
		_ = dirRes.Close()

		// Missing leaf and missing intermediate parent both return Exists=false with nil error and no owned handle.
		for _, missing := range []string{"a/b/missing.txt", "missing/b/leaf.txt"} {
			mRes, err := InspectRelPathInOpenRoot(rootHandle, missing)
			if err != nil {
				t.Errorf("InspectRelPathInOpenRoot(%q) err = %v, want nil", missing, err)
			}
			if mRes.Exists || mRes.ParentOwned || mRes.ParentRoot != nil {
				t.Errorf("InspectRelPathInOpenRoot(%q) = %+v, want Exists=false and nil ParentRoot", missing, mRes)
			}
		}

		// Non-directory intermediate parent fails closed with ErrNotDirectory.
		if _, err := InspectRelPathInOpenRoot(rootHandle, "a/file.txt/child"); !errors.Is(err, ErrNotDirectory) {
			t.Errorf("non-dir parent err = %v, want ErrNotDirectory", err)
		}

		if hasSymlinks {
			// Symlink intermediate parent fails closed with ErrSymlinkOrJunction.
			if _, err := InspectRelPathInOpenRoot(rootHandle, "a/sym_dir/ext.txt"); !errors.Is(err, ErrSymlinkOrJunction) {
				t.Errorf("symlink parent err = %v, want ErrSymlinkOrJunction", err)
			}
			// Symlink leaves are reported cleanly with IsSymlinkOrJunction=true, IsDir=false, IsRegular=false.
			for _, symLeaf := range []string{"a/sym_file", "a/sym_dir"} {
				sRes, err := InspectRelPathInOpenRoot(rootHandle, symLeaf)
				if err != nil {
					t.Fatalf("InspectRelPathInOpenRoot(%q) err = %v", symLeaf, err)
				}
				if !sRes.Exists || !sRes.IsSymlinkOrJunction || sRes.IsDir || sRes.IsRegular {
					t.Errorf("InspectRelPathInOpenRoot(%q) = %+v, want Exists=true IsSymlinkOrJunction=true IsDir=false IsRegular=false", symLeaf, sRes)
				}
				_ = sRes.Close()
			}
		}

		if runtime.GOOS != "windows" {
			litFile := filepath.Join(tmp, "a", `lit\file.txt`)
			if err := os.WriteFile(litFile, []byte("lit"), 0o644); err != nil {
				t.Fatal(err)
			}
			litRes, err := InspectRelPathInOpenRoot(rootHandle, `a/lit\file.txt`)
			if err != nil {
				t.Fatalf("InspectRelPathInOpenRoot(literal backslash) err = %v", err)
			}
			if !litRes.Exists || !litRes.IsRegular || litRes.LeafName != `lit\file.txt` {
				t.Errorf("InspectRelPathInOpenRoot(literal backslash) = %+v", litRes)
			}
			_ = litRes.Close()
		}
	})
}
