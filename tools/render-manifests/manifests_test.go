package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func makeFixtureDist(t *testing.T, version string) (distDir string, wantDigests map[string]string) {
	t.Helper()
	distDir = filepath.Join(t.TempDir(), "dist")
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wantDigests = make(map[string]string, 6)
	for _, name := range ExpectedArchiveNames(version) {
		payload := []byte("synthetic-release-archive-bytes:" + name)
		sum := sha256.Sum256(payload)
		wantDigests[name] = hex.EncodeToString(sum[:])
		if err := os.WriteFile(filepath.Join(distDir, name), payload, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return distDir, wantDigests
}

func TestRenderChecksumsAndHomebrewFormula(t *testing.T) {
	const ver = "1.0.0"
	distDir, wantDigests := makeFixtureDist(t, ver)
	outRoot := t.TempDir()
	checksumsPath := filepath.Join(outRoot, "checksums.txt")
	homebrewPath := filepath.Join(outRoot, "Formula", "stewardkit.rb")

	var stdout, stderr bytes.Buffer
	rc := run([]string{
		"--version", ver,
		"--repo", "mitchell-abbott/stewardkit",
		"--dist-dir", distDir,
		"--checksums-out", checksumsPath,
		"--homebrew-out", homebrewPath,
		"--json",
	}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("expected rc=0, got %d (stdout=%s stderr=%s)", rc, stdout.String(), stderr.String())
	}

	var res RenderResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	if !res.OK || res.Version != ver || res.Repo != defaultRepo {
		t.Fatalf("unexpected JSON summary: %+v", res)
	}
	if res.Outputs.Checksums != checksumsPath || res.Outputs.Homebrew != homebrewPath {
		t.Fatalf("unexpected JSON outputs: %+v", res.Outputs)
	}
	if len(res.Archives) != 6 {
		t.Fatalf("expected 6 archives, got %d", len(res.Archives))
	}
	for name, wantSHA := range wantDigests {
		if res.Archives[name] != wantSHA {
			t.Errorf("archive %s sha256 = %q, want %q", name, res.Archives[name], wantSHA)
		}
	}

	// 1. Verify checksums.txt format and sorted order (all 6 archives including windows/amd64 + windows/arm64).
	csBytes, err := os.ReadFile(checksumsPath)
	if err != nil {
		t.Fatal(err)
	}
	csLines := strings.Split(strings.TrimSuffix(string(csBytes), "\n"), "\n")
	expectedNames := ExpectedArchiveNames(ver)
	if len(csLines) != 6 {
		t.Fatalf("expected 6 checksum lines, got %d", len(csLines))
	}
	for i, name := range expectedNames {
		wantLine := fmt.Sprintf("%s  %s", wantDigests[name], name)
		if csLines[i] != wantLine {
			t.Errorf("checksums line %d = %q, want %q", i, csLines[i], wantLine)
		}
	}
	for _, winArchive := range []string{
		"stewardkit_1.0.0_windows_amd64.zip",
		"stewardkit_1.0.0_windows_arm64.zip",
	} {
		if !strings.Contains(string(csBytes), fmt.Sprintf("%s  %s", wantDigests[winArchive], winArchive)) {
			t.Errorf("checksums.txt missing Windows archive %s", winArchive)
		}
	}

	// 2. Verify Homebrew Ruby formula: on_macos/on_linux/on_arm/on_intel, all 4 Unix URLs & SHAs, zero Python.
	hbBytes, err := os.ReadFile(homebrewPath)
	if err != nil {
		t.Fatal(err)
	}
	hb := string(hbBytes)
	if strings.Contains(strings.ToLower(hb), "python") {
		t.Errorf("Homebrew formula must have zero Python dependency:\n%s", hb)
	}
	for _, needle := range []string{
		"class Stewardkit < Formula",
		`version "1.0.0"`,
		`license "MIT"`,
		"on_macos do",
		"on_linux do",
		"on_arm do",
		"on_intel do",
		`bin.install "stewardkit"`,
		"stewardkit_1.0.0_darwin_arm64.tar.gz",
		"stewardkit_1.0.0_darwin_amd64.tar.gz",
		"stewardkit_1.0.0_linux_arm64.tar.gz",
		"stewardkit_1.0.0_linux_amd64.tar.gz",
		wantDigests["stewardkit_1.0.0_darwin_arm64.tar.gz"],
		wantDigests["stewardkit_1.0.0_darwin_amd64.tar.gz"],
		wantDigests["stewardkit_1.0.0_linux_arm64.tar.gz"],
		wantDigests["stewardkit_1.0.0_linux_amd64.tar.gz"],
		`test do`,
		`stewardkit --version`,
		`stewardkit config --home \"#{home_dir}\" --json`,
	} {
		if !strings.Contains(hb, needle) {
			t.Errorf("Homebrew formula missing %q:\n%s", needle, hb)
		}
	}
}

func TestMissingExtraEmptyAndSymlinkArchivesRejected(t *testing.T) {
	const ver = "1.0.0"

	// Missing archive rejected.
	distMissing, _ := makeFixtureDist(t, ver)
	if err := os.Remove(filepath.Join(distMissing, "stewardkit_1.0.0_windows_arm64.zip")); err != nil {
		t.Fatal(err)
	}
	if _, err := HashDistArchives(distMissing, ver); err == nil || !strings.Contains(err.Error(), "missing=") {
		t.Errorf("expected missing archive error, got %v", err)
	}

	// Extra unexpected file rejected.
	distExtra, _ := makeFixtureDist(t, ver)
	if err := os.WriteFile(filepath.Join(distExtra, "unexpected.tar.gz"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := HashDistArchives(distExtra, ver); err == nil || !strings.Contains(err.Error(), "unexpected=") {
		t.Errorf("expected unexpected archive error, got %v", err)
	}

	// Empty (0-byte) archive rejected.
	distEmpty, _ := makeFixtureDist(t, ver)
	if err := os.WriteFile(filepath.Join(distEmpty, "stewardkit_1.0.0_linux_amd64.tar.gz"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := HashDistArchives(distEmpty, ver); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("expected empty archive error, got %v", err)
	}

	// Symlinked archive rejected on Unix.
	if runtime.GOOS != "windows" {
		distLink, _ := makeFixtureDist(t, ver)
		outside := filepath.Join(t.TempDir(), "real.tar.gz")
		if err := os.WriteFile(outside, []byte("outside-bytes"), 0o644); err != nil {
			t.Fatal(err)
		}
		targetArchive := filepath.Join(distLink, "stewardkit_1.0.0_darwin_arm64.tar.gz")
		if err := os.Remove(targetArchive); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, targetArchive); err != nil {
			t.Fatal(err)
		}
		if _, err := HashDistArchives(distLink, ver); err == nil {
			t.Error("expected symlinked archive to be rejected")
		}
	}
}

func TestInvalidSemVerAndRepoInjectionRejected(t *testing.T) {
	distDir, _ := makeFixtureDist(t, "1.0.0")

	badVersions := []string{
		"01.0.0",
		"v1.0.0",
		"1.0",
		"1.0.0-rc1",
		"1.0.0\"; system('id'); \"",
		"1.0.0\nurl \"https://evil.example\"",
	}
	for _, bv := range badVersions {
		var out, errBuf bytes.Buffer
		rc := run([]string{"--version", bv, "--dist-dir", distDir, "--json"}, &out, &errBuf)
		if rc != 1 {
			t.Errorf("expected rc=1 for bad version %q, got %d", bv, rc)
		}
		var payload map[string]any
		if err := json.Unmarshal(out.Bytes(), &payload); err != nil || payload["ok"] != false {
			t.Errorf("expected ok=false JSON for bad version %q, got %q", bv, out.String())
		}
	}

	badRepos := []string{
		"no-slash",
		"owner/repo/extra",
		"../stewardkit",
		"owner/..",
		"owner/repo\"injected",
		"owner/repo\nEvil: true",
		"https://github.com/owner/repo",
		"owner/repo;rm -rf /",
	}
	for _, br := range badRepos {
		var out, errBuf bytes.Buffer
		rc := run([]string{"--version", "1.0.0", "--repo", br, "--dist-dir", distDir, "--json"}, &out, &errBuf)
		if rc != 1 {
			t.Errorf("expected rc=1 for bad repo %q, got %d", br, rc)
		}
		var payload map[string]any
		if err := json.Unmarshal(out.Bytes(), &payload); err != nil || payload["ok"] != false {
			t.Errorf("expected ok=false JSON for bad repo %q, got %q", br, out.String())
		}
	}

	// Missing required flags rejected.
	var outM, errM bytes.Buffer
	if rc := run([]string{"--version", "1.0.0"}, &outM, &errM); rc != 1 {
		t.Errorf("expected rc=1 for missing --dist-dir, got %d", rc)
	}
	if rc := run([]string{"--dist-dir", distDir}, &outM, &errM); rc != 1 {
		t.Errorf("expected rc=1 for missing --version, got %d", rc)
	}

	// Verify-only invocation (no output flags) succeeds and prints human summary.
	var outV, errV bytes.Buffer
	if rc := run([]string{"--version", "1.0.0", "--dist-dir", distDir}, &outV, &errV); rc != 0 {
		t.Errorf("expected rc=0 for verify-only invocation, got %d (%s)", rc, errV.String())
	}
	if !strings.Contains(outV.String(), "Verified 6 archives for v1.0.0") {
		t.Errorf("unexpected verify-only stdout: %q", outV.String())
	}

	// Symlinked --checksums-out and --homebrew-out leaf targets rejected on Unix.
	if runtime.GOOS != "windows" {
		outside := filepath.Join(t.TempDir(), "outside.txt")
		if err := os.WriteFile(outside, []byte("original"), 0o644); err != nil {
			t.Fatal(err)
		}

		csLink := filepath.Join(t.TempDir(), "checksums-link.txt")
		if err := os.Symlink(outside, csLink); err != nil {
			t.Fatal(err)
		}
		var outCS, errCS bytes.Buffer
		if rc := run([]string{"--version", "1.0.0", "--dist-dir", distDir, "--checksums-out", csLink, "--json"}, &outCS, &errCS); rc != 1 {
			t.Errorf("expected rc=1 for symlinked --checksums-out, got %d (%s)", rc, outCS.String())
		}

		hbLink := filepath.Join(t.TempDir(), "stewardkit-link.rb")
		if err := os.Symlink(outside, hbLink); err != nil {
			t.Fatal(err)
		}
		var outHB, errHB bytes.Buffer
		if rc := run([]string{"--version", "1.0.0", "--dist-dir", distDir, "--homebrew-out", hbLink, "--json"}, &outHB, &errHB); rc != 1 {
			t.Errorf("expected rc=1 for symlinked --homebrew-out, got %d (%s)", rc, outHB.String())
		}

		gotOutside, err := os.ReadFile(outside)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotOutside) != "original" {
			t.Errorf("expected symlink target to remain untouched, got %q", string(gotOutside))
		}
	}
}
