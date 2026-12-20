package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
)

type fixtureOpts struct {
	version                string
	unreleasedNotes        string
	crlf                   bool
	extraMarketplacePlugin bool
	topLevelMarketplaceVer bool
}

func makeFixtureRepo(t *testing.T, opts fixtureOpts) string {
	t.Helper()
	if opts.version == "" {
		opts.version = "0.9.0"
	}
	ver, err := ParseSemVer(opts.version)
	if err != nil {
		t.Fatalf("invalid fixture version %q: %v", opts.version, err)
	}
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	eol := "\n"
	if opts.crlf {
		eol = "\r\n"
	}
	write := func(rel, lfContent string) {
		target := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		payload := strings.ReplaceAll(lfContent, "\n", eol)
		if err := os.WriteFile(target, []byte(payload), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	write(versionGoRel, fmt.Sprintf(`// Package version provides build-time version metadata.
package version

// Version is the semantic version.
var Version = "%s"

func Formatted() string {
	return "stewardkit " + Version
}
`, opts.version))

	write(pluginRel, fmt.Sprintf(`{
  "name": "stewardkit",
  "displayName": "StewardKit",
  "version": "%s"
}
`, opts.version))

	write(claudePluginRel, fmt.Sprintf(`{
  "name": "stewardkit",
  "version": "%s",
  "skills": "./skills"
}
`, opts.version))

	pluginsBlock := fmt.Sprintf(`    {
      "name": "stewardkit",
      "source": "./",
      "version": "%s"
    }`, opts.version)
	if opts.extraMarketplacePlugin {
		pluginsBlock += fmt.Sprintf(`,
    {
      "name": "stewardkit-extra",
      "source": "./extra",
      "version": "%s"
    }`, opts.version)
	}
	topVerLine := ""
	if opts.topLevelMarketplaceVer {
		topVerLine = fmt.Sprintf("  \"version\": \"%s\",\n", opts.version)
	}
	write(claudeMarketplaceRel, fmt.Sprintf(`{
  "name": "stewardkit",
%s  "metadata": {
    "description": "Synthetic",
    "version": "%s"
  },
  "plugins": [
%s
  ]
}
`, topVerLine, opts.version, pluginsBlock))

	write(readmeRel, fmt.Sprintf(`# StewardKit

`+"```yaml"+`
repos:
  - repo: https://github.com/mitchell-abbott/stewardkit
    rev: v%s
    hooks:
      - id: stewardkit-doctor
`+"```"+`
`, opts.version))

	write(securityRel, fmt.Sprintf(`# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `+"`%s.x`"+` | Yes |
| `+"`< %s.0`"+` | No |
`, ver.MajorMinor(), ver.MajorMinor()))

	unreleasedBlock := "## [Unreleased]\n\n"
	if opts.unreleasedNotes != "" {
		unreleasedBlock = fmt.Sprintf("## [Unreleased]\n\n%s\n", opts.unreleasedNotes)
	}
	write(changelogRel, fmt.Sprintf(`# Changelog

%s## [%s] - 2026-12-13

### Added

- Previous release entry.

## [0.8.0] - 2026-12-12

### Fixed

- Older release entry.
`, unreleasedBlock, opts.version))

	return repo
}

func readBytes(t *testing.T, repo, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return b
}

func readString(t *testing.T, repo, rel string) string {
	return string(readBytes(t, repo, rel))
}

func writeFixtureSpecialist(t *testing.T, repo, domain, lfContent string, crlf bool) string {
	t.Helper()
	rel := fmt.Sprintf(".stewardkit/specialists/%s/SKILL.md", domain)
	target := filepath.Join(repo, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	payload := lfContent
	if crlf {
		payload = strings.ReplaceAll(lfContent, "\n", "\r\n")
	}
	if err := os.WriteFile(target, []byte(payload), 0o644); err != nil {
		t.Fatal(err)
	}
	return rel
}

func makeSpecialistSkillContent(domain, versionLine string) string {
	return fmt.Sprintf(`---
name: stewardkit-tailored-%s
description: "Synthetic tailored specialist"
tailored: true
domain: %s
%s
stack_manifest_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
rules_hash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
generated_at: "2026-12-18T02:43:00Z"
---

# %s Specialist

Example prose mentioning frontmatter syntax that must remain untouched:
stewardkit_version: "1.2.3"
`, domain, domain, versionLine, domain)
}

func TestParseSemVerValidAndInvalid(t *testing.T) {
	valid := []struct {
		in   string
		want SemVer
	}{
		{"0.0.0", SemVer{0, 0, 0}},
		{"0.9.0", SemVer{0, 9, 0}},
		{"12.34.56", SemVer{12, 34, 56}},
	}
	for _, tc := range valid {
		got, err := ParseSemVer(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseSemVer(%q) = (%v, %v), want (%v, nil)", tc.in, got, err, tc.want)
		}
	}

	invalid := []string{
		"01.0.0",
		"0.01.0",
		"0.0.01",
		"v1.0.0",
		"1.0",
		"1.0.0.0",
		"1.0.0-alpha.1",
		"1.0.0+build",
		"-1.0.0",
		" 1.0.0",
		"1.0.0\n",
		"",
		"abc",
	}
	for _, bad := range invalid {
		if _, err := ParseSemVer(bad); err == nil {
			t.Errorf("ParseSemVer(%q) succeeded, expected error", bad)
		}
	}
}

func TestBumpPatchUpdatesFilesAndKeepsSecurityMinorValid(t *testing.T) {
	repo := makeFixtureRepo(t, fixtureOpts{
		version:                "0.9.0",
		unreleasedNotes:        "### Added\n\n- Added Go tooling.\n",
		extraMarketplacePlugin: true,
		topLevelMarketplaceVer: true,
	})

	var stdout, stderr bytes.Buffer
	rc := run([]string{"--repo", repo, "--bump", "patch", "--date", "2026-12-14", "--json"}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("expected rc=0, got %d (stdout=%s stderr=%s)", rc, stdout.String(), stderr.String())
	}

	var payload BumpResult
	if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	if !payload.OK || payload.OldVersion != "0.9.0" || payload.NewVersion != "0.9.1" || payload.Date != "2026-12-14" || payload.DryRun {
		t.Fatalf("unexpected payload: %+v", payload)
	}
	if len(payload.BumpManifestSHA256) != 64 {
		t.Errorf("expected 64-char bump_manifest_sha256, got %q", payload.BumpManifestSHA256)
	}
	for _, rel := range payload.UpdatedFiles {
		if rel == securityRel {
			t.Errorf("SECURITY.md should not be modified on patch bump: %v", payload.UpdatedFiles)
		}
	}

	verGoText := readString(t, repo, versionGoRel)
	if !strings.Contains(verGoText, `var Version = "0.9.1"`) {
		t.Errorf("version.go not updated: %s", verGoText)
	}

	var pluginData map[string]any
	if err := json.Unmarshal(readBytes(t, repo, pluginRel), &pluginData); err != nil || pluginData["version"] != "0.9.1" {
		t.Errorf("plugin.json mismatch: %v (err=%v)", pluginData, err)
	}
	// Key order in plugin.json must be preserved ("name" before "displayName" before "version").
	pluginRaw := readString(t, repo, pluginRel)
	if !(strings.Index(pluginRaw, `"name"`) < strings.Index(pluginRaw, `"displayName"`) &&
		strings.Index(pluginRaw, `"displayName"`) < strings.Index(pluginRaw, `"version"`)) {
		t.Errorf("plugin.json key order was not preserved:\n%s", pluginRaw)
	}

	var mktData map[string]any
	if err := json.Unmarshal(readBytes(t, repo, claudeMarketplaceRel), &mktData); err != nil {
		t.Fatal(err)
	}
	if mktData["version"] != "0.9.1" {
		t.Errorf("expected top-level marketplace version 0.9.1, got %v", mktData["version"])
	}
	meta := mktData["metadata"].(map[string]any)
	if meta["version"] != "0.9.1" {
		t.Errorf("expected metadata.version 0.9.1, got %v", meta["version"])
	}
	plugs := mktData["plugins"].([]any)
	for i, p := range plugs {
		if p.(map[string]any)["version"] != "0.9.1" {
			t.Errorf("expected plugins[%d].version 0.9.1, got %v", i, p)
		}
	}

	if !strings.Contains(readString(t, repo, readmeRel), "rev: v0.9.1") {
		t.Error("README.md rev not updated")
	}
	secText := readString(t, repo, securityRel)
	if !strings.Contains(secText, "| `0.9.x` | Yes |") || !strings.Contains(secText, "| `< 0.9.0` | No |") {
		t.Errorf("SECURITY.md unexpectedly changed:\n%s", secText)
	}

	changelogText := readString(t, repo, changelogRel)
	wantSection := "## [Unreleased]\n\n## [0.9.1] - 2026-12-14\n\n### Added\n\n- Added Go tooling.\n\n## [0.9.0] - 2026-12-13"
	if !strings.Contains(changelogText, wantSection) {
		t.Errorf("CHANGELOG.md mismatch:\n%s", changelogText)
	}

	var checkOut, checkErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--check"}, &checkOut, &checkErr); rc != 0 {
		t.Fatalf("post-bump --check failed: rc=%d err=%s", rc, checkErr.String())
	}

	t.Run("RepoSpecialistsUpdatedAndBodyUntouched", func(t *testing.T) {
		specRepo := makeFixtureRepo(t, fixtureOpts{
			version:         "1.2.3",
			unreleasedNotes: "### Added\n\n- Specialist sync test.\n",
		})
		backendRel := writeFixtureSpecialist(t, specRepo, "backend",
			makeSpecialistSkillContent("backend", `stewardkit_version: "1.2.3" # pinned`), false)
		secAuditRel := writeFixtureSpecialist(t, specRepo, "security-audit",
			makeSpecialistSkillContent("security-audit", `stewardkit_version: '1.2.3'`), false)

		// Dry-run first to confirm deterministic BumpManifestSHA256 matches actual bump.
		var dryOut, dryErr bytes.Buffer
		if rc := run([]string{"--repo", specRepo, "--bump", "patch", "--date", "2026-12-18", "--dry-run", "--json"}, &dryOut, &dryErr); rc != 0 {
			t.Fatalf("dry-run failed: rc=%d out=%s err=%s", rc, dryOut.String(), dryErr.String())
		}
		var dryRes BumpResult
		if err := json.Unmarshal(dryOut.Bytes(), &dryRes); err != nil {
			t.Fatalf("unmarshal dry-run json: %v", err)
		}

		var bumpOut, bumpErr bytes.Buffer
		if rc := run([]string{"--repo", specRepo, "--bump", "patch", "--date", "2026-12-18", "--json"}, &bumpOut, &bumpErr); rc != 0 {
			t.Fatalf("bump with specialists failed: rc=%d out=%s err=%s", rc, bumpOut.String(), bumpErr.String())
		}
		var bumpRes BumpResult
		if err := json.Unmarshal(bumpOut.Bytes(), &bumpRes); err != nil {
			t.Fatalf("unmarshal bump json: %v", err)
		}
		if bumpRes.OldVersion != "1.2.3" || bumpRes.NewVersion != "1.2.4" {
			t.Fatalf("unexpected versions: %+v", bumpRes)
		}
		if bumpRes.BumpManifestSHA256 != dryRes.BumpManifestSHA256 {
			t.Errorf("non-deterministic BumpManifestSHA256: dry=%s real=%s", dryRes.BumpManifestSHA256, bumpRes.BumpManifestSHA256)
		}
		wantSpecTail := []string{backendRel, secAuditRel}
		if len(bumpRes.UpdatedFiles) < len(wantSpecTail) || !reflect.DeepEqual(bumpRes.UpdatedFiles[len(bumpRes.UpdatedFiles)-2:], wantSpecTail) {
			t.Errorf("UpdatedFiles tail = %v, want %v", bumpRes.UpdatedFiles, wantSpecTail)
		}

		backendAfter := readString(t, specRepo, backendRel)
		if !strings.Contains(backendAfter, "\nstewardkit_version: \"1.2.4\" # pinned\n") {
			t.Errorf("backend specialist frontmatter version/comment not updated cleanly:\n%s", backendAfter)
		}
		if !strings.Contains(backendAfter, "\ngenerated_at: \"2026-12-18T02:43:00Z\"\n") ||
			!strings.Contains(backendAfter, "\nstack_manifest_hash: \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n") ||
			!strings.Contains(backendAfter, "\nrules_hash: \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\n") {
			t.Errorf("backend specialist metadata hashes/timestamp were altered:\n%s", backendAfter)
		}
		if !strings.Contains(backendAfter, "Example prose mentioning frontmatter syntax that must remain untouched:\nstewardkit_version: \"1.2.3\"\n") {
			t.Errorf("backend specialist body prose mentioning stewardkit_version was modified:\n%s", backendAfter)
		}

		secAuditAfter := readString(t, specRepo, secAuditRel)
		if !strings.Contains(secAuditAfter, "\nstewardkit_version: \"1.2.4\"\n") {
			t.Errorf("security-audit specialist single-quoted version not normalized to double-quoted 1.2.4:\n%s", secAuditAfter)
		}
		if !strings.Contains(secAuditAfter, "Example prose mentioning frontmatter syntax that must remain untouched:\nstewardkit_version: \"1.2.3\"\n") {
			t.Errorf("security-audit specialist body prose was modified:\n%s", secAuditAfter)
		}

		var postOut, postErr bytes.Buffer
		if rc := run([]string{"--repo", specRepo, "--check", "--json"}, &postOut, &postErr); rc != 0 {
			t.Fatalf("post-bump --check failed: rc=%d out=%s err=%s", rc, postOut.String(), postErr.String())
		}
	})

	t.Run("RepoWithoutSpecialistsDirUnaffected", func(t *testing.T) {
		noSpecRepo := makeFixtureRepo(t, fixtureOpts{
			version:         "1.2.3",
			unreleasedNotes: "### Added\n\n- No specialists.\n",
		})
		// Create empty .stewardkit without specialists/ subdir to ensure graceful skip.
		if err := os.MkdirAll(filepath.Join(noSpecRepo, ".stewardkit"), 0o755); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if rc := run([]string{"--repo", noSpecRepo, "--bump", "patch", "--date", "2026-12-18", "--json"}, &out, &errBuf); rc != 0 {
			t.Fatalf("bump without specialists failed: rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
		}
		var res BumpResult
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		for _, f := range res.UpdatedFiles {
			if strings.HasPrefix(f, ".stewardkit/") {
				t.Errorf("unexpected specialist entry in UpdatedFiles: %v", res.UpdatedFiles)
			}
		}
	})
}

func TestBumpMinorAndMajorUpdateSecurityAndMarketplace(t *testing.T) {
	repo := makeFixtureRepo(t, fixtureOpts{
		version:                "0.9.0",
		unreleasedNotes:        "### Added\n\n- Minor bump.\n",
		extraMarketplacePlugin: true,
	})

	var out1, err1 bytes.Buffer
	if rc := run([]string{"--repo", repo, "--bump", "minor", "--date", "2026-12-14"}, &out1, &err1); rc != 0 {
		t.Fatalf("minor bump failed: %s", err1.String())
	}
	secAfterMinor := readString(t, repo, securityRel)
	if !strings.Contains(secAfterMinor, "| `0.10.x` | Yes |") || !strings.Contains(secAfterMinor, "| `< 0.10.0` | No |") {
		t.Errorf("SECURITY.md after minor bump:\n%s", secAfterMinor)
	}

	// Add fresh Unreleased notes and bump major 0.10.0 -> 1.0.0.
	clPath := filepath.Join(repo, changelogRel)
	clText := readString(t, repo, changelogRel)
	clUpdated := strings.Replace(clText, "## [Unreleased]\n\n", "## [Unreleased]\n\n### Changed\n\n- Go v1.0.0 release.\n\n", 1)
	if err := os.WriteFile(clPath, []byte(clUpdated), 0o644); err != nil {
		t.Fatal(err)
	}

	var out2, err2 bytes.Buffer
	if rc := run([]string{"--repo", repo, "--bump", "major", "--date", "2026-12-15"}, &out2, &err2); rc != 0 {
		t.Fatalf("major bump failed: %s", err2.String())
	}
	secAfterMajor := readString(t, repo, securityRel)
	if !strings.Contains(secAfterMajor, "| `1.0.x` | Yes |") || !strings.Contains(secAfterMajor, "| `< 1.0.0` | No |") {
		t.Errorf("SECURITY.md after major bump:\n%s", secAfterMajor)
	}
	var out3, err3 bytes.Buffer
	if rc := run([]string{"--repo", repo, "--check"}, &out3, &err3); rc != 0 {
		t.Fatalf("post-major --check failed: %s", err3.String())
	}

	// Verify orderedObject indexed updates preserve key order and overwrite in place.
	obj := &orderedObject{}
	obj.Set("first", "1")
	obj.Set("second", "2")
	obj.Set("third", "3")
	obj.Set("second", "2-updated")
	if got, ok := obj.Get("second"); !ok || got != "2-updated" {
		t.Fatalf("orderedObject.Get(second) = (%v, %v), want (2-updated, true)", got, ok)
	}
	if len(obj.Entries) != 3 || obj.Entries[0].Key != "first" || obj.Entries[1].Key != "second" || obj.Entries[2].Key != "third" {
		t.Fatalf("orderedObject entries order/length mutated: %+v", obj.Entries)
	}

	// Verify planReadmeEdit handles multiple rev: lines and shrinking version lengths via readmeRevAnyRe.
	multiReadme := "  rev: v0.10.0\nother: text\n\trev:\tv0.10.0  \n"
	gotReadme, err := planReadmeEdit(multiReadme, SemVer{0, 10, 0}, SemVer{1, 0, 0})
	if err != nil {
		t.Fatalf("planReadmeEdit(multi) failed: %v", err)
	}
	wantReadme := "  rev: v1.0.0\nother: text\n\trev:\tv1.0.0  \n"
	if gotReadme != wantReadme {
		t.Errorf("planReadmeEdit(multi) = %q, want %q", gotReadme, wantReadme)
	}
}

func TestExplicitVersionAndNonIncreasingRejection(t *testing.T) {
	repo := makeFixtureRepo(t, fixtureOpts{
		version:         "0.9.0",
		unreleasedNotes: "### Added\n\n- Go rewrite.\n",
	})

	for _, badVer := range []string{"0.9.0", "0.8.9", "01.0.0", "v1.0.0", ""} {
		var out, errBuf bytes.Buffer
		rc := run([]string{"--repo", repo, "--version", badVer, "--json"}, &out, &errBuf)
		if rc != 1 {
			t.Errorf("expected rc=1 for --version %q, got %d", badVer, rc)
		}
		var payload map[string]any
		if err := json.Unmarshal(out.Bytes(), &payload); err != nil || payload["ok"] != false {
			t.Errorf("expected ok=false JSON error for %q, got %q", badVer, out.String())
		}
	}

	var outOK, errOK bytes.Buffer
	rc := run([]string{"--repo", repo, "--version", "1.0.0", "--date", "2026-12-15", "--json"}, &outOK, &errOK)
	if rc != 0 {
		t.Fatalf("expected rc=0 for --version 1.0.0, got %d (%s)", rc, outOK.String())
	}
	var res BumpResult
	if err := json.Unmarshal(outOK.Bytes(), &res); err != nil || res.NewVersion != "1.0.0" {
		t.Fatalf("unexpected result: %+v (err=%v)", res, err)
	}
}

func TestInvalidDateRejectedBeforeWriting(t *testing.T) {
	repo := makeFixtureRepo(t, fixtureOpts{
		version:         "0.9.0",
		unreleasedNotes: "### Added\n\n- Entry.\n",
	})
	before := readBytes(t, repo, versionGoRel)

	for _, badDate := range []string{"2026-02-30", "2026-13-01", "2026-1-5", "not-a-date", ""} {
		var out, errBuf bytes.Buffer
		rc := run([]string{"--repo", repo, "--bump", "patch", "--date", badDate, "--json"}, &out, &errBuf)
		if rc != 1 {
			t.Errorf("expected rc=1 for bad date %q, got %d", badDate, rc)
		}
		var payload map[string]any
		if err := json.Unmarshal(out.Bytes(), &payload); err != nil || payload["ok"] != false {
			t.Errorf("expected ok=false for bad date %q, got %q", badDate, out.String())
		}
	}

	if !bytes.Equal(readBytes(t, repo, versionGoRel), before) {
		t.Fatal("version.go was modified despite invalid date")
	}
}

func TestEmptyUnreleasedRejectedUnlessAllowEmptyChangelog(t *testing.T) {
	repo := makeFixtureRepo(t, fixtureOpts{version: "0.9.0", unreleasedNotes: ""})
	before := readBytes(t, repo, versionGoRel)

	var out1, err1 bytes.Buffer
	rc1 := run([]string{"--repo", repo, "--bump", "patch", "--date", "2026-12-14", "--json"}, &out1, &err1)
	if rc1 != 1 {
		t.Fatalf("expected rc=1 for empty Unreleased, got %d", rc1)
	}
	if !bytes.Equal(readBytes(t, repo, versionGoRel), before) {
		t.Fatal("version.go modified on empty Unreleased failure")
	}

	var out2, err2 bytes.Buffer
	rc2 := run([]string{"--repo", repo, "--bump", "patch", "--date", "2026-12-14", "--allow-empty-changelog", "--json"}, &out2, &err2)
	if rc2 != 0 {
		t.Fatalf("expected rc=0 with --allow-empty-changelog, got %d (%s)", rc2, out2.String())
	}
	cl := readString(t, repo, changelogRel)
	if !strings.Contains(cl, "## [Unreleased]\n\n## [0.9.1] - 2026-12-14\n\n## [0.9.0] - 2026-12-13") {
		t.Errorf("unexpected CHANGELOG.md:\n%s", cl)
	}
}

func TestDuplicateChangelogVersionRejected(t *testing.T) {
	repo := makeFixtureRepo(t, fixtureOpts{
		version:         "0.9.0",
		unreleasedNotes: "### Added\n\n- Something.\n",
	})
	clPath := filepath.Join(repo, changelogRel)
	if err := os.WriteFile(clPath, []byte(readString(t, repo, changelogRel)+"\n## [0.10.0] - 2026-12-01\n\n- Pre-existing.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := readBytes(t, repo, versionGoRel)

	var out, errBuf bytes.Buffer
	rc := run([]string{"--repo", repo, "--bump", "minor", "--date", "2026-12-14", "--json"}, &out, &errBuf)
	if rc != 1 {
		t.Fatalf("expected rc=1 for duplicate changelog section, got %d", rc)
	}
	if !strings.Contains(out.String(), "0.10.0") {
		t.Errorf("expected error to mention 0.10.0, got %s", out.String())
	}
	if !bytes.Equal(readBytes(t, repo, versionGoRel), before) {
		t.Fatal("version.go modified despite duplicate changelog section")
	}
}

func TestDryRunValidatesWithoutModifyingFiles(t *testing.T) {
	repo := makeFixtureRepo(t, fixtureOpts{
		version:         "0.9.0",
		unreleasedNotes: "### Added\n\n- Dry run test.\n",
	})
	snapshots := make(map[string][]byte, len(AllManagedFiles))
	for _, rel := range AllManagedFiles {
		snapshots[rel] = readBytes(t, repo, rel)
	}

	var out, errBuf bytes.Buffer
	rc := run([]string{"--repo", repo, "--bump", "major", "--date", "2026-12-14", "--dry-run", "--json"}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("dry-run failed: rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	var res BumpResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if !res.OK || !res.DryRun || res.NewVersion != "1.0.0" {
		t.Fatalf("unexpected dry-run result: %+v", res)
	}
	for rel, orig := range snapshots {
		if !bytes.Equal(readBytes(t, repo, rel), orig) {
			t.Errorf("dry-run modified %s", rel)
		}
	}
}

func TestCheckPassesAndDetectsDriftAcrossAllManagedFiles(t *testing.T) {
	repo := makeFixtureRepo(t, fixtureOpts{
		version:                "0.9.0",
		extraMarketplacePlugin: true,
		topLevelMarketplaceVer: true,
	})

	var okOut, okErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--check", "--json"}, &okOut, &okErr); rc != 0 {
		t.Fatalf("expected --check rc=0, got %d (%s)", rc, okOut.String())
	}
	var okPayload map[string]any
	if err := json.Unmarshal(okOut.Bytes(), &okPayload); err != nil || okPayload["ok"] != true || okPayload["version"] != "0.9.0" {
		t.Fatalf("unexpected --check payload: %v (err=%v)", okPayload, err)
	}

	mutations := []struct {
		rel    string
		oldSub string
		newSub string
	}{
		{pluginRel, `"version": "0.9.0"`, `"version": "0.8.9"`},
		{claudePluginRel, `"version": "0.9.0"`, `"version": "0.8.9"`},
		{claudeMarketplaceRel, `"version": "0.9.0"`, `"version": "0.8.9"`},
		{readmeRel, `rev: v0.9.0`, `rev: v0.8.9`},
		{securityRel, "| `0.9.x` | Yes |", "| `0.8.x` | Yes |"},
		{securityRel, "| `< 0.9.0` | No |", "| `< 0.8.0` | No |"},
	}

	for _, m := range mutations {
		target := filepath.Join(repo, filepath.FromSlash(m.rel))
		orig := readBytes(t, repo, m.rel)
		mutated := strings.Replace(string(orig), m.oldSub, m.newSub, 1)
		if err := os.WriteFile(target, []byte(mutated), 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		rc := run([]string{"--repo", repo, "--check", "--json"}, &out, &errBuf)
		if err := os.WriteFile(target, orig, 0o644); err != nil {
			t.Fatal(err)
		}
		if rc != 1 {
			t.Errorf("expected rc=1 for drift in %s (%s -> %s), got %d", m.rel, m.oldSub, m.newSub, rc)
		}
		var driftPayload map[string]any
		if err := json.Unmarshal(out.Bytes(), &driftPayload); err != nil || driftPayload["ok"] != false {
			t.Errorf("expected ok=false for drift in %s, got %q", m.rel, out.String())
		}
		if !strings.Contains(out.String(), m.rel) {
			t.Errorf("expected mismatch output to reference %s, got %s", m.rel, out.String())
		}
	}

	t.Run("RepoSpecialistsCheckPassesAndDetectsDriftAndMalformedFrontmatter", func(t *testing.T) {
		specRepo := makeFixtureRepo(t, fixtureOpts{version: "1.2.0"})
		backendRel := writeFixtureSpecialist(t, specRepo, "backend",
			makeSpecialistSkillContent("backend", `stewardkit_version: "1.2.0"`), false)
		testingRel := writeFixtureSpecialist(t, specRepo, "testing",
			makeSpecialistSkillContent("testing", `stewardkit_version: "1.2.0"`), false)

		// 1. Passing --check --json reports all 9 files (7 static incl. CHANGELOG.md + 2 specialists).
		var passOut, passErr bytes.Buffer
		if rc := run([]string{"--repo", specRepo, "--check", "--json"}, &passOut, &passErr); rc != 0 {
			t.Fatalf("expected --check rc=0 with specialists, got %d (%s)", rc, passOut.String())
		}
		var passPayload struct {
			OK           bool     `json:"ok"`
			Version      string   `json:"version"`
			CheckedFiles []string `json:"checked_files"`
		}
		if err := json.Unmarshal(passOut.Bytes(), &passPayload); err != nil {
			t.Fatalf("unmarshal pass JSON: %v", err)
		}
		wantChecked := append(append([]string(nil), CheckedFiles...), backendRel, testingRel)
		if !passPayload.OK || passPayload.Version != "1.2.0" || !reflect.DeepEqual(passPayload.CheckedFiles, wantChecked) {
			t.Fatalf("unexpected pass payload: %+v (want checked_files=%v)", passPayload, wantChecked)
		}

		// Plain-text summary reports total count (9).
		var txtOut, txtErr bytes.Buffer
		if rc := run([]string{"--repo", specRepo, "--check"}, &txtOut, &txtErr); rc != 0 {
			t.Fatalf("expected plain --check rc=0, got %d (%s)", rc, txtErr.String())
		}
		if !strings.Contains(txtOut.String(), "OK: all 9 managed files match version 1.2.0") {
			t.Errorf("unexpected plain --check output: %q", txtOut.String())
		}

		// 2. Drift, missing field, duplicate field, and malformed frontmatter detected.
		badCases := []struct {
			name    string
			content string
		}{
			{
				name:    "version_drift",
				content: makeSpecialistSkillContent("backend", `stewardkit_version: "1.1.0"`),
			},
			{
				name:    "missing_stewardkit_version",
				content: "---\nname: stewardkit-tailored-backend\ndomain: backend\n---\n\nstewardkit_version: \"1.2.0\"\n",
			},
			{
				name:    "duplicate_stewardkit_version",
				content: "---\nname: stewardkit-tailored-backend\nstewardkit_version: \"1.2.0\"\nstewardkit_version: \"1.2.0\"\n---\n\n# Body\n",
			},
			{
				name:    "unterminated_frontmatter",
				content: "---\nname: stewardkit-tailored-backend\nstewardkit_version: \"1.2.0\"\n# no closing delimiter\n",
			},
			{
				name:    "missing_opening_frontmatter",
				content: "# No frontmatter\nstewardkit_version: \"1.2.0\"\n",
			},
		}

		backendPath := filepath.Join(specRepo, filepath.FromSlash(backendRel))
		origBackend := readBytes(t, specRepo, backendRel)
		for _, tc := range badCases {
			if err := os.WriteFile(backendPath, []byte(tc.content), 0o644); err != nil {
				t.Fatal(err)
			}
			var out, errBuf bytes.Buffer
			rc := run([]string{"--repo", specRepo, "--check", "--json"}, &out, &errBuf)
			if err := os.WriteFile(backendPath, origBackend, 0o644); err != nil {
				t.Fatal(err)
			}
			if rc != 1 {
				t.Errorf("%s: expected rc=1, got %d (out=%s)", tc.name, rc, out.String())
			}
			var payload map[string]any
			if err := json.Unmarshal(out.Bytes(), &payload); err != nil || payload["ok"] != false {
				t.Errorf("%s: expected ok=false JSON, got %q", tc.name, out.String())
			}
			if !strings.Contains(out.String(), backendRel) {
				t.Errorf("%s: expected output to reference %s, got %s", tc.name, backendRel, out.String())
			}
		}

		// 3. Structural errors in .stewardkit/specialists fail closed.
		// Missing SKILL.md under a domain directory.
		emptyDomainDir := filepath.Join(specRepo, ".stewardkit", "specialists", "empty-domain")
		if err := os.MkdirAll(emptyDomainDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, _, err := CheckVersions(specRepo); err == nil {
			t.Errorf("expected CheckVersions to fail when specialist domain is missing SKILL.md")
		}
		if err := os.RemoveAll(emptyDomainDir); err != nil {
			t.Fatal(err)
		}

		// Unexpected non-directory file inside .stewardkit/specialists.
		strayFile := filepath.Join(specRepo, ".stewardkit", "specialists", "stray.txt")
		if err := os.WriteFile(strayFile, []byte("oops"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := CheckVersions(specRepo); err == nil {
			t.Errorf("expected CheckVersions to fail on stray non-directory file in .stewardkit/specialists")
		}
		if err := os.Remove(strayFile); err != nil {
			t.Fatal(err)
		}

		// Invalid domain slug inside .stewardkit/specialists.
		badSlugDir := filepath.Join(specRepo, ".stewardkit", "specialists", "Bad_Slug")
		if err := os.MkdirAll(badSlugDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, _, err := CheckVersions(specRepo); err == nil {
			t.Errorf("expected CheckVersions to fail on invalid specialist domain slug")
		}
		if err := os.RemoveAll(badSlugDir); err != nil {
			t.Fatal(err)
		}
	})
}

func TestExtractNotesReturnsTrimmedBodyAndRejectsMissingOrEmpty(t *testing.T) {
	repo := makeFixtureRepo(t, fixtureOpts{version: "0.9.0"})

	var outMid, errMid bytes.Buffer
	if rc := run([]string{"--repo", repo, "--extract-notes", "0.9.0"}, &outMid, &errMid); rc != 0 {
		t.Fatalf("extract-notes 0.9.0 failed: %s", errMid.String())
	}
	if outMid.String() != "### Added\n\n- Previous release entry.\n" {
		t.Errorf("unexpected mid notes: %q", outMid.String())
	}

	var outEOF, errEOF bytes.Buffer
	if rc := run([]string{"--repo", repo, "--extract-notes", "0.8.0", "--json"}, &outEOF, &errEOF); rc != 0 {
		t.Fatalf("extract-notes 0.8.0 --json failed: %s", errEOF.String())
	}
	var eofPayload map[string]any
	if err := json.Unmarshal(outEOF.Bytes(), &eofPayload); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"ok":      true,
		"version": "0.8.0",
		"notes":   "### Fixed\n\n- Older release entry.",
	}
	if !reflect.DeepEqual(eofPayload, want) {
		t.Errorf("extract-notes JSON = %v, want %v", eofPayload, want)
	}

	// Missing section and invalid SemVer rejected.
	var discardOut, discardErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--extract-notes", "9.9.9"}, &discardOut, &discardErr); rc != 1 {
		t.Errorf("expected rc=1 for missing section, got %d", rc)
	}
	if rc := run([]string{"--repo", repo, "--extract-notes", "01.0.0"}, &discardOut, &discardErr); rc != 1 {
		t.Errorf("expected rc=1 for invalid semver, got %d", rc)
	}

	// Empty released section rejected.
	clPath := filepath.Join(repo, changelogRel)
	updated := strings.Replace(readString(t, repo, changelogRel), "## [0.9.0] - 2026-12-13", "## [0.9.1] - 2026-12-14\n\n## [0.9.0] - 2026-12-13", 1)
	if err := os.WriteFile(clPath, []byte(updated), 0o644); err != nil {
		t.Fatal(err)
	}
	if rc := run([]string{"--repo", repo, "--extract-notes", "0.9.1"}, &discardOut, &discardErr); rc != 1 {
		t.Errorf("expected rc=1 for empty section, got %d", rc)
	}
}

func TestCRLFLineEndingsPreservedAcrossAllFiles(t *testing.T) {
	repo := makeFixtureRepo(t, fixtureOpts{
		version:         "0.9.0",
		unreleasedNotes: "### Added\n\n- Windows CRLF check.\n",
		crlf:            true,
	})
	var out, errBuf bytes.Buffer
	if rc := run([]string{"--repo", repo, "--bump", "minor", "--date", "2026-12-14"}, &out, &errBuf); rc != 0 {
		t.Fatalf("CRLF bump failed: %s", errBuf.String())
	}
	for _, rel := range AllManagedFiles {
		raw := readBytes(t, repo, rel)
		if !bytes.Contains(raw, []byte("\r\n")) {
			t.Errorf("%s lost CRLF line endings", rel)
		}
		if bytes.Contains(bytes.ReplaceAll(raw, []byte("\r\n"), nil), []byte("\n")) {
			t.Errorf("%s contains bare LF", rel)
		}
	}
	if !bytes.Contains(readBytes(t, repo, changelogRel), []byte("## [0.10.0] - 2026-12-14\r\n")) {
		t.Error("CHANGELOG.md new heading missing CRLF")
	}

	t.Run("SpecialistSkillCRLFPreserved", func(t *testing.T) {
		specRepo := makeFixtureRepo(t, fixtureOpts{
			version:         "0.9.0",
			unreleasedNotes: "### Added\n\n- Windows CRLF specialist check.\n",
			crlf:            true,
		})
		specRel := writeFixtureSpecialist(t, specRepo, "backend",
			makeSpecialistSkillContent("backend", `stewardkit_version: "0.9.0"`), true)

		var outSpec, errSpec bytes.Buffer
		if rc := run([]string{"--repo", specRepo, "--bump", "minor", "--date", "2026-12-14"}, &outSpec, &errSpec); rc != 0 {
			t.Fatalf("CRLF bump with specialist failed: %s", errSpec.String())
		}
		raw := readBytes(t, specRepo, specRel)
		if !bytes.Contains(raw, []byte("\r\nstewardkit_version: \"0.10.0\"\r\n")) {
			t.Errorf("%s did not preserve CRLF around updated stewardkit_version:\n%q", specRel, string(raw))
		}
		if bytes.Contains(bytes.ReplaceAll(raw, []byte("\r\n"), nil), []byte("\n")) {
			t.Errorf("%s contains bare LF after CRLF bump", specRel)
		}
		if !bytes.Contains(raw, []byte("stewardkit_version: \"1.2.3\"\r\n")) {
			t.Errorf("%s body prose altered or lost CRLF", specRel)
		}
	})
}

func TestAtomicPrevalidationAndRollbackOnMidWriteFailure(t *testing.T) {
	// Case A: malformed JSON leaves all files untouched.
	repoA := makeFixtureRepo(t, fixtureOpts{
		version:         "0.9.0",
		unreleasedNotes: "### Added\n\n- Test.\n",
	})
	if err := os.WriteFile(filepath.Join(repoA, claudePluginRel), []byte("{broken json"), 0o644); err != nil {
		t.Fatal(err)
	}
	beforeA := readBytes(t, repoA, versionGoRel)
	var outA, errA bytes.Buffer
	if rc := run([]string{"--repo", repoA, "--bump", "patch", "--date", "2026-12-14", "--json"}, &outA, &errA); rc != 1 {
		t.Fatalf("expected rc=1 for malformed JSON, got %d", rc)
	}
	if !bytes.Equal(readBytes(t, repoA, versionGoRel), beforeA) {
		t.Fatal("version.go modified despite malformed JSON prevalidation failure")
	}

	// Case B: mid-loop write error rolls back previously written files.
	repoB := makeFixtureRepo(t, fixtureOpts{
		version:         "0.9.0",
		unreleasedNotes: "### Added\n\n- Test rollback.\n",
	})
	snapshots := make(map[string][]byte, len(AllManagedFiles))
	for _, rel := range AllManagedFiles {
		snapshots[rel] = readBytes(t, repoB, rel)
	}

	origFn := atomicWriteInRootFn
	calls := 0
	atomicWriteInRootFn = func(root, rel string, data []byte, perm os.FileMode) error {
		calls++
		if calls == 3 {
			return errors.New("simulated disk full on 3rd file")
		}
		return fsutil.WriteFileAtomicInRoot(root, rel, data, perm)
	}
	t.Cleanup(func() { atomicWriteInRootFn = origFn })

	_, err := BumpVersion(repoB, BumpOptions{BumpPart: "minor", ReleaseDate: "2026-12-14"})
	if err == nil || !strings.Contains(err.Error(), "simulated disk full") {
		t.Fatalf("expected simulated disk full error, got %v", err)
	}
	atomicWriteInRootFn = origFn
	for rel, orig := range snapshots {
		if !bytes.Equal(readBytes(t, repoB, rel), orig) {
			t.Errorf("%s was not rolled back after mid-write failure", rel)
		}
	}

	t.Run("MidWriteFailureOnSpecialistRollsBackAllEarlierFiles", func(t *testing.T) {
		repoC := makeFixtureRepo(t, fixtureOpts{
			version:         "0.9.0",
			unreleasedNotes: "### Added\n\n- Specialist rollback test.\n",
		})
		backendRel := writeFixtureSpecialist(t, repoC, "backend",
			makeSpecialistSkillContent("backend", `stewardkit_version: "0.9.0"`), false)
		testingRel := writeFixtureSpecialist(t, repoC, "testing",
			makeSpecialistSkillContent("testing", `stewardkit_version: "0.9.0"`), false)

		allPaths := append(append([]string(nil), AllManagedFiles...), backendRel, testingRel)
		snaps := make(map[string][]byte, len(allPaths))
		for _, rel := range allPaths {
			snaps[rel] = readBytes(t, repoC, rel)
		}

		prevFn := atomicWriteInRootFn
		atomicWriteInRootFn = func(root, rel string, data []byte, perm os.FileMode) error {
			if rel == testingRel {
				return errors.New("simulated disk full on specialist skill")
			}
			return fsutil.WriteFileAtomicInRoot(root, rel, data, perm)
		}
		t.Cleanup(func() { atomicWriteInRootFn = prevFn })

		_, bumpErr := BumpVersion(repoC, BumpOptions{BumpPart: "minor", ReleaseDate: "2026-12-14"})
		atomicWriteInRootFn = prevFn
		if bumpErr == nil || !strings.Contains(bumpErr.Error(), "simulated disk full on specialist skill") {
			t.Fatalf("expected simulated disk full error on specialist, got %v", bumpErr)
		}
		for rel, orig := range snaps {
			if !bytes.Equal(readBytes(t, repoC, rel), orig) {
				t.Errorf("%s was not rolled back after specialist mid-write failure", rel)
			}
		}
	})
}

func TestChangelogPreservesLeadingIndentationAndRejectsWhitespaceOnly(t *testing.T) {
	indentedNotes := "    stewardkit doctor --json\n    stewardkit check-tests\n\n- Regular follow-up bullet.\n"
	repo := makeFixtureRepo(t, fixtureOpts{
		version:         "0.9.0",
		unreleasedNotes: indentedNotes,
	})
	clPath := filepath.Join(repo, changelogRel)
	clWithBlankSpaces := strings.Replace(readString(t, repo, changelogRel), "## [Unreleased]\n\n", "## [Unreleased]\n   \n\n", 1)
	if err := os.WriteFile(clPath, []byte(clWithBlankSpaces), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if rc := run([]string{"--repo", repo, "--bump", "patch", "--date", "2026-12-14"}, &out, &errBuf); rc != 0 {
		t.Fatalf("bump failed: %s", errBuf.String())
	}

	wantBody := "    stewardkit doctor --json\n    stewardkit check-tests\n\n- Regular follow-up bullet."
	gotNotes, err := ExtractReleaseNotes(repo, "0.9.1")
	if err != nil {
		t.Fatal(err)
	}
	if gotNotes != wantBody {
		t.Errorf("extracted notes = %q, want %q", gotNotes, wantBody)
	}

	// Whitespace-only Unreleased rejected unless --allow-empty-changelog is set.
	repoWS := makeFixtureRepo(t, fixtureOpts{version: "0.9.0", unreleasedNotes: "   \n\t\n   \n"})
	var wsOut, wsErr bytes.Buffer
	if rc := run([]string{"--repo", repoWS, "--bump", "patch", "--date", "2026-12-14", "--json"}, &wsOut, &wsErr); rc != 1 {
		t.Fatalf("expected rc=1 for whitespace-only Unreleased, got %d", rc)
	}
}

func TestBumpOnlyFlagsAndMutuallyExclusiveModesRejected(t *testing.T) {
	repo := makeFixtureRepo(t, fixtureOpts{version: "0.9.0"})

	// Mutually exclusive mode pairs rejected.
	mutPairs := [][]string{
		{"--bump", "patch", "--version", "0.9.1"},
		{"--manifest-hash", "--list-managed-files"},
		{"--check", "--verify-only-managed-dirty"},
		{"--manifest-hash", "--verify-manifest-hash", strings.Repeat("a", 64)},
	}
	for _, pair := range mutPairs {
		var outMut, errMut bytes.Buffer
		args := append([]string{"--repo", repo}, pair...)
		args = append(args, "--json")
		if rc := run(args, &outMut, &errMut); rc != 1 {
			t.Fatalf("expected rc=1 for %v, got %d", pair, rc)
		}
		if !strings.Contains(outMut.String(), "mutually exclusive") {
			t.Errorf("expected mutually exclusive message for %v, got %s", pair, outMut.String())
		}
	}

	// No mode flag rejected.
	var outNone, errNone bytes.Buffer
	if rc := run([]string{"--repo", repo, "--json"}, &outNone, &errNone); rc != 1 {
		t.Fatalf("expected rc=1 for no mode flag, got %d", rc)
	}

	// Bump-only flags rejected with all non-bump modes.
	modes := []struct {
		label string
		args  []string
	}{
		{"--check", []string{"--check"}},
		{"--extract-notes", []string{"--extract-notes", "0.9.0"}},
		{"--manifest-hash", []string{"--manifest-hash"}},
		{"--verify-manifest-hash", []string{"--verify-manifest-hash", strings.Repeat("a", 64)}},
		{"--verify-only-managed-dirty", []string{"--verify-only-managed-dirty"}},
		{"--list-managed-files", []string{"--list-managed-files"}},
	}
	bumpOnly := []struct {
		flag string
		args []string
	}{
		{"--date", []string{"--date", "2026-12-14"}},
		{"--allow-empty-changelog", []string{"--allow-empty-changelog"}},
		{"--dry-run", []string{"--dry-run"}},
	}
	for _, m := range modes {
		for _, bo := range bumpOnly {
			var outText, errText bytes.Buffer
			args := append([]string{"--repo", repo}, m.args...)
			args = append(args, bo.args...)
			if rc := run(args, &outText, &errText); rc != 1 {
				t.Errorf("expected rc=1 for %s + %s, got %d", m.label, bo.flag, rc)
			}
			if !strings.Contains(errText.String(), bo.flag) || !strings.Contains(errText.String(), m.label) {
				t.Errorf("expected stderr to mention %s and %s, got %q", bo.flag, m.label, errText.String())
			}

			var outJSON, errJSON bytes.Buffer
			jsonArgs := append(append([]string{}, args...), "--json")
			if rc := run(jsonArgs, &outJSON, &errJSON); rc != 1 {
				t.Errorf("expected rc=1 (json) for %s + %s, got %d", m.label, bo.flag, rc)
			}
			var payload map[string]any
			if err := json.Unmarshal(outJSON.Bytes(), &payload); err != nil || payload["ok"] != false {
				t.Errorf("expected ok=false JSON for %s + %s, got %q", m.label, bo.flag, outJSON.String())
			}
		}
	}
}

func TestSymlinkAndContainmentGuardsAcrossAllModes(t *testing.T) {
	// Path traversal / absolute / drive-relative rejected cross-platform.
	repoBase := makeFixtureRepo(t, fixtureOpts{version: "0.9.0"})
	badPaths := []string{
		"../outside/plugin.json",
		"/etc/passwd",
		"internal/../../outside/plugin.json",
		"C:plugin.json",
		`\plugin.json`,
		"./C:plugin.json",
		"sub/C:/outside",
		"",
	}
	for _, bad := range badPaths {
		if _, err := assertContainedRepoFile(repoBase, bad); err == nil {
			t.Errorf("expected assertContainedRepoFile(%q) to fail", bad)
		}
	}

	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}

	outside := t.TempDir()
	outsidePlugin := filepath.Join(outside, "plugin.json")
	if err := os.WriteFile(outsidePlugin, []byte("{\"name\":\"stewardkit\",\"version\":\"0.9.0\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Symlinked target file rejected by --check and BumpVersion without modifying any file.
	repoLink := makeFixtureRepo(t, fixtureOpts{version: "0.9.0", unreleasedNotes: "### Added\n\n- x.\n"})
	if err := os.Remove(filepath.Join(repoLink, pluginRel)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsidePlugin, filepath.Join(repoLink, pluginRel)); err != nil {
		t.Fatal(err)
	}
	beforeVerGo := readBytes(t, repoLink, versionGoRel)
	if _, _, err := CheckVersions(repoLink); err == nil {
		t.Fatal("expected CheckVersions to reject symlinked plugin.json")
	}
	if _, err := BumpVersion(repoLink, BumpOptions{BumpPart: "patch", ReleaseDate: "2026-12-14"}); err == nil {
		t.Fatal("expected BumpVersion to reject symlinked plugin.json")
	}
	if !bytes.Equal(readBytes(t, repoLink, versionGoRel), beforeVerGo) {
		t.Fatal("version.go modified despite symlinked plugin.json")
	}

	// 2. Symlinked CHANGELOG.md rejected by ExtractReleaseNotes and BumpVersion.
	repoCL := makeFixtureRepo(t, fixtureOpts{version: "0.9.0", unreleasedNotes: "### Added\n\n- x.\n"})
	outsideCL := filepath.Join(outside, "CHANGELOG.md")
	if err := os.WriteFile(outsideCL, readBytes(t, repoCL, changelogRel), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(repoCL, changelogRel)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideCL, filepath.Join(repoCL, changelogRel)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CheckVersions(repoCL); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
		t.Fatalf("expected ErrSymlinkOrJunction from CheckVersions on symlinked CHANGELOG.md, got %v", err)
	}
	if _, err := ExtractReleaseNotes(repoCL, "0.9.0"); err == nil {
		t.Fatal("expected ExtractReleaseNotes to reject symlinked CHANGELOG.md")
	}
	if _, err := BumpVersion(repoCL, BumpOptions{BumpPart: "patch", ReleaseDate: "2026-12-14"}); err == nil {
		t.Fatal("expected BumpVersion to reject symlinked CHANGELOG.md")
	}

	// 3. Symlinked parent directory (.claude-plugin -> outside dir) rejected.
	repoDir := makeFixtureRepo(t, fixtureOpts{version: "0.9.0", unreleasedNotes: "### Added\n\n- x.\n"})
	outsideClaude := filepath.Join(outside, "claude-plugin-dir")
	if err := os.MkdirAll(outsideClaude, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, fn := range []string{"plugin.json", "marketplace.json"} {
		src := filepath.Join(repoDir, ".claude-plugin", fn)
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outsideClaude, fn), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.RemoveAll(filepath.Join(repoDir, ".claude-plugin")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideClaude, filepath.Join(repoDir, ".claude-plugin")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CheckVersions(repoDir); err == nil {
		t.Fatal("expected CheckVersions to reject symlinked .claude-plugin dir")
	}
	if _, err := BumpVersion(repoDir, BumpOptions{BumpPart: "patch", ReleaseDate: "2026-12-14"}); err == nil {
		t.Fatal("expected BumpVersion to reject symlinked .claude-plugin dir")
	}

	// 4. Cyclic symlink --repo returns clean exit 1 JSON error.
	cycDir := t.TempDir()
	cycA := filepath.Join(cycDir, "a")
	cycB := filepath.Join(cycDir, "b")
	if err := os.Symlink(cycB, cycA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(cycA, cycB); err != nil {
		t.Fatal(err)
	}
	var outCyc, errCyc bytes.Buffer
	rcCyc := run([]string{"--repo", cycA, "--check", "--json"}, &outCyc, &errCyc)
	if rcCyc != 1 {
		t.Fatalf("expected rc=1 for cyclic --repo, got %d", rcCyc)
	}
	var cycPayload map[string]any
	if err := json.Unmarshal(outCyc.Bytes(), &cycPayload); err != nil || cycPayload["ok"] != false {
		t.Errorf("expected ok=false JSON for cyclic --repo, got %q", outCyc.String())
	}

	t.Run("SymlinkedSpecialistsDirOrSkillRejectedFailClosed", func(t *testing.T) {
		outsideSpec := filepath.Join(outside, "specialists-outside")
		outsideBackendDir := filepath.Join(outsideSpec, "backend")
		if err := os.MkdirAll(outsideBackendDir, 0o755); err != nil {
			t.Fatal(err)
		}
		outsideSkill := filepath.Join(outsideBackendDir, "SKILL.md")
		if err := os.WriteFile(outsideSkill, []byte(makeSpecialistSkillContent("backend", `stewardkit_version: "0.9.0"`)), 0o644); err != nil {
			t.Fatal(err)
		}

		// Case 1: symlinked .stewardkit/specialists directory.
		repoSpecDirLink := makeFixtureRepo(t, fixtureOpts{version: "0.9.0", unreleasedNotes: "### Added\n\n- x.\n"})
		if err := os.MkdirAll(filepath.Join(repoSpecDirLink, ".stewardkit"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideSpec, filepath.Join(repoSpecDirLink, ".stewardkit", "specialists")); err != nil {
			t.Fatal(err)
		}
		beforeDirLink := readBytes(t, repoSpecDirLink, versionGoRel)
		if _, _, err := CheckVersions(repoSpecDirLink); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("expected ErrSymlinkOrJunction from CheckVersions on symlinked specialists dir, got %v", err)
		}
		if _, err := BumpVersion(repoSpecDirLink, BumpOptions{BumpPart: "patch", ReleaseDate: "2026-12-14"}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("expected ErrSymlinkOrJunction from BumpVersion on symlinked specialists dir, got %v", err)
		}
		if !bytes.Equal(readBytes(t, repoSpecDirLink, versionGoRel), beforeDirLink) {
			t.Fatal("version.go modified despite symlinked .stewardkit/specialists dir")
		}

		// Case 2: symlinked domain directory .stewardkit/specialists/backend.
		repoDomainLink := makeFixtureRepo(t, fixtureOpts{version: "0.9.0", unreleasedNotes: "### Added\n\n- x.\n"})
		if err := os.MkdirAll(filepath.Join(repoDomainLink, ".stewardkit", "specialists"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideBackendDir, filepath.Join(repoDomainLink, ".stewardkit", "specialists", "backend")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := CheckVersions(repoDomainLink); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("expected ErrSymlinkOrJunction from CheckVersions on symlinked domain dir, got %v", err)
		}
		if _, err := BumpVersion(repoDomainLink, BumpOptions{BumpPart: "patch", ReleaseDate: "2026-12-14"}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("expected ErrSymlinkOrJunction from BumpVersion on symlinked domain dir, got %v", err)
		}

		// Case 3: symlinked SKILL.md inside .stewardkit/specialists/backend/SKILL.md.
		repoSkillLink := makeFixtureRepo(t, fixtureOpts{version: "0.9.0", unreleasedNotes: "### Added\n\n- x.\n"})
		if err := os.MkdirAll(filepath.Join(repoSkillLink, ".stewardkit", "specialists", "backend"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideSkill, filepath.Join(repoSkillLink, ".stewardkit", "specialists", "backend", "SKILL.md")); err != nil {
			t.Fatal(err)
		}
		beforeSkillLink := readBytes(t, repoSkillLink, versionGoRel)
		if _, _, err := CheckVersions(repoSkillLink); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("expected ErrSymlinkOrJunction from CheckVersions on symlinked SKILL.md, got %v", err)
		}
		if _, err := BumpVersion(repoSkillLink, BumpOptions{BumpPart: "patch", ReleaseDate: "2026-12-14"}); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("expected ErrSymlinkOrJunction from BumpVersion on symlinked SKILL.md, got %v", err)
		}
		if !bytes.Equal(readBytes(t, repoSkillLink, versionGoRel), beforeSkillLink) {
			t.Fatal("version.go modified despite symlinked specialist SKILL.md")
		}
	})
}

func initGitFixtureRepo(t *testing.T, repo string) {
	t.Helper()
	ctx := context.Background()
	cmds := [][]string{
		{"init"},
		{"config", "user.name", "Test User"},
		{"config", "user.email", "test@example.com"},
		{"config", "commit.gpgsign", "false"},
		{"add", "-A"},
		{"commit", "-m", "initial fixture"},
	}
	for _, args := range cmds {
		res, err := gitutil.RunGit(ctx, repo, args...)
		if err != nil {
			t.Fatalf("git %v failed: %v (stderr=%s)", args, err, res.Stderr)
		}
	}
}

func TestManifestHashMatchesBumpResultAndVerifyManifestHash(t *testing.T) {
	repo := makeFixtureRepo(t, fixtureOpts{
		version:         "1.2.0",
		unreleasedNotes: "### Added\n\n- Manifest hash parity test.\n",
	})
	backendRel := writeFixtureSpecialist(t, repo, "backend",
		makeSpecialistSkillContent("backend", `stewardkit_version: "1.2.0"`), false)
	secRel := writeFixtureSpecialist(t, repo, "security-audit",
		makeSpecialistSkillContent("security-audit", `stewardkit_version: "1.2.0"`), false)

	// Pre-bump --manifest-hash succeeds in both JSON and text modes.
	var preJSONOut, preJSONErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--manifest-hash", "--json"}, &preJSONOut, &preJSONErr); rc != 0 {
		t.Fatalf("pre-bump --manifest-hash --json failed: rc=%d out=%s err=%s", rc, preJSONOut.String(), preJSONErr.String())
	}
	var prePayload struct {
		OK                 bool     `json:"ok"`
		BumpManifestSHA256 string   `json:"bump_manifest_sha256"`
		ManagedFiles       []string `json:"managed_files"`
	}
	if err := json.Unmarshal(preJSONOut.Bytes(), &prePayload); err != nil {
		t.Fatalf("unmarshal pre-bump manifest-hash JSON: %v", err)
	}
	if !prePayload.OK || !sha256HexRe.MatchString(prePayload.BumpManifestSHA256) {
		t.Fatalf("unexpected pre-bump payload: %+v", prePayload)
	}
	wantManaged := append(append([]string(nil), AllManagedFiles...), backendRel, secRel)
	sort.Strings(wantManaged)
	if !reflect.DeepEqual(prePayload.ManagedFiles, wantManaged) {
		t.Fatalf("managed_files = %v, want %v", prePayload.ManagedFiles, wantManaged)
	}

	var preTxtOut, preTxtErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--manifest-hash"}, &preTxtOut, &preTxtErr); rc != 0 {
		t.Fatalf("pre-bump --manifest-hash text failed: rc=%d err=%s", rc, preTxtErr.String())
	}
	if strings.TrimSpace(preTxtOut.String()) != prePayload.BumpManifestSHA256 {
		t.Fatalf("text --manifest-hash = %q, want %q", preTxtOut.String(), prePayload.BumpManifestSHA256)
	}

	// Bump patch (leaving SECURITY.md unmodified) and assert --manifest-hash == BumpResult.BumpManifestSHA256.
	var bumpOut, bumpErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--bump", "patch", "--date", "2026-12-20", "--json"}, &bumpOut, &bumpErr); rc != 0 {
		t.Fatalf("bump failed: rc=%d out=%s err=%s", rc, bumpOut.String(), bumpErr.String())
	}
	var bumpRes BumpResult
	if err := json.Unmarshal(bumpOut.Bytes(), &bumpRes); err != nil {
		t.Fatalf("unmarshal bump result: %v", err)
	}

	var postOut, postErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--manifest-hash"}, &postOut, &postErr); rc != 0 {
		t.Fatalf("post-bump --manifest-hash failed: rc=%d err=%s", rc, postErr.String())
	}
	postDigest := strings.TrimSpace(postOut.String())
	if postDigest != bumpRes.BumpManifestSHA256 {
		t.Fatalf("post-bump --manifest-hash (%s) != BumpResult.BumpManifestSHA256 (%s)", postDigest, bumpRes.BumpManifestSHA256)
	}
	if postDigest == prePayload.BumpManifestSHA256 {
		t.Fatalf("manifest hash did not change after bump (%s)", postDigest)
	}

	// --verify-manifest-hash matches exact digest (text & JSON).
	var verTxtOut, verTxtErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--verify-manifest-hash", postDigest}, &verTxtOut, &verTxtErr); rc != 0 {
		t.Fatalf("expected --verify-manifest-hash match rc=0, got %d (err=%s)", rc, verTxtErr.String())
	}
	if !strings.Contains(verTxtOut.String(), postDigest) {
		t.Errorf("expected verify text output to contain digest %s, got %q", postDigest, verTxtOut.String())
	}

	var verJSONOut, verJSONErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--verify-manifest-hash", postDigest, "--json"}, &verJSONOut, &verJSONErr); rc != 0 {
		t.Fatalf("expected --verify-manifest-hash --json match rc=0, got %d (out=%s)", rc, verJSONOut.String())
	}
	var verPayload struct {
		OK                 bool     `json:"ok"`
		BumpManifestSHA256 string   `json:"bump_manifest_sha256"`
		ManagedFiles       []string `json:"managed_files"`
	}
	if err := json.Unmarshal(verJSONOut.Bytes(), &verPayload); err != nil || !verPayload.OK || verPayload.BumpManifestSHA256 != postDigest {
		t.Fatalf("unexpected verify JSON payload: %+v (err=%v)", verPayload, err)
	}

	// --verify-manifest-hash fails closed on mismatching valid 64-hex digest.
	wrongDigest := prePayload.BumpManifestSHA256
	var misJSONOut, misJSONErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--verify-manifest-hash", wrongDigest, "--json"}, &misJSONOut, &misJSONErr); rc != 1 {
		t.Fatalf("expected rc=1 on manifest hash mismatch, got %d", rc)
	}
	var misPayload map[string]any
	if err := json.Unmarshal(misJSONOut.Bytes(), &misPayload); err != nil || misPayload["ok"] != false {
		t.Fatalf("expected ok=false on mismatch, got %q", misJSONOut.String())
	}
	if !strings.Contains(misJSONOut.String(), "mismatch") {
		t.Errorf("expected mismatch message, got %s", misJSONOut.String())
	}

	var misTxtOut, misTxtErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--verify-manifest-hash", wrongDigest}, &misTxtOut, &misTxtErr); rc != 1 {
		t.Fatalf("expected text rc=1 on mismatch, got %d", rc)
	}
	if !strings.Contains(misTxtErr.String(), "mismatch") {
		t.Errorf("expected stderr mismatch message, got %q", misTxtErr.String())
	}

	// Invalid hex formats rejected fail-closed.
	badDigests := []string{
		"",
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.Repeat("A", 64),
		strings.Repeat("g", 64),
		postDigest + "\n",
		" " + postDigest,
	}
	for _, bad := range badDigests {
		var out, errBuf bytes.Buffer
		if rc := run([]string{"--repo", repo, "--verify-manifest-hash", bad, "--json"}, &out, &errBuf); rc != 1 {
			t.Errorf("expected rc=1 for invalid digest %q, got %d", bad, rc)
		}
		var p map[string]any
		if err := json.Unmarshal(out.Bytes(), &p); err != nil || p["ok"] != false {
			t.Errorf("expected ok=false for invalid digest %q, got %q", bad, out.String())
		}
	}

	// Tampering with a managed file causes verification to fail.
	tamperPath := filepath.Join(repo, filepath.FromSlash(backendRel))
	origBackend := readBytes(t, repo, backendRel)
	if err := os.WriteFile(tamperPath, append(append([]byte(nil), origBackend...), []byte("\n<!-- tampered -->\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	var tampOut, tampErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--verify-manifest-hash", postDigest, "--json"}, &tampOut, &tampErr); rc != 1 {
		t.Fatalf("expected rc=1 after tampering with %s, got %d", backendRel, rc)
	}
	if err := os.WriteFile(tamperPath, origBackend, 0o644); err != nil {
		t.Fatal(err)
	}

	// Symlink rejection for --manifest-hash and --verify-manifest-hash.
	if runtime.GOOS != "windows" {
		outside := filepath.Join(t.TempDir(), "plugin.json")
		if err := os.WriteFile(outside, readBytes(t, repo, pluginRel), 0o644); err != nil {
			t.Fatal(err)
		}
		pluginPath := filepath.Join(repo, pluginRel)
		if err := os.Remove(pluginPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, pluginPath); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ComputeCurrentManifestSHA256(repo); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("expected ErrSymlinkOrJunction from ComputeCurrentManifestSHA256 on symlinked plugin.json, got %v", err)
		}
		var symOut, symErr bytes.Buffer
		if rc := run([]string{"--repo", repo, "--verify-manifest-hash", postDigest, "--json"}, &symOut, &symErr); rc != 1 {
			t.Fatalf("expected rc=1 from --verify-manifest-hash on symlinked plugin.json, got %d", rc)
		}
	}
}

func TestVerifyOnlyManagedDirtyAndPorcelainParsing(t *testing.T) {
	t.Run("ParseGitStatusPorcelainV1Z", func(t *testing.T) {
		gotEmpty, err := parseGitStatusPorcelainV1Z("")
		if err != nil || gotEmpty == nil || len(gotEmpty) != 0 {
			t.Fatalf("empty status = (%#v, %v), want non-nil empty slice", gotEmpty, err)
		}

		// Standard modified, untracked, spaces in filename, rename (dest + orig), copy (dest + orig).
		raw := "M  plugin.json\x00?? my file.txt\x00R  README.md\x00old-source.txt\x00C  copy.txt\x00CHANGELOG.md\x00"
		got, err := parseGitStatusPorcelainV1Z(raw)
		if err != nil {
			t.Fatalf("parseGitStatusPorcelainV1Z valid failed: %v", err)
		}
		want := []string{"CHANGELOG.md", "README.md", "copy.txt", "my file.txt", "old-source.txt", "plugin.json"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("parsed paths = %v, want %v", got, want)
		}

		badInputs := []string{
			"M  plugin.json",      // missing trailing NUL
			"M \x00",              // empty path / short entry
			"M_Xplugin.json\x00",  // missing space separator at index 2
			"R  dest.txt\x00",     // rename missing orig path
			"C  dest.txt\x00\x00", // copy with empty orig path
			"RM dest.txt\x00",     // rename+mod missing orig path
		}
		for _, bad := range badInputs {
			if _, err := parseGitStatusPorcelainV1Z(bad); err == nil {
				t.Errorf("expected parseGitStatusPorcelainV1Z(%q) to fail", bad)
			}
		}
	})

	repo := makeFixtureRepo(t, fixtureOpts{
		version:         "1.2.0",
		unreleasedNotes: "### Added\n\n- Dirty verification test.\n",
	})
	backendRel := writeFixtureSpecialist(t, repo, "backend",
		makeSpecialistSkillContent("backend", `stewardkit_version: "1.2.0"`), false)
	// Also commit an extra tracked non-managed file for rename/modification checks.
	extraTracked := filepath.Join(repo, "notes.txt")
	if err := os.WriteFile(extraTracked, []byte("tracked non-managed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	initGitFixtureRepo(t, repo)

	// 1. Clean repo passes with non-nil empty dirty_files array in JSON.
	var cleanJSONOut, cleanJSONErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--verify-only-managed-dirty", "--json"}, &cleanJSONOut, &cleanJSONErr); rc != 0 {
		t.Fatalf("clean --verify-only-managed-dirty --json failed: rc=%d out=%s err=%s", rc, cleanJSONOut.String(), cleanJSONErr.String())
	}
	if strings.Contains(cleanJSONOut.String(), `"dirty_files": null`) {
		t.Fatalf("dirty_files must serialize as [], not null: %s", cleanJSONOut.String())
	}
	var cleanPayload struct {
		OK           bool     `json:"ok"`
		DirtyFiles   []string `json:"dirty_files"`
		ManagedFiles []string `json:"managed_files"`
	}
	if err := json.Unmarshal(cleanJSONOut.Bytes(), &cleanPayload); err != nil {
		t.Fatalf("unmarshal clean JSON: %v", err)
	}
	if !cleanPayload.OK || len(cleanPayload.DirtyFiles) != 0 || len(cleanPayload.ManagedFiles) != len(AllManagedFiles)+1 {
		t.Fatalf("unexpected clean payload: %+v", cleanPayload)
	}

	var cleanTxtOut, cleanTxtErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--verify-only-managed-dirty"}, &cleanTxtOut, &cleanTxtErr); rc != 0 {
		t.Fatalf("clean --verify-only-managed-dirty text failed: rc=%d err=%s", rc, cleanTxtErr.String())
	}
	if !strings.HasPrefix(cleanTxtOut.String(), "OK:") {
		t.Errorf("expected concise OK text, got %q", cleanTxtOut.String())
	}

	// 2. Only managed files dirty (after a real --bump patch) passes.
	var bumpOut, bumpErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--bump", "patch", "--date", "2026-12-20"}, &bumpOut, &bumpErr); rc != 0 {
		t.Fatalf("bump failed: rc=%d err=%s", rc, bumpErr.String())
	}
	var dirtyOKOut, dirtyOKErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--verify-only-managed-dirty", "--json"}, &dirtyOKOut, &dirtyOKErr); rc != 0 {
		t.Fatalf("expected rc=0 with only managed files dirty, got %d (out=%s err=%s)", rc, dirtyOKOut.String(), dirtyOKErr.String())
	}
	var dirtyOKPayload struct {
		OK         bool     `json:"ok"`
		DirtyFiles []string `json:"dirty_files"`
	}
	if err := json.Unmarshal(dirtyOKOut.Bytes(), &dirtyOKPayload); err != nil || !dirtyOKPayload.OK {
		t.Fatalf("unexpected managed-dirty payload: %s (err=%v)", dirtyOKOut.String(), err)
	}
	foundBackendDirty := false
	for _, f := range dirtyOKPayload.DirtyFiles {
		if f == backendRel {
			foundBackendDirty = true
		}
	}
	if !foundBackendDirty {
		t.Errorf("expected %s in dirty_files, got %v", backendRel, dirtyOKPayload.DirtyFiles)
	}

	// 3. Unexpected untracked file fails closed.
	untrackedPath := filepath.Join(repo, "unexpected-untracked.txt")
	if err := os.WriteFile(untrackedPath, []byte("stray\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var untrackOut, untrackErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--verify-only-managed-dirty", "--json"}, &untrackOut, &untrackErr); rc != 1 {
		t.Fatalf("expected rc=1 on unexpected untracked file, got %d (out=%s)", rc, untrackOut.String())
	}
	if !strings.Contains(untrackOut.String(), "unexpected-untracked.txt") {
		t.Errorf("expected error to mention unexpected-untracked.txt, got %s", untrackOut.String())
	}
	if err := os.Remove(untrackedPath); err != nil {
		t.Fatal(err)
	}

	// 4. Unexpected modified tracked file fails closed.
	if err := os.WriteFile(extraTracked, []byte("modified non-managed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var modOut, modErr bytes.Buffer
	if rc := run([]string{"--repo", repo, "--verify-only-managed-dirty"}, &modOut, &modErr); rc != 1 {
		t.Fatalf("expected rc=1 on modified non-managed file, got %d", rc)
	}
	if !strings.Contains(modErr.String(), "notes.txt") {
		t.Errorf("expected stderr to mention notes.txt, got %q", modErr.String())
	}
	if err := os.WriteFile(extraTracked, []byte("tracked non-managed\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 5. Renamed out-of-scope file onto a managed file (`git mv -f notes.txt README.md`) fails closed
	// because both destination and original paths from porcelain R entry are checked.
	ctx := context.Background()
	renameRepo := makeFixtureRepo(t, fixtureOpts{version: "1.2.0"})
	srcFile := filepath.Join(renameRepo, "out-of-scope.txt")
	if err := os.WriteFile(srcFile, readBytes(t, renameRepo, readmeRel), 0o644); err != nil {
		t.Fatal(err)
	}
	initGitFixtureRepo(t, renameRepo)
	if res, err := gitutil.RunGit(ctx, renameRepo, "mv", "-f", "out-of-scope.txt", readmeRel); err != nil {
		t.Fatalf("git mv failed: %v (stderr=%s)", err, res.Stderr)
	}
	var renOut, renErr bytes.Buffer
	if rc := run([]string{"--repo", renameRepo, "--verify-only-managed-dirty", "--json"}, &renOut, &renErr); rc != 1 {
		t.Fatalf("expected rc=1 on rename from out-of-scope.txt -> README.md, got %d (out=%s)", rc, renOut.String())
	}
	if !strings.Contains(renOut.String(), "out-of-scope.txt") {
		t.Errorf("expected rename rejection to reference out-of-scope.txt, got %s", renOut.String())
	}

	// 6. Non-git directory fails closed.
	nonGitRepo := makeFixtureRepo(t, fixtureOpts{version: "1.2.0"})
	var nonGitOut, nonGitErr bytes.Buffer
	if rc := run([]string{"--repo", nonGitRepo, "--verify-only-managed-dirty", "--json"}, &nonGitOut, &nonGitErr); rc != 1 {
		t.Fatalf("expected rc=1 on non-git repo, got %d (out=%s)", rc, nonGitOut.String())
	}

	// 7. Symlinked managed file fails closed even in a git repo.
	if runtime.GOOS != "windows" {
		symRepo := makeFixtureRepo(t, fixtureOpts{version: "1.2.0"})
		initGitFixtureRepo(t, symRepo)
		outside := filepath.Join(t.TempDir(), "plugin.json")
		if err := os.WriteFile(outside, readBytes(t, symRepo, pluginRel), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(symRepo, pluginRel)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(symRepo, pluginRel)); err != nil {
			t.Fatal(err)
		}
		var symOut, symErr bytes.Buffer
		if rc := run([]string{"--repo", symRepo, "--verify-only-managed-dirty", "--json"}, &symOut, &symErr); rc != 1 {
			t.Fatalf("expected rc=1 on symlinked managed file, got %d (out=%s)", rc, symOut.String())
		}
	}
}

func TestListManagedFilesSortedAndSymlinkChecked(t *testing.T) {
	// Without specialists: exact 7 sorted static managed files.
	repoNoSpec := makeFixtureRepo(t, fixtureOpts{version: "1.2.0"})
	wantBase := append([]string(nil), AllManagedFiles...)
	sort.Strings(wantBase)

	var txtOut, txtErr bytes.Buffer
	if rc := run([]string{"--repo", repoNoSpec, "--list-managed-files"}, &txtOut, &txtErr); rc != 0 {
		t.Fatalf("--list-managed-files text failed: rc=%d err=%s", rc, txtErr.String())
	}
	gotLines := strings.Split(strings.TrimSpace(txtOut.String()), "\n")
	if !reflect.DeepEqual(gotLines, wantBase) {
		t.Fatalf("--list-managed-files text = %v, want %v", gotLines, wantBase)
	}

	// With specialists added in unsorted order: deterministic sorted output in JSON and text.
	repoSpec := makeFixtureRepo(t, fixtureOpts{version: "1.2.0"})
	rTesting := writeFixtureSpecialist(t, repoSpec, "testing", makeSpecialistSkillContent("testing", `stewardkit_version: "1.2.0"`), false)
	rBackend := writeFixtureSpecialist(t, repoSpec, "backend", makeSpecialistSkillContent("backend", `stewardkit_version: "1.2.0"`), false)
	rSec := writeFixtureSpecialist(t, repoSpec, "security-audit", makeSpecialistSkillContent("security-audit", `stewardkit_version: "1.2.0"`), false)
	wantWithSpec := append(append([]string(nil), AllManagedFiles...), rTesting, rBackend, rSec)
	sort.Strings(wantWithSpec)

	var jsonOut, jsonErr bytes.Buffer
	if rc := run([]string{"--repo", repoSpec, "--list-managed-files", "--json"}, &jsonOut, &jsonErr); rc != 0 {
		t.Fatalf("--list-managed-files --json failed: rc=%d out=%s err=%s", rc, jsonOut.String(), jsonErr.String())
	}
	var payload struct {
		OK           bool     `json:"ok"`
		ManagedFiles []string `json:"managed_files"`
	}
	if err := json.Unmarshal(jsonOut.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal list-managed-files JSON: %v", err)
	}
	if !payload.OK || !reflect.DeepEqual(payload.ManagedFiles, wantWithSpec) {
		t.Fatalf("managed_files = %v, want %v", payload.ManagedFiles, wantWithSpec)
	}

	// Missing managed file fails closed.
	if err := os.Remove(filepath.Join(repoNoSpec, securityRel)); err != nil {
		t.Fatal(err)
	}
	var missOut, missErr bytes.Buffer
	if rc := run([]string{"--repo", repoNoSpec, "--list-managed-files", "--json"}, &missOut, &missErr); rc != 1 {
		t.Fatalf("expected rc=1 when managed file is missing, got %d", rc)
	}

	// Symlinked specialist rejected fail-closed.
	if runtime.GOOS != "windows" {
		outside := filepath.Join(t.TempDir(), "SKILL.md")
		if err := os.WriteFile(outside, []byte(makeSpecialistSkillContent("backend", `stewardkit_version: "1.2.0"`)), 0o644); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(repoSpec, filepath.FromSlash(rBackend))
		if err := os.Remove(target); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, target); err != nil {
			t.Fatal(err)
		}
		if _, err := ListManagedFiles(repoSpec); !errors.Is(err, fsutil.ErrSymlinkOrJunction) {
			t.Fatalf("expected ErrSymlinkOrJunction from ListManagedFiles, got %v", err)
		}
	}
}

func TestCheckValidatesChangelogKeepAChangelogInvariants(t *testing.T) {
	baseRepo := makeFixtureRepo(t, fixtureOpts{version: "0.9.0"})

	// Verify CHANGELOG.md is included in checked_files on valid repo.
	var okOut, okErr bytes.Buffer
	if rc := run([]string{"--repo", baseRepo, "--check", "--json"}, &okOut, &okErr); rc != 0 {
		t.Fatalf("expected valid --check rc=0, got %d (out=%s)", rc, okOut.String())
	}
	var okPayload struct {
		OK           bool     `json:"ok"`
		CheckedFiles []string `json:"checked_files"`
	}
	if err := json.Unmarshal(okOut.Bytes(), &okPayload); err != nil {
		t.Fatalf("unmarshal valid --check JSON: %v", err)
	}
	hasCL := false
	for _, f := range okPayload.CheckedFiles {
		if f == changelogRel {
			hasCL = true
		}
	}
	if !hasCL {
		t.Fatalf("expected %s in checked_files, got %v", changelogRel, okPayload.CheckedFiles)
	}

	cases := []struct {
		name      string
		changelog string
		wantSub   string
	}{
		{
			name: "missing_unreleased",
			changelog: `# Changelog

## [0.9.0] - 2026-12-13

- Entry.
`,
			wantSub: "expected exactly 1 `## [Unreleased]` heading, found 0",
		},
		{
			name: "duplicate_unreleased",
			changelog: `# Changelog

## [Unreleased]

## [Unreleased]

## [0.9.0] - 2026-12-13

- Entry.
`,
			wantSub: "expected exactly 1 `## [Unreleased]` heading, found 2",
		},
		{
			name: "heading_before_unreleased",
			changelog: `# Changelog

## [0.9.0] - 2026-12-13

- Entry.

## [Unreleased]
`,
			wantSub: "unexpected heading",
		},
		{
			name: "malformed_missing_date",
			changelog: `# Changelog

## [Unreleased]

## [0.9.0]

- Entry.
`,
			wantSub: "malformed release heading",
		},
		{
			name: "malformed_trailing_text",
			changelog: `# Changelog

## [Unreleased]

## [0.9.0] - 2026-12-13 extra

- Entry.
`,
			wantSub: "malformed release heading",
		},
		{
			name: "non_semver_v_prefix",
			changelog: `# Changelog

## [Unreleased]

## [v0.9.0] - 2026-12-13

- Entry.
`,
			wantSub: "invalid SemVer",
		},
		{
			name: "non_semver_leading_zero",
			changelog: `# Changelog

## [Unreleased]

## [00.9.0] - 2026-12-13

- Entry.
`,
			wantSub: "invalid SemVer",
		},
		{
			name: "invalid_calendar_date_feb30",
			changelog: `# Changelog

## [Unreleased]

## [0.9.0] - 2026-02-30

- Entry.
`,
			wantSub: "invalid date",
		},
		{
			name: "invalid_calendar_date_month13",
			changelog: `# Changelog

## [Unreleased]

## [0.9.0] - 2026-13-01

- Entry.
`,
			wantSub: "invalid date",
		},
		{
			name: "non_descending_order",
			changelog: `# Changelog

## [Unreleased]

## [0.9.0] - 2026-12-13

- Latest.

## [0.8.0] - 2026-12-12

- Older.

## [0.8.5] - 2026-12-11

- Out of order.
`,
			wantSub: "not strictly descending",
		},
		{
			name: "duplicate_release_version",
			changelog: `# Changelog

## [Unreleased]

## [0.9.0] - 2026-12-13

- First.

## [0.8.0] - 2026-12-12

- Mid.

## [0.8.0] - 2026-12-11

- Dup.
`,
			wantSub: "duplicate release version [0.8.0]",
		},
		{
			name: "no_release_sections",
			changelog: `# Changelog

## [Unreleased]

- Only unreleased.
`,
			wantSub: "expected at least 1 release section",
		},
		{
			name: "latest_mismatches_version_go",
			changelog: `# Changelog

## [Unreleased]

## [0.8.0] - 2026-12-12

- Stale latest.
`,
			wantSub: "latest release section is [0.8.0], expected [0.9.0]",
		},
	}

	clPath := filepath.Join(baseRepo, changelogRel)
	origCL := readBytes(t, baseRepo, changelogRel)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(clPath, []byte(tc.changelog), 0o644); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = os.WriteFile(clPath, origCL, 0o644)
			})
			var out, errBuf bytes.Buffer
			rc := run([]string{"--repo", baseRepo, "--check", "--json"}, &out, &errBuf)
			if rc != 1 {
				t.Fatalf("expected rc=1, got %d (out=%s err=%s)", rc, out.String(), errBuf.String())
			}
			var payload map[string]any
			if err := json.Unmarshal(out.Bytes(), &payload); err != nil || payload["ok"] != false {
				t.Fatalf("expected ok=false JSON, got %q", out.String())
			}
			if !strings.Contains(out.String(), changelogRel) || !strings.Contains(out.String(), tc.wantSub) {
				t.Errorf("expected output to reference %s and %q, got %s", changelogRel, tc.wantSub, out.String())
			}
		})
	}
}
