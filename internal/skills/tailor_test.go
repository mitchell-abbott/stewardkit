package skills

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
)

func makeTailoredSkillDoc(
	name, domain, ver, stackHash, rulesHash, generatedAt string,
) string {
	var b strings.Builder
	b.WriteString("---\n")
	b.WriteString("name: " + name + "\n")
	b.WriteString("description: \"Repo-tailored specialist for " + domain + "\"\n")
	b.WriteString("tailored: true\n")
	b.WriteString("domain: " + domain + "\n")
	b.WriteString("stewardkit_version: \"" + ver + "\"\n")
	b.WriteString("stack_manifest_hash: \"" + stackHash + "\"\n")
	b.WriteString("rules_hash: \"" + rulesHash + "\"\n")
	b.WriteString("generated_at: \"" + generatedAt + "\"\n")
	b.WriteString("---\n\n")
	for _, heading := range RequiredTailoredSections {
		b.WriteString("## " + heading + "\n\n")
		b.WriteString("Concrete repo-grounded guidance for " + domain + ".\n\n")
	}
	return b.String()
}

func makeProjectConfig(storage, repoDir string, ttlDays int) *config.Config {
	cfg := &config.Config{
		SchemaVersion:     config.CurrentSchemaVersion,
		Profile:           "strict",
		OrchestrationMode: "subagents",
		Harnesses:         []string{"claude", "codex"},
		Git:               config.DefaultGitConfig(),
		Hygiene:           config.DefaultHygieneConfig(),
		Bar:               config.DefaultBarConfig(),
		Docs:              config.DefaultDocsConfig(),
		Tests:             config.DefaultTestsConfig(),
		Specialists:       config.DefaultSpecialistsConfig(),
		Mode:              config.ModeProject,
	}
	if storage != "" {
		cfg.Specialists.Storage = storage
	}
	if repoDir != "" {
		cfg.Specialists.RepoDir = repoDir
	}
	cfg.Specialists.TTLDays = ttlDays
	cfg.Tests.Command = []string{"go", "test", "-race", "./..."}
	return cfg
}

func makeGlobalConfig(ttlDays int) *config.Config {
	cfg := &config.Config{
		SchemaVersion:     config.CurrentSchemaVersion,
		Profile:           "standard",
		OrchestrationMode: "auto",
		Harnesses:         []string{"claude"},
		Git:               config.DefaultGitConfig(),
		Hygiene:           config.DefaultHygieneConfig(),
		Bar:               config.DefaultGlobalBarConfig(),
		Docs:              config.DefaultDocsConfig(),
		Tests:             config.DefaultTestsConfig(),
		Specialists:       config.DefaultSpecialistsConfig(),
		Mode:              config.ModeGlobal,
	}
	cfg.Specialists.TTLDays = ttlDays
	return cfg
}

func TestRepoCacheIDDeterminismAndCrossOSNormalization(t *testing.T) {
	tmp := t.TempDir()
	repoDir := filepath.Join(tmp, "MyRepo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}

	id1, err := RepoCacheID(repoDir)
	if err != nil {
		t.Fatalf("RepoCacheID failed: %v", err)
	}
	id2, err := RepoCacheID(repoDir)
	if err != nil {
		t.Fatalf("RepoCacheID second call failed: %v", err)
	}
	if id1 != id2 {
		t.Fatalf("RepoCacheID not deterministic: %q != %q", id1, id2)
	}
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(id1) {
		t.Fatalf("expected 16 lowercase hex chars, got %q", id1)
	}

	// Cross-OS canonicalization: windows/darwin fold case & normalize slashes, linux preserves case.
	winA := canonicalRepoRootKey(`C:\Users\Alice\Repo`, "windows")
	winB := canonicalRepoRootKey(`c:/users/alice/repo`, "windows")
	if winA != winB {
		t.Fatalf("expected windows case/separator normalization to match: %q vs %q", winA, winB)
	}
	macA := canonicalRepoRootKey(`/Users/Alice/MyRepo`, "darwin")
	macB := canonicalRepoRootKey(`/users/alice/myrepo`, "darwin")
	if macA != macB {
		t.Fatalf("expected darwin case normalization to match: %q vs %q", macA, macB)
	}
	linA := canonicalRepoRootKey(`/home/Alice/MyRepo`, "linux")
	linB := canonicalRepoRootKey(`/home/alice/myrepo`, "linux")
	if linA == linB {
		t.Fatalf("expected linux path normalization to preserve case: %q == %q", linA, linB)
	}

	// Reject empty and NUL paths.
	if _, err := RepoCacheID("   "); err == nil {
		t.Fatal("expected error for whitespace-only repoRoot")
	}
	if _, err := RepoCacheID("foo\x00bar"); err == nil {
		t.Fatal("expected error for NUL byte in repoRoot")
	}

	// Reject symlink loop.
	if runtime.GOOS != "windows" {
		loopA := filepath.Join(tmp, "loop-a")
		loopB := filepath.Join(tmp, "loop-b")
		if err := os.Symlink(loopB, loopA); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(loopA, loopB); err != nil {
			t.Fatal(err)
		}
		if _, err := RepoCacheID(loopA); err == nil {
			t.Fatal("expected error on symlink loop")
		}
	}
}

func TestInspectRepoContextManifestsFingerprintsAndRender(t *testing.T) {
	// Empty repo produces "none" hashes cleanly.
	emptyRepo := t.TempDir()
	emptyPkt, err := InspectRepoContext(context.Background(), emptyRepo, makeGlobalConfig(30), TailorContextOptions{
		StewardKitVersion: "1.1.0",
	})
	if err != nil {
		t.Fatalf("InspectRepoContext(empty) failed: %v", err)
	}
	if emptyPkt.Fingerprint.StackManifestHash != "none" || emptyPkt.Fingerprint.RulesHash != "none" {
		t.Fatalf("expected 'none' hashes on empty repo, got %+v", emptyPkt.Fingerprint)
	}

	// Multi-ecosystem repo with manifests, rules, config, and intent doc.
	repo := t.TempDir()
	mustWrite := func(rel, body string) {
		t.Helper()
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("go.mod", "module example.com/app\n\ngo 1.24.0\n\nrequire (\n\tgithub.com/spf13/cobra v1.9.1\n\tgithub.com/indirect/dep v0.1.0 // indirect\n)\n")
	mustWrite("package.json", `{"name":"web","engines":{"node":">=20"},"dependencies":{"react":"^19.0.0"},"devDependencies":{"typescript":"^5.8.0"},"scripts":{"test":"vitest run","build":"vite build"}}`)
	mustWrite("pyproject.toml", "[project]\nname = \"svc\"\nrequires-python = \">=3.12\"\ndependencies = [\"fastapi>=0.115\"]\n[tool.pytest.ini_options]\naddopts = \"-q\"\n")
	mustWrite("Cargo.toml", "[package]\nname = \"core\"\nedition = \"2024\"\nrust-version = \"1.85\"\n[dependencies]\ntokio = \"1\"\n")
	mustWrite("App.csproj", `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net9.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="Serilog" Version="4.0.0" /></ItemGroup></Project>`)
	mustWrite("Game.uproject", `{"EngineAssociation":"5.5","Plugins":[{"Name":"EnhancedInput","Enabled":true}]}`)
	mustWrite("Makefile", "test:\n\tgo test ./...\nbuild:\n\tgo build ./...\n")
	mustWrite("Dockerfile", "FROM golang:1.24-alpine AS build\nFROM scratch\n")
	mustWrite("AGENTS.md", "# Repo Rules\nAlways fail closed on containment.\n<!-- stewardkit:start -->\nmanaged block\n<!-- stewardkit:end -->\n")
	mustWrite(".stewardkit.toml", "[stewardkit]\nschema_version = 1\nprofile = \"strict\"\n")
	mustWrite("docs/intent.md", "# Owner Intent\nSingle static binary with zero runtime dependencies.\n")

	cfg := makeProjectConfig("cache", ".stewardkit/specialists", 30)
	pkt1, err := InspectRepoContext(context.Background(), repo, cfg, TailorContextOptions{
		StewardKitVersion: "1.1.0",
	})
	if err != nil {
		t.Fatalf("InspectRepoContext failed: %v", err)
	}
	if pkt1.Fingerprint.StewardKitVersion != "1.1.0" {
		t.Fatalf("unexpected version %q", pkt1.Fingerprint.StewardKitVersion)
	}
	hex64 := regexp.MustCompile(`^[0-9a-f]{64}$`)
	if !hex64.MatchString(pkt1.Fingerprint.StackManifestHash) {
		t.Fatalf("expected 64-hex stack hash, got %q", pkt1.Fingerprint.StackManifestHash)
	}
	if !hex64.MatchString(pkt1.Fingerprint.RulesHash) {
		t.Fatalf("expected 64-hex rules hash, got %q", pkt1.Fingerprint.RulesHash)
	}

	for _, wantLang := range []string{"Go", "TypeScript", "Python", "Rust", "C#", "C++"} {
		if !slices.Contains(pkt1.Languages, wantLang) {
			t.Errorf("expected language %q in %v", wantLang, pkt1.Languages)
		}
	}
	if !strings.Contains(pkt1.Policy.RulesExcerpt, "Always fail closed") || strings.Contains(pkt1.Policy.RulesExcerpt, "managed block") {
		t.Errorf("expected custom AGENTS.md rules without managed block, got %q", pkt1.Policy.RulesExcerpt)
	}
	if !strings.Contains(pkt1.Policy.IntentExcerpt, "Single static binary") {
		t.Errorf("expected intent excerpt, got %q", pkt1.Policy.IntentExcerpt)
	}

	// Fingerprint must change when a manifest changes (and rules hash stays stable).
	mustWrite("go.mod", "module example.com/app\n\ngo 1.24.1\n\nrequire (\n\tgithub.com/spf13/cobra v1.9.1\n)\n")
	pkt2, err := InspectRepoContext(context.Background(), repo, cfg, TailorContextOptions{
		StewardKitVersion: "1.1.0",
	})
	if err != nil {
		t.Fatalf("InspectRepoContext second run failed: %v", err)
	}
	if pkt2.Fingerprint.StackManifestHash == pkt1.Fingerprint.StackManifestHash {
		t.Fatal("expected StackManifestHash to change after go.mod edit")
	}
	if pkt2.Fingerprint.RulesHash != pkt1.Fingerprint.RulesHash {
		t.Fatal("expected RulesHash to stay identical when only go.mod changed")
	}

	// Fingerprint must change when AGENTS.md changes (and stack hash stays stable).
	mustWrite("AGENTS.md", "# Repo Rules\nUpdated invariant.\n")
	pkt3, err := InspectRepoContext(context.Background(), repo, cfg, TailorContextOptions{
		StewardKitVersion: "1.1.0",
	})
	if err != nil {
		t.Fatalf("InspectRepoContext third run failed: %v", err)
	}
	if pkt3.Fingerprint.RulesHash == pkt2.Fingerprint.RulesHash {
		t.Fatal("expected RulesHash to change after AGENTS.md edit")
	}
	if pkt3.Fingerprint.StackManifestHash != pkt2.Fingerprint.StackManifestHash {
		t.Fatal("expected StackManifestHash to stay identical when only AGENTS.md changed")
	}

	// Verify compact context and per-task overlay rendering.
	compact := pkt3.RenderCompactRepoContext()
	for _, want := range []string{"Live Repository Context", "go.mod", "package.json", "go test -race ./...", "docs/intent.md"} {
		if !strings.Contains(compact, want) {
			t.Errorf("RenderCompactRepoContext missing %q:\n%s", want, compact)
		}
	}
	overlay := pkt3.RenderPerTaskOverlay("backend", "Harden tailor store", []string{"internal/skills/tailor_store.go", "internal/skills/tailor_store.go"})
	if !strings.Contains(overlay, "Per-Task Focus Overlay") || !strings.Contains(overlay, "Harden tailor store") || !strings.Contains(overlay, "internal/skills/tailor_store.go") {
		t.Errorf("unexpected RenderPerTaskOverlay output:\n%s", overlay)
	}
}

func TestInspectRepoContextContainmentSizeCapAndSecretRedaction(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	outside := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}

	// Secret-bearing manifest & rules must be redacted in extracted output.
	ghTok := "ghp_" + strings.Repeat("A1b2", 10)
	awsKey := "AKIA" + "9X8Y7Z6W5V4U3T2S"
	urlSecret := "SuperSecret" + "Pass999"
	urlCred := "https://deploy:" + urlSecret + "@" + "registry.internal.example/npm"
	pkgJSON := `{"name":"svc","scripts":{"deploy":"curl ` + urlCred + ` -H 'Authorization: ` + ghTok + `'"}}`
	if err := os.WriteFile(filepath.Join(repo, "package.json"), []byte(pkgJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "AGENTS.md"), []byte("Rule note with accidental key "+awsKey+" and "+ghTok+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Oversized manifest (> 128 KiB) must be skipped with warning.
	bigContent := strings.Repeat("a", int(maxManifestReadBytes)+1024)
	if err := os.WriteFile(filepath.Join(repo, "Makefile"), []byte(bigContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// Symlinked manifest and symlinked docs dir must be rejected and never read.
	outsideSecret := "OUTSIDE_CANARY_DO_NOT_READ"
	outsideFile := filepath.Join(outside, "go.mod")
	if err := os.WriteFile(outsideFile, []byte("module "+outsideSecret+"\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outsideDocs := filepath.Join(outside, "docs")
	if err := os.MkdirAll(outsideDocs, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDocs, "intent.md"), []byte(outsideSecret), 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(outsideFile, filepath.Join(repo, "go.mod")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideDocs, filepath.Join(repo, "docs")); err != nil {
			t.Fatal(err)
		}
	}

	cfg := makeProjectConfig("cache", ".stewardkit/specialists", 30)
	pkt, err := InspectRepoContext(context.Background(), repo, cfg, TailorContextOptions{StewardKitVersion: "1.1.0"})
	if err != nil {
		t.Fatalf("InspectRepoContext failed: %v", err)
	}

	compact := pkt.RenderCompactRepoContext()
	overlay := pkt.RenderPerTaskOverlay("backend", "Fix "+ghTok, []string{"main.go"})
	combined := compact + "\n" + overlay + "\n" + strings.Join(pkt.Warnings, "\n")

	for _, secret := range []string{ghTok, awsKey, urlSecret, outsideSecret} {
		if strings.Contains(combined, secret) {
			t.Fatalf("secret or escaped content leaked (%q) in context output:\n%s", secret, combined)
		}
	}

	// Oversized Makefile must have produced a skip warning.
	foundBigWarn := false
	for _, w := range pkt.Warnings {
		if strings.Contains(w, "Makefile") {
			foundBigWarn = true
			break
		}
	}
	if !foundBigWarn {
		t.Fatalf("expected oversized Makefile warning, got %v", pkt.Warnings)
	}
}

func TestValidateDomainSlugBoundariesAndWindowsReserved(t *testing.T) {
	valid := []string{"backend", "code-review", "a", "x1-y2-z3", "  prompt-engineering  ", strings.Repeat("a", 64)}
	for _, tc := range valid {
		got, err := ValidateDomainSlug(tc)
		if err != nil {
			t.Errorf("ValidateDomainSlug(%q) unexpected error: %v", tc, err)
		}
		if got != strings.TrimSpace(tc) {
			t.Errorf("ValidateDomainSlug(%q) = %q, want %q", tc, got, strings.TrimSpace(tc))
		}
	}

	invalid := []string{
		"",
		"   ",
		"Backend",
		"-leading",
		"has space",
		"has_underscore",
		"has.dot",
		"../escape",
		"a/b",
		`a\b`,
		"bad\x00nul",
		"bad\nline",
		strings.Repeat("a", 65),
		"con", "prn", "aux", "nul",
		"com0", "com1", "com9",
		"lpt0", "lpt1", "lpt9",
	}
	for _, tc := range invalid {
		if got, err := ValidateDomainSlug(tc); err == nil {
			t.Errorf("ValidateDomainSlug(%q) succeeded with %q, want error", tc, got)
		}
	}
}

func TestResolveTailorCacheRootAndRepoSpecialistsDir(t *testing.T) {
	tmp := t.TempDir()

	// Explicit overrideCacheDir resolves to <override>/stewardkit/tailored.
	customBase := filepath.Join(tmp, "custom-cache")
	got, err := ResolveTailorCacheRoot(customBase)
	if err != nil {
		t.Fatalf("ResolveTailorCacheRoot(override) failed: %v", err)
	}
	if filepath.Base(got) != "tailored" || filepath.Base(filepath.Dir(got)) != "stewardkit" {
		t.Fatalf("unexpected cache root structure: %s", got)
	}

	// XDG_CACHE_HOME honored when override is empty; relative XDG_CACHE_HOME ignored.
	xdgBase := filepath.Join(tmp, "xdg-cache")
	gotXDG, err := resolveTailorCacheRootWithEnv("", func(k string) string {
		if k == "XDG_CACHE_HOME" {
			return xdgBase
		}
		return ""
	})
	if err != nil {
		t.Fatalf("resolveTailorCacheRootWithEnv(XDG) failed: %v", err)
	}
	if !strings.HasSuffix(filepath.ToSlash(gotXDG), "/xdg-cache/stewardkit/tailored") {
		t.Fatalf("unexpected XDG cache root: %s", gotXDG)
	}

	gotRelFallback, err := resolveTailorCacheRootWithEnv("", func(k string) string {
		if k == "XDG_CACHE_HOME" {
			return "relative/cache/path"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("resolveTailorCacheRootWithEnv(relative XDG) failed: %v", err)
	}
	if strings.Contains(filepath.ToSlash(gotRelFallback), "relative/cache/path") {
		t.Fatalf("relative XDG_CACHE_HOME should be ignored, got %s", gotRelFallback)
	}

	// Symlink leaf and dangling ancestor rejections.
	if runtime.GOOS != "windows" {
		realDir := filepath.Join(tmp, "real-dir")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		linkLeaf := filepath.Join(tmp, "link-leaf")
		if err := os.Symlink(realDir, linkLeaf); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveTailorCacheRoot(linkLeaf); err == nil {
			t.Fatal("expected symlink leaf overrideCacheDir to be rejected")
		}

		dangling := filepath.Join(tmp, "dangling")
		if err := os.Symlink(filepath.Join(tmp, "does-not-exist"), dangling); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveTailorCacheRoot(filepath.Join(dangling, "child")); err == nil {
			t.Fatal("expected dangling symlink ancestor to be rejected")
		}

		// Symlinked <base>/stewardkit/tailored rejected.
		poisonBase := filepath.Join(tmp, "poison-base")
		if err := os.MkdirAll(filepath.Join(poisonBase, "stewardkit"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDir, filepath.Join(poisonBase, "stewardkit", "tailored")); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveTailorCacheRoot(poisonBase); err == nil {
			t.Fatal("expected symlinked stewardkit/tailored to be rejected")
		}
	}

	// ResolveRepoSpecialistsDir: Project Mode happy path, Global Mode fail-closed, traversal & symlink rejection.
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := ResolveRepoSpecialistsDir(repo, makeGlobalConfig(30)); err == nil {
		t.Fatal("expected Global Mode ResolveRepoSpecialistsDir to fail closed")
	}
	if _, err := ResolveRepoSpecialistsDir(repo, nil); err == nil {
		t.Fatal("expected nil config ResolveRepoSpecialistsDir to fail closed")
	}

	projCfg := makeProjectConfig("repo", ".stewardkit/specialists", 30)
	repoDir, err := ResolveRepoSpecialistsDir(repo, projCfg)
	if err != nil {
		t.Fatalf("ResolveRepoSpecialistsDir(Project) failed: %v", err)
	}
	if !strings.HasSuffix(filepath.ToSlash(repoDir), "/.stewardkit/specialists") {
		t.Fatalf("unexpected repo specialists dir: %s", repoDir)
	}

	badTraversal := makeProjectConfig("repo", "../outside", 30)
	if _, err := ResolveRepoSpecialistsDir(repo, badTraversal); err == nil {
		t.Fatal("expected traversal repo_dir to be rejected")
	}
	badGit := makeProjectConfig("repo", ".git/hooks", 30)
	if _, err := ResolveRepoSpecialistsDir(repo, badGit); err == nil {
		t.Fatal("expected .git repo_dir to be rejected")
	}

	if runtime.GOOS != "windows" {
		outside := filepath.Join(tmp, "outside-spec")
		if err := os.MkdirAll(outside, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(repo, ".stewardkit")); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveRepoSpecialistsDir(repo, projCfg); err == nil {
			t.Fatal("expected symlink segment along repo_dir to be rejected")
		}
	}
}

func TestTailoredStoreWriteInspectListAndFreshnessStates(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	cacheBase := filepath.Join(tmp, "cache")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	fixedNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	live := TailorFingerprint{
		StewardKitVersion: "1.1.0",
		StackManifestHash: "aaa111",
		RulesHash:         "bbb222",
	}

	// Global Mode zero-footprint check: refuses repo storage, writes only to external cache.
	globalOpts := TailorStoreOptions{
		RepoRoot:         repo,
		Config:           makeGlobalConfig(30),
		CacheDirOverride: cacheBase,
		Now:              func() time.Time { return fixedNow },
	}
	badGlobalRepo := globalOpts
	badGlobalRepo.StorageOverride = "repo"
	if _, err := WriteTailoredSkill(badGlobalRepo, "backend", "content"); err == nil {
		t.Fatal("expected Global Mode WriteTailoredSkill with StorageOverride=repo to fail closed")
	}

	freshContent := makeTailoredSkillDoc(
		"stewardkit-tailored-backend",
		"backend",
		live.StewardKitVersion,
		live.StackManifestHash,
		live.RulesHash,
		fixedNow.Add(-5*24*time.Hour).Format(time.RFC3339),
	)
	writtenPath, err := WriteTailoredSkill(globalOpts, "backend", freshContent)
	if err != nil {
		t.Fatalf("WriteTailoredSkill(cache) failed: %v", err)
	}
	// Verify repo remains completely untouched in Global Mode.
	repoEntries, err := os.ReadDir(repo)
	if err != nil {
		t.Fatal(err)
	}
	if len(repoEntries) != 0 {
		t.Fatalf("Global Mode polluted repo directory: %v", repoEntries)
	}
	// Verify restrictive permissions on POSIX cache files/dirs.
	if runtime.GOOS != "windows" {
		finfo, err := os.Stat(writtenPath)
		if err != nil {
			t.Fatal(err)
		}
		if finfo.Mode().Perm() != 0o600 {
			t.Fatalf("expected cache file mode 0600, got %o", finfo.Mode().Perm())
		}
		dinfo, err := os.Stat(filepath.Dir(writtenPath))
		if err != nil {
			t.Fatal(err)
		}
		if dinfo.Mode().Perm() != 0o700 {
			t.Fatalf("expected cache dir mode 0700, got %o", dinfo.Mode().Perm())
		}
	}

	// Write stale_version, stale_fingerprint (stack & rules), stale_ttl, and invalid records.
	if _, err := WriteTailoredSkill(globalOpts, "code-review", makeTailoredSkillDoc(
		"stewardkit-tailored-code-review", "code-review", "1.0.0", live.StackManifestHash, live.RulesHash, fixedNow.Format(time.RFC3339),
	)); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteTailoredSkill(globalOpts, "frontend", makeTailoredSkillDoc(
		"stewardkit-tailored-frontend", "frontend", live.StewardKitVersion, "old-stack", live.RulesHash, fixedNow.Format(time.RFC3339),
	)); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteTailoredSkill(globalOpts, "database", makeTailoredSkillDoc(
		"stewardkit-tailored-database", "database", live.StewardKitVersion, live.StackManifestHash, "old-rules", fixedNow.Format(time.RFC3339),
	)); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteTailoredSkill(globalOpts, "testing", makeTailoredSkillDoc(
		"stewardkit-tailored-testing", "testing", live.StewardKitVersion, live.StackManifestHash, live.RulesHash, fixedNow.Add(-(30*24*time.Hour + time.Second)).Format(time.RFC3339),
	)); err != nil {
		t.Fatal(err)
	}
	// Domain mismatch -> invalid.
	if _, err := WriteTailoredSkill(globalOpts, "devops", makeTailoredSkillDoc(
		"stewardkit-tailored-devops", "mobile", live.StewardKitVersion, live.StackManifestHash, live.RulesHash, fixedNow.Format(time.RFC3339),
	)); err != nil {
		t.Fatal(err)
	}
	// Malformed timestamp -> invalid.
	if _, err := WriteTailoredSkill(globalOpts, "mobile", makeTailoredSkillDoc(
		"stewardkit-tailored-mobile", "mobile", live.StewardKitVersion, live.StackManifestHash, live.RulesHash, "not-a-timestamp",
	)); err != nil {
		t.Fatal(err)
	}

	records, err := ListTailoredSkills(globalOpts, live)
	if err != nil {
		t.Fatalf("ListTailoredSkills failed: %v", err)
	}
	byDomain := make(map[string]TailoredSkillRecord, len(records))
	for _, r := range records {
		byDomain[r.Domain] = r
	}
	wantStates := map[string]TailoredFreshness{
		"backend":     FreshnessFresh,
		"code-review": FreshnessStaleVersion,
		"frontend":    FreshnessStaleFingerprint,
		"database":    FreshnessStaleFingerprint,
		"testing":     FreshnessStaleTTL,
		"devops":      FreshnessInvalid,
		"mobile":      FreshnessInvalid,
	}
	for dom, want := range wantStates {
		got, ok := byDomain[dom]
		if !ok {
			t.Fatalf("missing domain %q in ListTailoredSkills", dom)
		}
		if got.Freshness != want {
			t.Errorf("domain %q freshness = %q (reason=%q), want %q", dom, got.Freshness, got.Reason, want)
		}
	}

	// ttl_days == 0 disables TTL expiration even for old skills.
	noTTLOpts := globalOpts
	noTTLOpts.Config = makeGlobalConfig(0)
	recNoTTL, exists, err := InspectTailoredSkillInStore(noTTLOpts, "testing", live)
	if err != nil || !exists {
		t.Fatalf("InspectTailoredSkillInStore(noTTL) err=%v exists=%v", err, exists)
	}
	if recNoTTL.Freshness != FreshnessFresh {
		t.Fatalf("expected ttl_days=0 to treat old skill as fresh, got %q (%s)", recNoTTL.Freshness, recNoTTL.Reason)
	}

	// Project Mode repo store write & inspect.
	projOpts := TailorStoreOptions{
		RepoRoot:         repo,
		Config:           makeProjectConfig("repo", ".stewardkit/specialists", 30),
		CacheDirOverride: cacheBase,
		Now:              func() time.Time { return fixedNow },
	}
	repoPath, err := WriteTailoredSkill(projOpts, "backend", freshContent)
	if err != nil {
		t.Fatalf("WriteTailoredSkill(repo) failed: %v", err)
	}
	if !strings.HasSuffix(filepath.ToSlash(repoPath), "/.stewardkit/specialists/backend/SKILL.md") {
		t.Fatalf("unexpected repo written path: %s", repoPath)
	}
	repoRec, exists, err := InspectTailoredSkillInStore(projOpts, "backend", live)
	if err != nil || !exists || repoRec.Freshness != FreshnessFresh || repoRec.Storage != TailoredStorageRepo {
		t.Fatalf("unexpected repo record: exists=%v err=%v rec=%+v", exists, err, repoRec)
	}

	// Standalone InspectTailoredSkill rejects symlink leaf.
	if runtime.GOOS != "windows" {
		linkSkill := filepath.Join(tmp, "link-skill.md")
		if err := os.Symlink(writtenPath, linkSkill); err != nil {
			t.Fatal(err)
		}
		symRec := InspectTailoredSkill(linkSkill, "backend", live, 30, TailoredStorageCache, globalOpts.Now)
		if symRec.Freshness != FreshnessInvalid {
			t.Fatalf("expected symlink SKILL.md to be invalid, got %+v", symRec)
		}
	}
}

func TestPruneAndClearTailoredCacheSymlinkSafe(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	cacheBase := filepath.Join(tmp, "cache")
	outside := filepath.Join(tmp, "outside-precious")
	for _, d := range []string{repo, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	preciousFile := filepath.Join(outside, "SKILL.md")
	if err := os.WriteFile(preciousFile, []byte("DO NOT DELETE"), 0o644); err != nil {
		t.Fatal(err)
	}

	fixedNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	live := TailorFingerprint{
		StewardKitVersion: "1.1.0",
		StackManifestHash: "aaa111",
		RulesHash:         "bbb222",
	}
	opts := TailorStoreOptions{
		RepoRoot:         repo,
		Config:           makeGlobalConfig(30),
		CacheDirOverride: cacheBase,
		Now:              func() time.Time { return fixedNow },
	}

	if _, err := WriteTailoredSkill(opts, "backend", makeTailoredSkillDoc(
		"stewardkit-tailored-backend", "backend", live.StewardKitVersion, live.StackManifestHash, live.RulesHash, fixedNow.Format(time.RFC3339),
	)); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteTailoredSkill(opts, "frontend", makeTailoredSkillDoc(
		"stewardkit-tailored-frontend", "frontend", "0.9.0", live.StackManifestHash, live.RulesHash, fixedNow.Format(time.RFC3339),
	)); err != nil {
		t.Fatal(err)
	}

	storeDir, _, err := ResolveTailoredStoreDir(opts)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(outside, filepath.Join(storeDir, "symlink-dom")); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(storeDir, "symlink-leaf"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(preciousFile, filepath.Join(storeDir, "symlink-leaf", "SKILL.md")); err != nil {
			t.Fatal(err)
		}
	}

	pruneRes, err := PruneTailoredCache(opts, live)
	if err != nil {
		t.Fatalf("PruneTailoredCache failed: %v", err)
	}
	if !slices.Equal(pruneRes.RemovedDomains, []string{"frontend"}) {
		t.Fatalf("expected RemovedDomains=[frontend], got %v", pruneRes.RemovedDomains)
	}
	if !slices.Equal(pruneRes.KeptDomains, []string{"backend"}) {
		t.Fatalf("expected KeptDomains=[backend], got %v", pruneRes.KeptDomains)
	}
	if _, err := os.Stat(preciousFile); err != nil {
		t.Fatalf("PruneTailoredCache must never touch symlink target outside cache: %v", err)
	}

	clearRes, err := ClearTailoredCache(opts)
	if err != nil {
		t.Fatalf("ClearTailoredCache failed: %v", err)
	}
	if !slices.Equal(clearRes.RemovedDomains, []string{"backend"}) {
		t.Fatalf("expected ClearTailoredCache RemovedDomains=[backend], got %v", clearRes.RemovedDomains)
	}
	if _, err := os.Stat(preciousFile); err != nil {
		t.Fatalf("ClearTailoredCache must never touch symlink target outside cache: %v", err)
	}
}

func TestPromoteTailoredSkillGlobalRepoDryRunForceAndSafety(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	cacheBase := filepath.Join(tmp, "cache")
	homeDir := filepath.Join(tmp, "home")
	for _, d := range []string{repo, homeDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	fixedNow := time.Date(2026, 7, 1, 15, 30, 0, 0, time.UTC)
	live := TailorFingerprint{
		StewardKitVersion: "1.1.0",
		StackManifestHash: "hash-stack",
		RulesHash:         "hash-rules",
	}

	globalStore := TailorStoreOptions{
		RepoRoot:         repo,
		Config:           makeGlobalConfig(30),
		CacheDirOverride: cacheBase,
		Now:              func() time.Time { return fixedNow },
	}
	doc := makeTailoredSkillDoc(
		"stewardkit-tailored-backend",
		"backend",
		live.StewardKitVersion,
		live.StackManifestHash,
		live.RulesHash,
		fixedNow.Add(-time.Hour).Format(time.RFC3339),
	)
	if _, err := WriteTailoredSkill(globalStore, "backend", doc); err != nil {
		t.Fatal(err)
	}

	// 1. Global Mode refuses Target == "repo".
	if _, err := PromoteTailoredSkill(PromoteTailoredOptions{
		Store:  globalStore,
		Domain: "backend",
		Target: "repo",
	}); err == nil {
		t.Fatal("expected PromoteTailoredSkill(target=repo) to fail closed in Global Mode")
	}

	// 2. DryRun to global produces planned actions with zero filesystem mutations.
	dryRes, err := PromoteTailoredSkill(PromoteTailoredOptions{
		Store:     globalStore,
		Domain:    "backend",
		Target:    "global",
		Harnesses: []string{"claude", "antigravity"},
		HomeDir:   homeDir,
		Env:       map[string]string{},
		DryRun:    true,
	})
	if err != nil {
		t.Fatalf("PromoteTailoredSkill(dry-run global) failed: %v", err)
	}
	if len(dryRes.Actions) != 2 {
		t.Fatalf("expected 2 planned global actions, got %+v", dryRes.Actions)
	}
	for _, act := range dryRes.Actions {
		if act.Status != "would_promote" {
			t.Errorf("expected status would_promote, got %q", act.Status)
		}
		if _, statErr := os.Stat(act.TargetPath); !os.IsNotExist(statErr) {
			t.Fatalf("dry-run must not create %s", act.TargetPath)
		}
	}

	// 3. Real promote to global writes stamped frontmatter.
	realRes, err := PromoteTailoredSkill(PromoteTailoredOptions{
		Store:     globalStore,
		Domain:    "backend",
		Target:    "global",
		Harnesses: []string{"claude", "antigravity"},
		HomeDir:   homeDir,
		Env:       map[string]string{},
	})
	if err != nil {
		t.Fatalf("PromoteTailoredSkill(global) failed: %v", err)
	}
	for _, act := range realRes.Actions {
		if act.Status != "promoted" {
			t.Errorf("expected status promoted, got %q", act.Status)
		}
		raw, err := os.ReadFile(act.TargetPath)
		if err != nil {
			t.Fatalf("read promoted skill %s: %v", act.TargetPath, err)
		}
		fm := ParseFrontmatter(string(raw))
		if fm["promoted_at"] != fixedNow.Format(time.RFC3339) {
			t.Errorf("expected promoted_at %q, got %q", fixedNow.Format(time.RFC3339), fm["promoted_at"])
		}
		if !strings.HasPrefix(fm["promoted_from"], "cache:") {
			t.Errorf("expected cache: promoted_from, got %q", fm["promoted_from"])
		}
	}

	// 4. Re-promoting without Force fails closed; with Force overwrites cleanly.
	if _, err := PromoteTailoredSkill(PromoteTailoredOptions{
		Store:     globalStore,
		Domain:    "backend",
		Target:    "global",
		Harnesses: []string{"claude"},
		HomeDir:   homeDir,
		Env:       map[string]string{},
	}); err == nil {
		t.Fatal("expected promote without Force to refuse overwriting existing skill")
	}
	laterNow := fixedNow.Add(2 * time.Hour)
	forceStore := globalStore
	forceStore.Now = func() time.Time { return laterNow }
	forceRes, err := PromoteTailoredSkill(PromoteTailoredOptions{
		Store:     forceStore,
		Domain:    "backend",
		Target:    "global",
		Harnesses: []string{"claude"},
		HomeDir:   homeDir,
		Env:       map[string]string{},
		Force:     true,
	})
	if err != nil {
		t.Fatalf("PromoteTailoredSkill(force global) failed: %v", err)
	}
	if len(forceRes.Actions) != 1 || forceRes.Actions[0].Status != "overwritten" {
		t.Fatalf("expected overwritten action, got %+v", forceRes.Actions)
	}
	rawForce, _ := os.ReadFile(forceRes.Actions[0].TargetPath)
	if fm := ParseFrontmatter(string(rawForce)); fm["promoted_at"] != laterNow.Format(time.RFC3339) {
		t.Fatalf("expected updated promoted_at %q, got %q", laterNow.Format(time.RFC3339), fm["promoted_at"])
	}

	// 5. Project Mode promote to repo (dry-run then real, then refuse overwrite without Force).
	projStore := TailorStoreOptions{
		RepoRoot:         repo,
		Config:           makeProjectConfig("cache", ".stewardkit/specialists", 30),
		CacheDirOverride: cacheBase,
		Now:              func() time.Time { return fixedNow },
	}
	repoDry, err := PromoteTailoredSkill(PromoteTailoredOptions{
		Store:  projStore,
		Domain: "backend",
		Target: "repo",
		DryRun: true,
	})
	if err != nil {
		t.Fatalf("PromoteTailoredSkill(dry-run repo) failed: %v", err)
	}
	if len(repoDry.Actions) != 1 || repoDry.Actions[0].Status != "would_promote" {
		t.Fatalf("unexpected dry-run repo actions: %+v", repoDry.Actions)
	}
	if _, err := os.Stat(repoDry.Actions[0].TargetPath); !os.IsNotExist(err) {
		t.Fatalf("dry-run repo promote must not write %s", repoDry.Actions[0].TargetPath)
	}

	repoReal, err := PromoteTailoredSkill(PromoteTailoredOptions{
		Store:  projStore,
		Domain: "backend",
		Target: "repo",
	})
	if err != nil {
		t.Fatalf("PromoteTailoredSkill(repo) failed: %v", err)
	}
	if len(repoReal.Actions) != 1 || repoReal.Actions[0].Status != "promoted" {
		t.Fatalf("unexpected repo promote actions: %+v", repoReal.Actions)
	}
	repoBytes, err := os.ReadFile(repoReal.Actions[0].TargetPath)
	if err != nil {
		t.Fatalf("read promoted repo skill: %v", err)
	}
	if fm := ParseFrontmatter(string(repoBytes)); fm["promoted_at"] != fixedNow.Format(time.RFC3339) {
		t.Fatalf("expected promoted_at in repo skill, got %+v", fm)
	}
	if _, err := PromoteTailoredSkill(PromoteTailoredOptions{
		Store:  projStore,
		Domain: "backend",
		Target: "repo",
	}); err == nil {
		t.Fatal("expected repo promote without Force to refuse overwrite")
	}

	// 6. Symlink target rejection even with Force=true.
	if runtime.GOOS != "windows" {
		outsideTarget := filepath.Join(tmp, "outside-target.md")
		if err := os.WriteFile(outsideTarget, []byte("original"), 0o644); err != nil {
			t.Fatal(err)
		}
		codexSkillDir := filepath.Join(homeDir, ".agents", "skills", "backend")
		if err := os.MkdirAll(codexSkillDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideTarget, filepath.Join(codexSkillDir, "SKILL.md")); err != nil {
			t.Fatal(err)
		}
		if _, err := PromoteTailoredSkill(PromoteTailoredOptions{
			Store:     globalStore,
			Domain:    "backend",
			Target:    "global",
			Harnesses: []string{"codex"},
			HomeDir:   homeDir,
			Env:       map[string]string{},
			Force:     true,
		}); err == nil {
			t.Fatal("expected promote to refuse symlink destination even with Force=true")
		}
	}
}

func TestDomainBlueprintsAllCanonicalAndCustom(t *testing.T) {
	if len(CanonicalDomains) != 14 {
		t.Fatalf("expected 14 canonical domains, got %d", len(CanonicalDomains))
	}
	if len(RequiredTailoredSections) != 6 {
		t.Fatalf("expected 6 required tailored sections, got %d", len(RequiredTailoredSections))
	}

	roleCount, stackCount := 0, 0
	for _, dom := range CanonicalDomains {
		bp := BlueprintForDomain(dom)
		if bp.Domain != dom {
			t.Errorf("BlueprintForDomain(%q).Domain = %q", dom, bp.Domain)
		}
		if bp.Title == "" || bp.Mission == "" {
			t.Errorf("domain %q missing Title or Mission", dom)
		}
		if len(bp.CoreMethodology) == 0 || len(bp.FailureModes) == 0 || len(bp.SecurityPerfChecks) == 0 || len(bp.VerificationIdioms) == 0 || len(bp.WorkflowGuardrails) == 0 {
			t.Errorf("domain %q has empty blueprint rubric slice", dom)
		}
		switch bp.Kind {
		case DomainKindRole:
			roleCount++
		case DomainKindStack:
			stackCount++
		default:
			t.Errorf("canonical domain %q has unexpected kind %q", dom, bp.Kind)
		}
	}
	if roleCount != 6 || stackCount != 8 {
		t.Fatalf("expected 6 roles and 8 stack domains, got roles=%d stack=%d", roleCount, stackCount)
	}

	// Verify key embedded craft contracts on workflow roles.
	secBP := BlueprintForDomain("security-audit")
	if !strings.Contains(strings.Join(secBP.OutputContract, "\n"), "0 Critical | 0 High | 0 Medium | 0 Low") ||
		!strings.Contains(strings.Join(secBP.CoreMethodology, "\n"), "STRIDE") {
		t.Fatalf("security-audit blueprint missing STRIDE or exact tally contract: %+v", secBP)
	}
	perfBP := BlueprintForDomain("performance-audit")
	if !strings.Contains(strings.Join(perfBP.OutputContract, "\n"), "0 Critical | 0 High | 0 Medium | 0 Low") ||
		!strings.Contains(strings.Join(perfBP.CoreMethodology, "\n"), "8 Performance Audit") {
		t.Fatalf("performance-audit blueprint missing 8 domains or exact tally contract: %+v", perfBP)
	}
	triageBP := BlueprintForDomain("triage")
	if !strings.Contains(triageBP.Mission, "Reality Checker") ||
		!strings.Contains(strings.Join(triageBP.CoreMethodology, "\n"), "Round 2+") {
		t.Fatalf("triage blueprint missing Reality Checker or Round 2+ verification: %+v", triageBP)
	}

	// Mutating returned blueprint must not mutate package-level state.
	mut := BlueprintForDomain("backend")
	mut.CoreMethodology[0] = "MUTATED"
	fresh := BlueprintForDomain("backend")
	if fresh.CoreMethodology[0] == "MUTATED" {
		t.Fatal("BlueprintForDomain must return cloned slices")
	}

	// Custom domain slug fallback never fails.
	custom := BlueprintForDomain("payments-billing")
	if custom.Kind != DomainKindCustom || custom.Domain != "payments-billing" || custom.Title != "Payments Billing Specialist" {
		t.Fatalf("unexpected custom blueprint: %+v", custom)
	}
	if len(custom.CoreMethodology) == 0 || len(custom.WorkflowGuardrails) == 0 {
		t.Fatalf("custom blueprint should provide structured rubric: %+v", custom)
	}
}

func TestRenderTailorBriefContractAndGuardrails(t *testing.T) {
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/svc\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := makeProjectConfig("cache", ".stewardkit/specialists", 30)
	pkt, err := InspectRepoContext(context.Background(), repo, cfg, TailorContextOptions{StewardKitVersion: "1.1.0"})
	if err != nil {
		t.Fatalf("InspectRepoContext failed: %v", err)
	}

	fixedNow := time.Date(2026, 8, 10, 9, 0, 0, 0, time.UTC)
	brief, err := RenderTailorBrief(TailorBriefOptions{
		Domain:       "security-audit",
		Context:      pkt,
		Storage:      TailoredStorageCache,
		TargetPath:   "/tmp/cache/stewardkit/tailored/abc/security-audit/SKILL.md",
		TaskDesc:     "Audit new tailor store",
		ChangedFiles: []string{"internal/skills/tailor_store.go"},
		Now:          func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("RenderTailorBrief failed: %v", err)
	}

	// Extract fenced YAML frontmatter block from brief and verify it parses as FreshnessFresh.
	yamlStart := strings.Index(brief, "```yaml\n")
	if yamlStart < 0 {
		t.Fatalf("brief missing yaml frontmatter fence:\n%s", brief)
	}
	rest := brief[yamlStart+len("```yaml\n"):]
	yamlEnd := strings.Index(rest, "\n```")
	if yamlEnd < 0 {
		t.Fatalf("brief missing closing yaml fence:\n%s", brief)
	}
	yamlBlock := rest[:yamlEnd] + "\n"
	meta, freshness, reason := evaluateTailoredContent(
		yamlBlock,
		"security-audit",
		pkt.Fingerprint,
		30,
		func() time.Time { return fixedNow },
	)
	if freshness != FreshnessFresh {
		t.Fatalf("brief YAML frontmatter did not evaluate as fresh: state=%q reason=%q meta=%+v\nyaml:\n%s", freshness, reason, meta, yamlBlock)
	}

	// Verify all 6 required sections, rubric, overlay, and guardrails appear.
	for _, heading := range RequiredTailoredSections {
		if !strings.Contains(brief, "## "+heading) {
			t.Errorf("brief missing required section %q", heading)
		}
	}
	for _, want := range []string{
		"Anti-Stub Mandate",
		"Stack-Grounding Mandate",
		"Hard-Ban Fidelity",
		"Zero-Footprint Storage Guard",
		"Audit new tailor store",
		"internal/skills/tailor_store.go",
		"0 Critical | 0 High | 0 Medium | 0 Low",
	} {
		if !strings.Contains(brief, want) {
			t.Errorf("brief missing expected content %q", want)
		}
	}

	// Reject invalid domain or nil context.
	if _, err := RenderTailorBrief(TailorBriefOptions{Domain: "../bad", Context: pkt}); err == nil {
		t.Fatal("expected error for invalid domain in RenderTailorBrief")
	}
	if _, err := RenderTailorBrief(TailorBriefOptions{Domain: "backend", Context: nil}); err == nil {
		t.Fatal("expected error for nil Context in RenderTailorBrief")
	}
}
