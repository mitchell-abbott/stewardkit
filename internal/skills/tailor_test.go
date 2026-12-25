package skills

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
)

func makeTailoredSkillDoc(
	name, domain, ver, stackHash, rulesHash, generatedAt string,
) string {
	var b strings.Builder
	b.WriteString("---\n")
	b.WriteString("name: " + name + "\n")
	b.WriteString("description: \"Repo-tailored " + domain + " specialist grounded in Go 1.24, go.mod, and StewardKit workflow invariants\"\n")
	b.WriteString("tailored: true\n")
	b.WriteString("domain: " + domain + "\n")
	b.WriteString("stewardkit_version: \"" + ver + "\"\n")
	b.WriteString("stack_manifest_hash: \"" + stackHash + "\"\n")
	b.WriteString("rules_hash: \"" + rulesHash + "\"\n")
	b.WriteString("generated_at: \"" + generatedAt + "\"\n")
	b.WriteString("---\n\n")
	sectionBodies := map[string][]string{
		"Scope & Stack Context": {
			"- Ground all " + domain + " engineering decisions in Go 1.24 (`go.mod`), `AGENTS.md`, and `docs/intent.md`.",
			"- Verify every change against the repository test command (`go test -race ./...`) and static binary constraints.",
		},
		"Core Invariants & Architecture Rules": {
			"- Enforce fail-closed input validation, narrow package interfaces, and deterministic sorted outputs across all " + domain + " paths.",
			"- Propagate `context.Context` deadlines across subprocesses and I/O boundaries without leaking handles or goroutines.",
		},
		"Domain Failure Modes & Anti-Patterns": {
			"- Avoid silent error swallowing, partial state mutations on failure, or uncontained relative path joins across OS boundaries.",
			"- Pin recurring " + domain + " defects as failure classes so one fix round eliminates every sibling occurrence.",
		},
		"Security & Performance Pitfalls": {
			"- Enforce Go 1.24 `os.Root` containment, symlink/junction rejection, bounded file reads, and linear-time RE2 patterns.",
			"- Redact secrets and URL userinfo credentials before rendering diagnostics or writing cache artifacts.",
		},
		"Testing & Verification Idioms": {
			"- Add deterministic, table-driven regression tests under `tests.roots` covering happy paths, boundaries, and negative security cases.",
			"- Run `go vet ./...`, `go test -race ./...`, and `stewardkit check-tests` to confirm parity without doc-reading tests.",
		},
		"Workflow & Bar Guardrails": {
			"- Honor all StewardKit Hard Bans: never weaken safety guards, never skip independent triage, and never push un-swept edits.",
			"- Route non-Bar polish items to `docs/nits/<category>.md` and never edit `bar.protected_files` without explicit owner approval.",
		},
	}
	for _, heading := range RequiredTailoredSections {
		b.WriteString("## " + heading + "\n\n")
		for _, line := range sectionBodies[heading] {
			b.WriteString(line + "\n")
		}
		b.WriteString("\n")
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
	if runtime.GOOS != "windows" {
		linBS := canonicalRepoRootKey(`/home/alice/foo\bar`, "linux")
		if linBS != `/home/alice/foo\bar` {
			t.Fatalf("expected linux canonicalRepoRootKey to preserve literal POSIX backslash, got %q", linBS)
		}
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
	if emptyPkt.Policy.PushPolicy != config.DefaultGitPushPolicy {
		t.Fatalf("expected default PushPolicy %q on empty repo, got %q", config.DefaultGitPushPolicy, emptyPkt.Policy.PushPolicy)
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
	cfg.Git.PushPolicy = "every-commit"
	pkt1, err := InspectRepoContext(context.Background(), repo, cfg, TailorContextOptions{
		StewardKitVersion: "1.1.0",
	})
	if err != nil {
		t.Fatalf("InspectRepoContext failed: %v", err)
	}
	if pkt1.Policy.PushPolicy != "every-commit" {
		t.Fatalf("expected PushPolicy=every-commit from cfg, got %q", pkt1.Policy.PushPolicy)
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

	t.Run("excluded_mode_fails_closed", func(t *testing.T) {
		exclCfg := makeGlobalConfig(30)
		exclCfg.Mode = config.ModeExcluded
		if _, err := InspectRepoContext(context.Background(), repo, exclCfg, TailorContextOptions{}); err == nil {
			t.Fatal("expected InspectRepoContext to fail closed in Excluded Mode")
		}
	})

	t.Run("yaml_comments_blank_lines_and_inline_section_headers", func(t *testing.T) {
		yRepo := t.TempDir()
		pubspec := "name: app\n\nenvironment: # sdk range\n  # comment inside section\n\n  sdk: '>=3.4.0 <4.0.0'\n\ndependencies: # runtime deps\n  # keep parsing after blank line\n\n  flutter:\n    sdk: flutter\n  http: ^1.2.0\n"
		compose := "services: # app services\n  # top comment\n\n  api: # web tier\n    image: alpine\n\n  worker:\n    image: alpine\n"
		if err := os.WriteFile(filepath.Join(yRepo, "pubspec.yaml"), []byte(pubspec), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(yRepo, "docker-compose.yml"), []byte(compose), 0o644); err != nil {
			t.Fatal(err)
		}
		yPkt, err := InspectRepoContext(context.Background(), yRepo, makeGlobalConfig(30), TailorContextOptions{StewardKitVersion: "1.1.0"})
		if err != nil {
			t.Fatalf("InspectRepoContext failed: %v", err)
		}
		var foundPub, foundComp bool
		for _, m := range yPkt.Manifests {
			switch m.Path {
			case "pubspec.yaml":
				foundPub = true
				if !strings.Contains(m.Runtime, "3.4.0") {
					t.Errorf("expected pubspec sdk runtime after blank/comment lines, got %q", m.Runtime)
				}
				if !slices.Contains(m.KeyDeps, "flutter") || !slices.Contains(m.KeyDeps, "http") {
					t.Errorf("expected pubspec deps [flutter http], got %v", m.KeyDeps)
				}
			case "docker-compose.yml":
				foundComp = true
				if !slices.Contains(m.Scripts, "service:api") || !slices.Contains(m.Scripts, "service:worker") {
					t.Errorf("expected compose services [service:api service:worker], got %v", m.Scripts)
				}
			}
		}
		if !foundPub || !foundComp {
			t.Fatalf("expected both pubspec.yaml and docker-compose.yml manifests, got %+v", yPkt.Manifests)
		}

		// YAML alias bombs must never be expanded in pubspec/Chart/docker-compose manifest parsers.
		aliasBomb := "a: &a [x, x, x]\nb: &b [*a, *a, *a]\nservices: *b\nenvironment: *b\ndependencies: *b\napiVersion: *a\n"
		if s := parsePubspecYAMLSummary("pubspec.yaml", aliasBomb); s.Runtime != "" || len(s.KeyDeps) != 0 {
			t.Errorf("parsePubspecYAMLSummary expanded YAML alias: %+v", s)
		}
		if s := parseChartYAMLSummary("Chart.yaml", aliasBomb); s.Runtime != "" || len(s.KeyDeps) != 0 {
			t.Errorf("parseChartYAMLSummary expanded YAML alias: %+v", s)
		}
		if s := parseDockerComposeSummary("docker-compose.yml", aliasBomb); len(s.Scripts) != 0 {
			t.Errorf("parseDockerComposeSummary expanded YAML alias: %+v", s)
		}
	})

	t.Run("s5_f4_compact_context_and_overlay_wrap_untrusted_values_in_code_spans", func(t *testing.T) {
		crafted := &RepoContextPacket{
			RepoCacheID: "abc1234567890def",
			Languages:   []string{"Go <!-- lang"},
			Ecosystems:  []string{"Go [evil](https://evil.example)"},
			Runtimes:    []string{"go `1.24` <!-- runtime"},
			Manifests: []ManifestSummary{{
				Path:      "package.json",
				Ecosystem: "Node <!-- eco",
				Runtime:   "node >=20 -->",
				KeyDeps:   []string{"dep<!--unclosed", "[evil](https://evil.example)", "pkg`bt"},
				Scripts:   []string{"build<!--comment", "test[link](https://evil.example)"},
			}},
			Policy: RepoPolicyCues{
				Mode:              "project",
				Profile:           "strict",
				OrchestrationMode: "subagents",
				DefaultBranch:     "main",
				PushPolicy:        "every-commit",
				ProtectedFiles:    []string{"docs/intent.md <!-- prot"},
				RuleFiles:         []string{"AGENTS.md [evil](https://evil.example)"},
			},
			Fingerprint: TailorFingerprint{
				StewardKitVersion: "1.1.0",
				StackManifestHash: strings.Repeat("a", 64),
				RulesHash:         strings.Repeat("b", 64),
			},
		}
		compactMD := crafted.RenderCompactRepoContext()
		for _, wantSpan := range []string{
			"`Go <!-- lang`",
			"`every-commit`",
			"`Go [evil](https://evil.example)`",
			"``go `1.24` <!-- runtime``",
			"`docs/intent.md <!-- prot`",
			"`AGENTS.md [evil](https://evil.example)`",
			"`Node <!-- eco`",
			"`dep<!--unclosed`",
			"`[evil](https://evil.example)`",
			"``pkg`bt``",
			"`build<!--comment`",
			"`test[link](https://evil.example)`",
		} {
			if !strings.Contains(compactMD, wantSpan) {
				t.Errorf("RenderCompactRepoContext missing code-span wrapped value %q:\n%s", wantSpan, compactMD)
			}
		}
		overlayMD := crafted.RenderPerTaskOverlay("backend", "Fix <!-- [evil](https://evil.example) `bt` -->", []string{"cmd/main.go"})
		for _, wantSpan := range []string{
			"``Fix <!-- [evil](https://evil.example) `bt` -->``",
			"``go `1.24` <!-- runtime``",
			"`docs/intent.md <!-- prot`",
		} {
			if !strings.Contains(overlayMD, wantSpan) {
				t.Errorf("RenderPerTaskOverlay missing code-span wrapped value %q:\n%s", wantSpan, overlayMD)
			}
		}
	})

	t.Run("LP1_R1_8_manifest_section_scoping", func(t *testing.T) {
		// 1. Zig build.zig.zon: multiline & single-line; extract .zap/.zls only, never .paths or nested fields.
		zigMulti := `.{
    .name = "demo",
    .minimum_zig_version = "0.14.0",
    .dependencies = .{
        .zap = .{
            .url = "https://example.com/zap.tar.gz",
            .nested = .{ .inner = "skip" },
        },
        .zls = .{ .path = "../zls" },
    },
    .paths = .{
        "build.zig",
        .extra = .{},
    },
}`
		zMulti := extractManifestSummary("build.zig.zon", zigMulti)
		if !slices.Equal(zMulti.KeyDeps, []string{"zap", "zls"}) {
			t.Errorf("build.zig.zon multiline KeyDeps = %v, want [zap zls]", zMulti.KeyDeps)
		}
		zigSingle := `.{ .name = "demo", .dependencies = .{ .zap = .{} }, .paths = .{ .skip = .{} } }`
		zSingle := extractManifestSummary("build.zig.zon", zigSingle)
		if !slices.Equal(zSingle.KeyDeps, []string{"zap"}) {
			t.Errorf("build.zig.zon single-line KeyDeps = %v, want [zap]", zSingle.KeyDeps)
		}

		// 2. PowerShell .psd1: single-line & multiline; extract ModuleName/array strings only, never Author/RootModule/GUID/ModuleVersion.
		psd1Single := `@{ Author = 'Alice'; RootModule = 'Demo.psm1'; PowerShellVersion = '7.4'; RequiredModules = @('Pester', @{ ModuleName = 'Az.Accounts'; GUID = '17a2feff-488b-47f9-8729-e2cec094624c'; ModuleVersion = '2.12.0' }); CompanyName = 'Acme' }`
		pSingle := extractManifestSummary("Demo.psd1", psd1Single)
		if !slices.Equal(pSingle.KeyDeps, []string{"Pester", "Az.Accounts"}) {
			t.Errorf("Demo.psd1 single-line KeyDeps = %v, want [Pester Az.Accounts]", pSingle.KeyDeps)
		}
		psd1Scalar := `@{ RequiredModules = 'Pester'; Author = 'Alice' }`
		pScalar := extractManifestSummary("Scalar.psd1", psd1Scalar)
		if !slices.Equal(pScalar.KeyDeps, []string{"Pester"}) {
			t.Errorf("Scalar.psd1 KeyDeps = %v, want [Pester]", pScalar.KeyDeps)
		}

		// 3. Lua .rockspec: single-line & multiline; trailing description = { ... } must never leak into KeyDeps.
		rockSingle := `dependencies = { "lua >= 5.4", "busted >= 2.2" } description = { summary = "A rock", license = "MIT" }`
		rSingle := extractManifestSummary("demo-1.0-1.rockspec", rockSingle)
		if rSingle.Runtime != "lua >= 5.4" || !slices.Equal(rSingle.KeyDeps, []string{"busted"}) {
			t.Errorf("rockspec single-line = (rt=%q, deps=%v), want (lua >= 5.4, [busted])", rSingle.Runtime, rSingle.KeyDeps)
		}
	})

	t.Run("crlf_invariant_fingerprints", func(t *testing.T) {
		writeRepo := func(goMod, agents, intent string) string {
			t.Helper()
			dir := t.TempDir()
			files := map[string]string{
				"go.mod":         goMod,
				"AGENTS.md":      agents,
				"docs/intent.md": intent,
			}
			for rel, body := range files {
				full := filepath.Join(dir, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			return dir
		}

		goModLF := "module example.com/crlf\n\ngo 1.24.0\n\nrequire github.com/spf13/cobra v1.9.1\n"
		agentsLF := "# Repo Rules\n- Always normalize line endings when hashing.\n"
		intentLF := "# Owner Intent\nCross-OS deterministic fingerprints.\n"

		lfRepo := writeRepo(goModLF, agentsLF, intentLF)
		crlfRepo := writeRepo(
			strings.ReplaceAll(goModLF, "\n", "\r\n"),
			strings.ReplaceAll(agentsLF, "\n", "\r\n"),
			strings.ReplaceAll(intentLF, "\n", "\r\n"),
		)
		crRepo := writeRepo(
			strings.ReplaceAll(goModLF, "\n", "\r"),
			strings.ReplaceAll(agentsLF, "\n", "\r"),
			strings.ReplaceAll(intentLF, "\n", "\r"),
		)

		testCfg := makeProjectConfig("repo", ".stewardkit/specialists", 30)
		opts := TailorContextOptions{StewardKitVersion: "1.2.1"}

		lfPkt, err := InspectRepoContext(context.Background(), lfRepo, testCfg, opts)
		if err != nil {
			t.Fatalf("InspectRepoContext(LF) failed: %v", err)
		}
		crlfPkt, err := InspectRepoContext(context.Background(), crlfRepo, testCfg, opts)
		if err != nil {
			t.Fatalf("InspectRepoContext(CRLF) failed: %v", err)
		}
		crPkt, err := InspectRepoContext(context.Background(), crRepo, testCfg, opts)
		if err != nil {
			t.Fatalf("InspectRepoContext(CR) failed: %v", err)
		}

		if lfPkt.Fingerprint.StackManifestHash != crlfPkt.Fingerprint.StackManifestHash {
			t.Errorf("StackManifestHash differed between LF (%s) and CRLF (%s)", lfPkt.Fingerprint.StackManifestHash, crlfPkt.Fingerprint.StackManifestHash)
		}
		if lfPkt.Fingerprint.RulesHash != crlfPkt.Fingerprint.RulesHash {
			t.Errorf("RulesHash differed between LF (%s) and CRLF (%s)", lfPkt.Fingerprint.RulesHash, crlfPkt.Fingerprint.RulesHash)
		}
		if lfPkt.Fingerprint.StackManifestHash != crPkt.Fingerprint.StackManifestHash {
			t.Errorf("StackManifestHash differed between LF (%s) and standalone CR (%s)", lfPkt.Fingerprint.StackManifestHash, crPkt.Fingerprint.StackManifestHash)
		}
		if lfPkt.Fingerprint.RulesHash != crPkt.Fingerprint.RulesHash {
			t.Errorf("RulesHash differed between LF (%s) and standalone CR (%s)", lfPkt.Fingerprint.RulesHash, crPkt.Fingerprint.RulesHash)
		}

		// Actual content edits must still change the corresponding hash.
		if err := os.WriteFile(filepath.Join(crlfRepo, "go.mod"), []byte(strings.ReplaceAll(goModLF+"// edited\n", "\n", "\r\n")), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(crlfRepo, "docs", "intent.md"), []byte(strings.ReplaceAll(intentLF+"Updated.\n", "\n", "\r\n")), 0o644); err != nil {
			t.Fatal(err)
		}
		editedPkt, err := InspectRepoContext(context.Background(), crlfRepo, testCfg, opts)
		if err != nil {
			t.Fatalf("InspectRepoContext(edited CRLF) failed: %v", err)
		}
		if editedPkt.Fingerprint.StackManifestHash == lfPkt.Fingerprint.StackManifestHash {
			t.Error("expected StackManifestHash to change after go.mod content edit")
		}
		if editedPkt.Fingerprint.RulesHash == lfPkt.Fingerprint.RulesHash {
			t.Error("expected RulesHash to change after docs/intent.md content edit")
		}
	})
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

	t.Run("extended_secret_redaction_and_package_json_script_names_only", func(t *testing.T) {
		for _, m := range pkt.Manifests {
			if m.Path == "package.json" {
				if !slices.Equal(m.Scripts, []string{"deploy"}) {
					t.Fatalf("expected package.json script names only [deploy], got %v", m.Scripts)
				}
			}
		}
		bearerVal := "eyJhbGciOi" + "JIUzI1NiJ9Secret"
		basicVal := "YWRtaW46c3" + "VwZXJzZWNyZXQ="
		npmTok := "npm_" + strings.Repeat("Ab12", 6)
		glTok := "glpat-" + strings.Repeat("Xy90", 6)
		gKey := "AIza" + strings.Repeat("K8mN2", 7)
		inlineVal := "prodSecretVal" + "98765"
		shortURL := "git+https://bot:" + "pw12" + "@git.example.internal/repo.git"
		userOnlyURL := "https://tok" + "en123456" + "@registry.example.internal/pkg"

		sample := strings.Join([]string{
			"Authorization: Bearer " + bearerVal,
			"Authorization: Basic " + basicVal,
			"npm=" + npmTok,
			"gl=" + glTok,
			"gcp=" + gKey,
			"API_TOKEN=" + inlineVal,
			"SAFE_TOKEN=${API_TOKEN}",
			"url1=" + shortURL,
			"url2=" + userOnlyURL,
		}, "\n")
		red := redactTailorContextSecrets(sample)
		for _, leaked := range []string{bearerVal, basicVal, npmTok, glTok, gKey, inlineVal, "pw12", "token123456"} {
			if strings.Contains(red, leaked) {
				t.Fatalf("redactTailorContextSecrets leaked %q in:\n%s", leaked, red)
			}
		}
		if !strings.Contains(red, "SAFE_TOKEN=${API_TOKEN}") {
			t.Fatalf("expected placeholder env ref to be preserved, got:\n%s", red)
		}

		// Prose preservation & header-anchored vs standalone Bearer/Basic rules (CODE-R2-1).
		proseCases := []string{
			"Use basic validation.",
			"Implement basic authentication and BASIC ARCHITECTURE.",
			"Follow bearer authentication",
			"Authorization: Bearer placeholder",
		}
		for _, pc := range proseCases {
			if got := redactTailorContextSecrets(pc); got != pc {
				t.Errorf("prose/placeholder unexpectedly redacted: got %q, want %q", got, pc)
			}
		}
		lowerTok := "alllower" + "casetoken"
		authSecretCases := []struct {
			in     string
			secret string
		}{
			{"Authorization: Basic " + basicVal, basicVal},
			{"Authorization: Bearer " + lowerTok, lowerTok},
			{"Basic " + basicVal, basicVal},
			{"Bearer " + bearerVal, bearerVal},
		}
		for _, tc := range authSecretCases {
			got := redactTailorContextSecrets(tc.in)
			if strings.Contains(got, tc.secret) || !strings.Contains(got, "[REDACTED]") {
				t.Errorf("expected secret redacted in %q, got %q", tc.in, got)
			}
		}
	})

	t.Run("bounded_excerpt_lookahead_redacts_boundary_secret", func(t *testing.T) {
		boundaryTok := "npm_" + strings.Repeat("Z9y8", 7)
		pad := strings.Repeat("x", maxPolicyExcerptChars-6)
		raw := pad + " " + boundaryTok + " trailing\n"
		ex := extractBoundedExcerpt(raw, maxPolicyExcerptChars)
		if strings.Contains(ex, "Z9y8") || strings.Contains(ex, "npm_") {
			t.Fatalf("boundary secret leaked through extractBoundedExcerpt:\n%s", ex)
		}

		// Heavy ANSI escape padding before a boundary secret must be stripped prior to
		// byte budgeting so the secret is still redacted (never chopped mid-token).
		ansiPad := strings.Repeat("\x1b[31m", 1500)
		rawANSI := ansiPad + "prefix " + boundaryTok + " suffix\n"
		exANSI := extractBoundedExcerpt(rawANSI, maxPolicyExcerptChars)
		if strings.Contains(exANSI, "Z9y8") || strings.Contains(exANSI, "npm_") {
			t.Fatalf("ANSI-padded secret leaked through extractBoundedExcerpt:\n%s", exANSI)
		}
		if !strings.Contains(exANSI, "[REDACTED]") {
			t.Fatalf("expected [REDACTED] after ANSI-padded boundary secret, got:\n%s", exANSI)
		}

		// Token straddling maxWorkBytes must be dropped cleanly at whitespace boundary
		// rather than truncated mid-token below redaction regex length.
		maxWork := maxPolicyExcerptChars*4 + excerptLookaheadGuardBytes
		rawMidCut := strings.Repeat("a ", (maxWork-8)/2) + boundaryTok + "\n"
		exMidCut := extractBoundedExcerpt(rawMidCut, maxPolicyExcerptChars)
		if strings.Contains(exMidCut, "Z9y8") || strings.Contains(exMidCut, "npm_") {
			t.Fatalf("mid-token cut secret leaked through extractBoundedExcerpt:\n%s", exMidCut)
		}
	})

	t.Run("LP1_R1_4_manifest_redact_before_capture_and_chart_cap", func(t *testing.T) {
		ghpTok := "ghp_" + strings.Repeat("aB3d", 9)
		ghPatTok := "github_pat_" + strings.Repeat("cD5e", 5) + "_" + strings.Repeat("fG7h", 15)

		secretManifests := []struct {
			file    string
			content string
		}{
			{"Chart.yaml", "apiVersion: \"" + ghpTok + "\"\nappVersion: \"" + ghPatTok + "\"\ndependencies:\n  - name: " + ghpTok + "\n"},
			{"pubspec.yaml", "name: demo\nenvironment:\n  sdk: \"" + ghPatTok + "\"\n"},
			{"build.gradle", "sourceCompatibility = \"" + ghpTok + "\"\n"},
			{"DESCRIPTION", "Package: demo\nImports: " + ghpTok + ", testthat\n"},
			{"CMakeLists.txt", "find_package(" + ghpTok + " REQUIRED)\n"},
			{"requirements.txt", ghpTok + "\n" + ghPatTok + "\npytest>=8.0\n"},
		}
		for _, tc := range secretManifests {
			sum := extractManifestSummary(tc.file, tc.content)
			joined := sum.Runtime + " " + strings.Join(sum.KeyDeps, " ") + " " + strings.Join(sum.Scripts, " ")
			for _, secretFrag := range []string{"aB3d", "cD5e", "fG7h"} {
				if strings.Contains(joined, secretFrag) {
					t.Errorf("manifest %s leaked secret payload %q in summary: %+v", tc.file, secretFrag, sum)
				}
			}
			if tc.file == "requirements.txt" && !slices.Equal(sum.KeyDeps, []string{"pytest"}) {
				t.Errorf("requirements.txt KeyDeps = %v, want [pytest]", sum.KeyDeps)
			}
			if tc.file == "DESCRIPTION" && !slices.Equal(sum.KeyDeps, []string{"testthat"}) {
				t.Errorf("DESCRIPTION KeyDeps = %v, want [testthat]", sum.KeyDeps)
			}
		}

		// CR-1: unquoted inline provider tokens in YAML manifests must NOT break yaml.Unmarshal
		// via pre-parse `***REDACTED***` alias corruption, while preserving full extraction + zero leakage.
		unquotedYAMLManifests := []struct {
			file       string
			content    string
			wantRT     string
			wantDep    string
			wantScript string
		}{
			{
				file:    "pubspec.yaml",
				content: "name: demo\napi_token: " + ghpTok + "\nenvironment:\n  sdk: '>=3.5.0 <4.0.0'\ndependencies:\n  http: ^1.2.0\n  leaked: " + ghpTok + "\n",
				wantRT:  "dart >=3.5.0 <4.0.0",
				wantDep: "http",
			},
			{
				file:    "Chart.yaml",
				content: "apiVersion: v2\nappVersion: 1.4.0\ntoken: " + ghpTok + "\ndependencies:\n  - name: " + ghpTok + "\n  - name: redis\n",
				wantRT:  "helm v2, app 1.4.0",
				wantDep: "redis",
			},
			{
				file:       "docker-compose.yml",
				content:    "services:\n  api:\n    environment:\n      GH_TOKEN: " + ghpTok + "\n  worker:\n    image: alpine\n",
				wantScript: "service:worker",
			},
		}
		for _, tc := range unquotedYAMLManifests {
			sum := extractManifestSummary(tc.file, tc.content)
			joined := sum.Runtime + " " + strings.Join(sum.KeyDeps, " ") + " " + strings.Join(sum.Scripts, " ")
			if strings.Contains(joined, "aB3d") || strings.Contains(joined, ghpTok) {
				t.Errorf("unquoted YAML manifest %s leaked secret in summary: %+v", tc.file, sum)
			}
			if tc.wantRT != "" && sum.Runtime != tc.wantRT {
				t.Errorf("unquoted YAML manifest %s Runtime = %q, want %q", tc.file, sum.Runtime, tc.wantRT)
			}
			if tc.wantDep != "" && !slices.Contains(sum.KeyDeps, tc.wantDep) {
				t.Errorf("unquoted YAML manifest %s KeyDeps = %v, want %q", tc.file, sum.KeyDeps, tc.wantDep)
			}
			if tc.wantScript != "" && !slices.Contains(sum.Scripts, tc.wantScript) {
				t.Errorf("unquoted YAML manifest %s Scripts = %v, want %q", tc.file, sum.Scripts, tc.wantScript)
			}
		}

		// Repeated apiVersion/appVersion lines in Chart.yaml must be capped to <= 2 entries.
		var chartBuf strings.Builder
		for i := 0; i < 20; i++ {
			chartBuf.WriteString("apiVersion: v2\nappVersion: \"1.0.0\"\n")
		}
		chartSum := extractManifestSummary("Chart.yaml", chartBuf.String())
		if chartSum.Runtime != "helm v2, app 1.0.0" {
			t.Errorf("Chart.yaml repeated version Runtime = %q, want %q", chartSum.Runtime, "helm v2, app 1.0.0")
		}
	})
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

	t.Run("rejects_steward_managed_skill_names", func(t *testing.T) {
		for _, managed := range append(slices.Clone(installer.ManagedSkillNames), "steward-custom") {
			if got, err := ValidateDomainSlug(managed); err == nil {
				t.Errorf("ValidateDomainSlug(%q) succeeded with %q, want managed-name rejection", managed, got)
			}
		}
	})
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

	// OS-appropriate cache env var honored when override is empty; relative value ignored.
	cacheEnvKey := "XDG_CACHE_HOME"
	if runtime.GOOS == "windows" {
		cacheEnvKey = "LOCALAPPDATA"
	}
	xdgBase := filepath.Join(tmp, "xdg-cache")
	gotXDG, err := resolveTailorCacheRootWithEnv("", func(k string) string {
		if k == cacheEnvKey {
			return xdgBase
		}
		return ""
	})
	if err != nil {
		t.Fatalf("resolveTailorCacheRootWithEnv(%s) failed: %v", cacheEnvKey, err)
	}
	if !strings.HasSuffix(filepath.ToSlash(gotXDG), "/xdg-cache/stewardkit/tailored") {
		t.Fatalf("unexpected %s cache root: %s", cacheEnvKey, gotXDG)
	}

	gotRelFallback, err := resolveTailorCacheRootWithEnv("", func(k string) string {
		if k == cacheEnvKey {
			return "relative/cache/path"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("resolveTailorCacheRootWithEnv(relative %s) failed: %v", cacheEnvKey, err)
	}
	if strings.Contains(filepath.ToSlash(gotRelFallback), "relative/cache/path") {
		t.Fatalf("relative %s should be ignored, got %s", cacheEnvKey, gotRelFallback)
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

	t.Run("rejects_trailing_slash_dot_and_dotdot_symlink_bypasses", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX symlink traversal cases")
		}
		bypassTmp := t.TempDir()
		realTarget := filepath.Join(bypassTmp, "real-target")
		parentDir := filepath.Join(bypassTmp, "parent")
		sameParentChild := filepath.Join(parentDir, "child")
		sameParentSub := filepath.Join(sameParentChild, "sub")
		for _, d := range []string{realTarget, sameParentSub} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		linkLeaf := filepath.Join(bypassTmp, "link-leaf")
		if err := os.Symlink(realTarget, linkLeaf); err != nil {
			t.Fatal(err)
		}
		linkToOther := filepath.Join(parentDir, "link-other")
		if err := os.Symlink(realTarget, linkToOther); err != nil {
			t.Fatal(err)
		}
		linkToSameParent := filepath.Join(parentDir, "link-same")
		if err := os.Symlink(sameParentChild, linkToSameParent); err != nil {
			t.Fatal(err)
		}
		for _, cand := range []string{
			linkLeaf + "/",
			linkLeaf + "/.",
			linkLeaf + "/./",
			linkToOther + "/..",
			linkToSameParent + "/..",
			linkToSameParent + "/sub/../..",
		} {
			if got, err := ResolveTailorCacheRoot(cand); err == nil {
				t.Errorf("ResolveTailorCacheRoot(%q) = %q, want symlink rejection", cand, got)
			}
		}
	})

	t.Run("strip_trailing_dir_markers_os_aware", func(t *testing.T) {
		// On POSIX, backslash is a literal filename char and must NOT be stripped.
		if got := fsutil.StripTrailingDirMarkersForOS(`/tmp/link\`, "linux"); got != `/tmp/link\` {
			t.Errorf("linux StripTrailingDirMarkersForOS(/tmp/link\\) = %q", got)
		}
		if got := fsutil.StripTrailingDirMarkersForOS(`/tmp/link\/.`, "linux"); got != `/tmp/link\` {
			t.Errorf("linux StripTrailingDirMarkersForOS(/tmp/link\\/.) = %q", got)
		}
		// On Windows, both '/' and '\' are path separators.
		if got := fsutil.StripTrailingDirMarkersForOS(`C:\tmp\link\`, "windows"); got != `C:\tmp\link` {
			t.Errorf("windows StripTrailingDirMarkersForOS(C:\\tmp\\link\\) = %q", got)
		}
		if got := fsutil.StripTrailingDirMarkersForOS(`C:\tmp\link\.`, "windows"); got != `C:\tmp\link` {
			t.Errorf("windows StripTrailingDirMarkersForOS(C:\\tmp\\link\\.) = %q", got)
		}
		if got := fsutil.StripTrailingDirMarkersForOS(`C:\`, "windows"); got != `C:\` {
			t.Errorf("windows StripTrailingDirMarkersForOS(C:\\) = %q", got)
		}
		if got := fsutil.StripTrailingDirMarkersForOS(`\\server\share\`, "windows"); got != `\\server\share\` {
			t.Errorf("windows StripTrailingDirMarkersForOS(\\\\server\\share\\) = %q", got)
		}
		if got := fsutil.StripTrailingDirMarkersForOS(`\\?\C:\`, "windows"); got != `\\?\C:\` {
			t.Errorf("windows StripTrailingDirMarkersForOS(\\\\?\\C:\\) = %q", got)
		}
		if got := fsutil.StripTrailingDirMarkersForOS(`\\?\UNC\server\share\`, "windows"); got != `\\?\UNC\server\share\` {
			t.Errorf("windows StripTrailingDirMarkersForOS(\\\\?\\UNC\\server\\share\\) = %q", got)
		}
		if got := fsutil.StripTrailingDirMarkersForOS(`\\?\UNC\server\share\sub\`, "windows"); got != `\\?\UNC\server\share\sub` {
			t.Errorf("windows StripTrailingDirMarkersForOS(\\\\?\\UNC\\server\\share\\sub\\) = %q", got)
		}
		if got := fsutil.StripTrailingDirMarkersForOS(`\\.\UNC\server\share\sub\`, "windows"); got != `\\.\UNC\server\share\sub` {
			t.Errorf("windows StripTrailingDirMarkersForOS(\\\\.\\UNC\\server\\share\\sub\\) = %q", got)
		}
		if fsutil.PathHasDotDotSegmentForOS(`a\..\b`, "linux") {
			t.Error("linux PathHasDotDotSegmentForOS must not split on backslash")
		}
		if !fsutil.PathHasDotDotSegmentForOS(`a\..\b`, "windows") {
			t.Error("windows PathHasDotDotSegmentForOS must detect backslash-separated '..'")
		}
	})

	t.Run("excluded_mode_fails_closed", func(t *testing.T) {
		exclRepo := t.TempDir()
		exclCfg := makeGlobalConfig(30)
		exclCfg.Mode = config.ModeExcluded
		if _, err := ResolveRepoSpecialistsDir(exclRepo, exclCfg); err == nil {
			t.Fatal("expected ResolveRepoSpecialistsDir to fail closed in Excluded Mode")
		}
		exclOpts := TailorStoreOptions{
			RepoRoot:         exclRepo,
			Config:           exclCfg,
			CacheDirOverride: filepath.Join(tmp, "excl-cache"),
		}
		if _, _, err := ResolveTailoredStoreDir(exclOpts); err == nil {
			t.Fatal("expected ResolveTailoredStoreDir to fail closed in Excluded Mode")
		}
		if _, err := WriteTailoredSkill(exclOpts, "backend", "content"); err == nil {
			t.Fatal("expected WriteTailoredSkill to fail closed in Excluded Mode")
		}
		if _, err := ListTailoredSkills(exclOpts, TailorFingerprint{}); err == nil {
			t.Fatal("expected ListTailoredSkills to fail closed in Excluded Mode")
		}
		if _, err := PromoteTailoredSkill(PromoteTailoredOptions{
			Store:  exclOpts,
			Domain: "backend",
			Target: "global",
		}); err == nil {
			t.Fatal("expected PromoteTailoredSkill to fail closed in Excluded Mode")
		}
	})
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
		"stewardkit-tailored-testing", "testing", live.StewardKitVersion, live.StackManifestHash, live.RulesHash, fixedNow.Add(-(30*24*time.Hour+time.Second)).Format(time.RFC3339),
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

	t.Run("ttl_days_large_value_no_duration_overflow", func(t *testing.T) {
		docOneDayOld := makeTailoredSkillDoc(
			"stewardkit-tailored-backend",
			"backend",
			live.StewardKitVersion,
			live.StackManifestHash,
			live.RulesHash,
			fixedNow.Add(-24*time.Hour).Format(time.RFC3339),
		)
		_, state, reason := evaluateTailoredContent(docOneDayOld, "backend", live, 200_000, func() time.Time { return fixedNow })
		if state != FreshnessFresh {
			t.Fatalf("expected ttlDays=200000 not to overflow duration, got %q (%s)", state, reason)
		}
		// Exact 30d boundary is fresh; 30d + 1ns is stale_ttl.
		exact30d := makeTailoredSkillDoc(
			"stewardkit-tailored-backend",
			"backend",
			live.StewardKitVersion,
			live.StackManifestHash,
			live.RulesHash,
			fixedNow.Add(-30*24*time.Hour).Format(time.RFC3339Nano),
		)
		_, sExact, _ := evaluateTailoredContent(exact30d, "backend", live, 30, func() time.Time { return fixedNow })
		if sExact != FreshnessFresh {
			t.Fatalf("expected exact 30d boundary to be fresh, got %q", sExact)
		}
		over30d := makeTailoredSkillDoc(
			"stewardkit-tailored-backend",
			"backend",
			live.StewardKitVersion,
			live.StackManifestHash,
			live.RulesHash,
			fixedNow.Add(-(30*24*time.Hour + time.Nanosecond)).Format(time.RFC3339Nano),
		)
		_, sOver, _ := evaluateTailoredContent(over30d, "backend", live, 30, func() time.Time { return fixedNow })
		if sOver != FreshnessStaleTTL {
			t.Fatalf("expected 30d+1ns to be stale_ttl, got %q", sOver)
		}
	})

	t.Run("list_does_not_retain_raw_content_while_single_inspect_does", func(t *testing.T) {
		listed, warnings, err := ListTailoredSkillsWithWarnings(globalOpts, live)
		if err != nil {
			t.Fatalf("ListTailoredSkillsWithWarnings failed: %v", err)
		}
		if len(warnings) != 0 {
			t.Fatalf("unexpected warnings: %v", warnings)
		}
		for _, r := range listed {
			if r.Content != "" {
				t.Fatalf("expected ListTailoredSkills to omit raw Content for %s", r.Domain)
			}
		}
		single, ok, err := InspectTailoredSkillInStore(globalOpts, "backend", live)
		if err != nil || !ok || single.Content == "" {
			t.Fatalf("expected InspectTailoredSkillInStore to populate Content (ok=%v err=%v len=%d)", ok, err, len(single.Content))
		}
	})

	t.Run("R3_6_evaluate_and_list_redact_frontmatter_secrets", func(t *testing.T) {
		ghTok := "ghp_" + strings.Repeat("K4m5", 10)
		secretDoc := strings.Join([]string{
			"---",
			"name: stewardkit-tailored-security-audit",
			"description: \"Tailored skill carrying secret " + ghTok + "\"",
			"tailored: true",
			"domain: security-audit",
			"stewardkit_version: " + ghTok,
			"stack_manifest_hash: " + live.StackManifestHash,
			"rules_hash: " + live.RulesHash,
			"generated_at: " + fixedNow.Format(time.RFC3339),
			"promoted_from: repo:" + ghTok,
			"---",
			"",
			"# Tailored",
			"",
		}, "\n")
		secPath, err := WriteTailoredSkill(globalOpts, "security-audit", secretDoc)
		if err != nil {
			t.Fatalf("WriteTailoredSkill failed: %v", err)
		}
		inspected := InspectTailoredSkill(secPath, "security-audit", live, 30, TailoredStorageCache, globalOpts.Now)
		if inspected.Freshness != FreshnessStaleVersion {
			t.Fatalf("expected FreshnessStaleVersion, got %q (%q)", inspected.Freshness, inspected.Reason)
		}
		for label, val := range map[string]string{
			"Meta.Description":       inspected.Meta.Description,
			"Meta.StewardKitVersion": inspected.Meta.StewardKitVersion,
			"Meta.PromotedFrom":      inspected.Meta.PromotedFrom,
			"Reason":                 inspected.Reason,
		} {
			if strings.Contains(val, ghTok) {
				t.Fatalf("InspectTailoredSkill %s leaked raw secret: %q", label, val)
			}
		}

		listed, _, err := ListTailoredSkillsWithWarnings(globalOpts, live)
		if err != nil {
			t.Fatalf("ListTailoredSkillsWithWarnings failed: %v", err)
		}
		foundSec := false
		for _, r := range listed {
			if r.Domain != "security-audit" {
				continue
			}
			foundSec = true
			for label, val := range map[string]string{
				"Meta.Description":       r.Meta.Description,
				"Meta.StewardKitVersion": r.Meta.StewardKitVersion,
				"Meta.PromotedFrom":      r.Meta.PromotedFrom,
				"Reason":                 r.Reason,
			} {
				if strings.Contains(val, ghTok) {
					t.Fatalf("ListTailoredSkillsWithWarnings %s leaked raw secret: %q", label, val)
				}
			}
		}
		if !foundSec {
			t.Fatal("expected security-audit record in ListTailoredSkillsWithWarnings")
		}
	})

	t.Run("r1_1_whitespace_padded_domain_dir_skipped_by_validate_all_and_list", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX trailing-space directory name test")
		}
		padRepo := filepath.Join(tmp, "pad-repo")
		if err := os.MkdirAll(padRepo, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(padRepo, "go.mod"), []byte("module example.com/pad\n\ngo 1.24.0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(padRepo, "AGENTS.md"), []byte("# Rules\nAlways validate.\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(padRepo, ".stewardkit.toml"), []byte("[stewardkit]\nschema_version = 1\nprofile = \"strict\"\n\n[stewardkit.specialists]\nstorage = \"repo\"\nrepo_dir = \".stewardkit/specialists\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		padCfg, err := config.Load(context.Background(), padRepo, config.LoadOptions{HomeDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		pkt, err := InspectRepoContext(context.Background(), padRepo, padCfg, TailorContextOptions{StewardKitVersion: "1.2.3"})
		if err != nil {
			t.Fatal(err)
		}

		storeOpts := TailorStoreOptions{
			RepoRoot: padRepo,
			Config:   padCfg,
			Now:      func() time.Time { return fixedNow },
		}
		validDoc := makeSyncTestSkillDoc("backend", pkt.Fingerprint.StewardKitVersion, pkt.Fingerprint.StackManifestHash, pkt.Fingerprint.RulesHash, fixedNow.Format(time.RFC3339), "\n", "")
		if _, err := WriteTailoredSkill(storeOpts, "backend", validDoc); err != nil {
			t.Fatal(err)
		}

		outside := t.TempDir()
		outsideFile := filepath.Join(outside, "SKILL.md")
		if err := os.WriteFile(outsideFile, []byte("symlink target"), 0o644); err != nil {
			t.Fatal(err)
		}
		paddedDir := filepath.Join(padRepo, ".stewardkit", "specialists", " backend ")
		if err := os.MkdirAll(paddedDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideFile, filepath.Join(paddedDir, "SKILL.md")); err != nil {
			t.Fatal(err)
		}

		valRecords, _, err := ValidateAllTailoredSkillsInStore(context.Background(), storeOpts, pkt)
		if err != nil {
			t.Fatalf("ValidateAllTailoredSkillsInStore failed: %v", err)
		}
		if len(valRecords) != 1 || valRecords[0].Domain != "backend" || !valRecords[0].Valid {
			t.Fatalf("expected exactly 1 valid 'backend' record (whitespace-padded dir skipped), got %+v", valRecords)
		}

		listRecords, _, err := ListTailoredSkillsWithWarnings(storeOpts, pkt.Fingerprint)
		if err != nil {
			t.Fatalf("ListTailoredSkillsWithWarnings failed: %v", err)
		}
		if len(listRecords) != 1 || listRecords[0].Domain != "backend" {
			t.Fatalf("expected exactly 1 listed 'backend' record (whitespace-padded dir skipped), got %+v", listRecords)
		}
	})

	t.Run("sec_r5_1_write_tailored_skill_rejects_symlink_segments_and_redacts_errors", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX symlink test")
		}
		syntheticTok := "ghp_" + strings.Repeat("S3cR", 9)
		cacheID, err := RepoCacheID(repo)
		if err != nil {
			t.Fatalf("RepoCacheID failed: %v", err)
		}
		const slug = "backend"
		payload := makeTailoredSkillDoc(
			"stewardkit-tailored-backend",
			slug,
			live.StewardKitVersion,
			live.StackManifestHash,
			live.RulesHash,
			fixedNow.Format(time.RFC3339),
		)

		symlinkCases := []struct {
			name         string
			realPrefix   []string
			linkSegment  string
			linkToFile   bool
			expectedDest []string
		}{
			{
				name:         "stewardkit_segment",
				realPrefix:   nil,
				linkSegment:  "stewardkit",
				expectedDest: []string{"tailored", cacheID, slug, "SKILL.md"},
			},
			{
				name:         "tailored_segment",
				realPrefix:   []string{"stewardkit"},
				linkSegment:  "tailored",
				expectedDest: []string{cacheID, slug, "SKILL.md"},
			},
			{
				name:         "cache_id_segment",
				realPrefix:   []string{"stewardkit", "tailored"},
				linkSegment:  cacheID,
				expectedDest: []string{slug, "SKILL.md"},
			},
			{
				name:         "slug_segment",
				realPrefix:   []string{"stewardkit", "tailored", cacheID},
				linkSegment:  slug,
				expectedDest: []string{"SKILL.md"},
			},
			{
				name:        "skill_leaf_file",
				realPrefix:  []string{"stewardkit", "tailored", cacheID, slug},
				linkSegment: "SKILL.md",
				linkToFile:  true,
			},
		}

		for _, tc := range symlinkCases {
			t.Run(tc.name, func(t *testing.T) {
				caseRoot := t.TempDir()
				cacheBase := filepath.Join(caseRoot, "cache-"+syntheticTok)
				parentDir := filepath.Join(append([]string{cacheBase}, tc.realPrefix...)...)
				if err := os.MkdirAll(parentDir, 0o700); err != nil {
					t.Fatalf("MkdirAll(%s) failed: %v", parentDir, err)
				}
				outsideDir := filepath.Join(caseRoot, "outside-target")
				if err := os.MkdirAll(outsideDir, 0o700); err != nil {
					t.Fatalf("MkdirAll(%s) failed: %v", outsideDir, err)
				}
				const sentinelContent = "untouched-outside-sentinel"
				outsideFile := filepath.Join(outsideDir, "sentinel.md")
				if err := os.WriteFile(outsideFile, []byte(sentinelContent), 0o600); err != nil {
					t.Fatalf("WriteFile(%s) failed: %v", outsideFile, err)
				}

				linkTarget := outsideDir
				if tc.linkToFile {
					linkTarget = outsideFile
				}
				linkPath := filepath.Join(parentDir, tc.linkSegment)
				if err := os.Symlink(linkTarget, linkPath); err != nil {
					t.Fatalf("os.Symlink(%s, %s) failed: %v", linkTarget, linkPath, err)
				}

				opts := TailorStoreOptions{
					RepoRoot:         repo,
					Config:           makeGlobalConfig(30),
					CacheDirOverride: cacheBase,
					Now:              func() time.Time { return fixedNow },
				}
				_, werr := WriteTailoredSkill(opts, slug, payload)
				if werr == nil {
					t.Fatalf("expected WriteTailoredSkill to reject symlinked %s", tc.name)
				}
				if !errors.Is(werr, fsutil.ErrSymlinkOrJunction) {
					t.Fatalf("expected errors.Is(err, fsutil.ErrSymlinkOrJunction) for %s, got: %v", tc.name, werr)
				}
				if strings.Contains(werr.Error(), syntheticTok) {
					t.Fatalf("WriteTailoredSkill error leaked raw secret token for %s: %q", tc.name, werr.Error())
				}
				if tc.linkToFile {
					got, rerr := os.ReadFile(outsideFile)
					if rerr != nil {
						t.Fatalf("ReadFile(%s) failed: %v", outsideFile, rerr)
					}
					if string(got) != sentinelContent {
						t.Fatalf("outside symlink target file was modified: got %q, want %q", string(got), sentinelContent)
					}
				} else {
					destPath := filepath.Join(append([]string{outsideDir}, tc.expectedDest...)...)
					if _, serr := os.Lstat(destPath); !errors.Is(serr, os.ErrNotExist) {
						t.Fatalf("expected no write into outside symlink target %s (lstat err=%v)", destPath, serr)
					}
				}
			})
		}

		t.Run("repo_storage_symlink_leaf_redacts_path_secret", func(t *testing.T) {
			caseRoot := t.TempDir()
			secretRepo := filepath.Join(caseRoot, "repo-"+syntheticTok)
			specDir := filepath.Join(secretRepo, ".stewardkit", "specialists", slug)
			if err := os.MkdirAll(specDir, 0o755); err != nil {
				t.Fatalf("MkdirAll failed: %v", err)
			}
			outsideFile := filepath.Join(caseRoot, "outside-repo-target.md")
			const sentinel = "untouched-repo-sentinel"
			if err := os.WriteFile(outsideFile, []byte(sentinel), 0o600); err != nil {
				t.Fatalf("WriteFile failed: %v", err)
			}
			if err := os.Symlink(outsideFile, filepath.Join(specDir, "SKILL.md")); err != nil {
				t.Fatalf("os.Symlink failed: %v", err)
			}

			repoCfg := makeProjectConfig("repo", ".stewardkit/specialists", 30)
			opts := TailorStoreOptions{
				RepoRoot: secretRepo,
				Config:   repoCfg,
				Now:      func() time.Time { return fixedNow },
			}
			_, werr := WriteTailoredSkill(opts, slug, payload)
			if werr == nil {
				t.Fatal("expected WriteTailoredSkill in repo storage to reject symlinked SKILL.md")
			}
			if !errors.Is(werr, fsutil.ErrSymlinkOrJunction) {
				t.Fatalf("expected errors.Is(err, fsutil.ErrSymlinkOrJunction), got: %v", werr)
			}
			if strings.Contains(werr.Error(), syntheticTok) {
				t.Fatalf("repo WriteTailoredSkill error leaked raw secret token: %q", werr.Error())
			}
			got, rerr := os.ReadFile(outsideFile)
			if rerr != nil {
				t.Fatalf("ReadFile(%s) failed: %v", outsideFile, rerr)
			}
			if string(got) != sentinel {
				t.Fatalf("outside symlink target file was modified: got %q, want %q", string(got), sentinel)
			}
		})
	})
}

func seedTailoredCacheDomain(
	t *testing.T,
	repo, cacheDir, domain string,
	live TailorFingerprint,
	fixedNow time.Time,
) (TailorStoreOptions, string) {
	t.Helper()
	opts := TailorStoreOptions{
		RepoRoot:         repo,
		Config:           makeGlobalConfig(30),
		CacheDirOverride: cacheDir,
		Now:              func() time.Time { return fixedNow },
	}
	if _, err := WriteTailoredSkill(opts, domain, makeTailoredSkillDoc(
		"stewardkit-tailored-"+domain, domain, live.StewardKitVersion, live.StackManifestHash, live.RulesHash, fixedNow.Format(time.RFC3339),
	)); err != nil {
		t.Fatalf("WriteTailoredSkill(%s) failed: %v", domain, err)
	}
	cDir, _, err := ResolveTailoredStoreDir(opts)
	if err != nil {
		t.Fatal(err)
	}
	return opts, cDir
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

	t.Run("clear_removes_empty_repo_cache_dir_safely", func(t *testing.T) {
		cleanRepo := filepath.Join(tmp, "clean-repo")
		cleanCache := filepath.Join(tmp, "clean-cache")
		if err := os.MkdirAll(cleanRepo, 0o755); err != nil {
			t.Fatal(err)
		}
		cleanOpts, cDir := seedTailoredCacheDomain(t, cleanRepo, cleanCache, "backend", live, fixedNow)
		if _, err := ClearTailoredCache(cleanOpts); err != nil {
			t.Fatalf("ClearTailoredCache failed: %v", err)
		}
		if _, statErr := os.Stat(cDir); !os.IsNotExist(statErr) {
			t.Fatalf("expected empty repo cache dir %s to be removed, statErr=%v", cDir, statErr)
		}
	})

	t.Run("clear_removes_70_domains_without_readdir_mutation_skips", func(t *testing.T) {
		manyRepo := filepath.Join(tmp, "many-repo")
		manyCache := filepath.Join(tmp, "many-cache")
		if err := os.MkdirAll(manyRepo, 0o755); err != nil {
			t.Fatal(err)
		}
		manyOpts := TailorStoreOptions{
			RepoRoot:         manyRepo,
			Config:           makeGlobalConfig(30),
			CacheDirOverride: manyCache,
			Now:              func() time.Time { return fixedNow },
		}
		const totalDomains = 70
		for i := 0; i < totalDomains; i++ {
			dom := fmt.Sprintf("dom-%02d", i)
			if _, err := WriteTailoredSkill(manyOpts, dom, makeTailoredSkillDoc(
				"stewardkit-tailored-"+dom, dom, live.StewardKitVersion, live.StackManifestHash, live.RulesHash, fixedNow.Format(time.RFC3339),
			)); err != nil {
				t.Fatalf("WriteTailoredSkill(%s) failed: %v", dom, err)
			}
		}
		cDir, _, err := ResolveTailoredStoreDir(manyOpts)
		if err != nil {
			t.Fatal(err)
		}
		res, err := ClearTailoredCache(manyOpts)
		if err != nil {
			t.Fatalf("ClearTailoredCache(70) failed: %v", err)
		}
		if len(res.RemovedDomains) != totalDomains {
			t.Fatalf("expected %d removed domains, got %d (skipped=%v)", totalDomains, len(res.RemovedDomains), res.Skipped)
		}
		if _, statErr := os.Stat(cDir); !os.IsNotExist(statErr) {
			t.Fatalf("expected empty repo cache dir %s to be removed after clearing %d domains, statErr=%v", cDir, totalDomains, statErr)
		}
	})

	t.Run("r1_1_whitespace_padded_domain_dir_skipped_by_prune_and_clear", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX trailing-space directory name test")
		}
		padRepo := filepath.Join(tmp, "pad-cache-repo")
		padCache := filepath.Join(tmp, "pad-cache-base")
		padOutside := filepath.Join(tmp, "pad-cache-outside")
		for _, d := range []string{padRepo, padOutside} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		padPrecious := filepath.Join(padOutside, "SKILL.md")
		if err := os.WriteFile(padPrecious, []byte("DO NOT TOUCH"), 0o644); err != nil {
			t.Fatal(err)
		}
		padOpts, cDir := seedTailoredCacheDomain(t, padRepo, padCache, "backend", live, fixedNow)
		paddedDir := filepath.Join(cDir, " backend ")
		if err := os.MkdirAll(paddedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(padPrecious, filepath.Join(paddedDir, "SKILL.md")); err != nil {
			t.Fatal(err)
		}

		pRes, err := PruneTailoredCache(padOpts, live)
		if err != nil {
			t.Fatalf("PruneTailoredCache failed: %v", err)
		}
		if !slices.Equal(pRes.KeptDomains, []string{"backend"}) || len(pRes.RemovedDomains) != 0 {
			t.Fatalf("expected KeptDomains=[backend] RemovedDomains=[], got kept=%v removed=%v", pRes.KeptDomains, pRes.RemovedDomains)
		}
		if !slices.Contains(pRes.Skipped, " backend : invalid domain directory") {
			t.Fatalf("expected whitespace-padded dir skipped as invalid domain directory in prune, got skipped=%v", pRes.Skipped)
		}

		cRes, err := ClearTailoredCache(padOpts)
		if err != nil {
			t.Fatalf("ClearTailoredCache failed: %v", err)
		}
		if !slices.Equal(cRes.RemovedDomains, []string{"backend"}) {
			t.Fatalf("expected ClearTailoredCache RemovedDomains=[backend], got %v", cRes.RemovedDomains)
		}
		if !slices.Contains(cRes.Skipped, " backend : invalid domain directory") {
			t.Fatalf("expected whitespace-padded dir skipped as invalid domain directory in clear, got skipped=%v", cRes.Skipped)
		}
		if _, statErr := os.Lstat(filepath.Join(paddedDir, "SKILL.md")); statErr != nil {
			t.Fatalf("whitespace-padded symlink must remain untouched: %v", statErr)
		}
		if _, statErr := os.Stat(padPrecious); statErr != nil {
			t.Fatalf("outside symlink target must remain untouched: %v", statErr)
		}
	})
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
		StackManifestHash: strings.Repeat("a", 64),
		RulesHash:         strings.Repeat("b", 64),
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

	t.Run("rejects_global_promote_with_managed_frontmatter_name", func(t *testing.T) {
		mRepo := filepath.Join(tmp, "managed-repo")
		if err := os.MkdirAll(mRepo, 0o755); err != nil {
			t.Fatal(err)
		}
		mStore := TailorStoreOptions{
			RepoRoot:         mRepo,
			Config:           makeGlobalConfig(30),
			CacheDirOverride: cacheBase,
			Now:              func() time.Time { return fixedNow },
		}
		spoofDoc := makeTailoredSkillDoc(
			"steward-sweep",
			"backend",
			live.StewardKitVersion,
			live.StackManifestHash,
			live.RulesHash,
			fixedNow.Format(time.RFC3339),
		)
		if _, err := WriteTailoredSkill(mStore, "backend", spoofDoc); err != nil {
			t.Fatal(err)
		}
		if _, err := PromoteTailoredSkill(PromoteTailoredOptions{
			Store:     mStore,
			Domain:    "backend",
			Target:    "global",
			Harnesses: []string{"claude"},
			HomeDir:   filepath.Join(tmp, "managed-home"),
			Env:       map[string]string{},
		}); err == nil {
			t.Fatal("expected global promote to reject reserved steward-* frontmatter name")
		}
	})

	t.Run("stamp_promoted_frontmatter_multiline_block_duplicates_and_yaml_quoting", func(t *testing.T) {
		val := "cache:repo/\"special\"\\path <tag> \u2603"
		quoted := quoteYAMLString(val)
		fmCheck := ParseFrontmatter("---\nkey: " + quoted + "\n---\n")
		if fmCheck == nil || fmCheck["key"] != val {
			t.Fatalf("quoteYAMLString did not round-trip: quoted=%s parsed=%+v", quoted, fmCheck)
		}
		multi := "---\nname: test\npromoted_from: |\n  old line 1\n\n  old line 2\npromoted_at: >\n  2020-01-01\npromoted_from: duplicate-old\npromoted_at: duplicate-at\ndomain: backend\n---\n\n# Body\n"
		stamped, err := stampPromotedFrontmatter(multi, val, "2026-07-01T15:30:00Z")
		if err != nil {
			t.Fatalf("stampPromotedFrontmatter failed: %v", err)
		}
		if strings.Count(stamped, "promoted_from:") != 1 || strings.Count(stamped, "promoted_at:") != 1 {
			t.Fatalf("expected deduplicated promoted_from/promoted_at, got:\n%s", stamped)
		}
		if strings.Contains(stamped, "old line") || strings.Contains(stamped, "duplicate-old") {
			t.Fatalf("expected old multiline/duplicate values removed, got:\n%s", stamped)
		}
		parsed := ParseFrontmatter(stamped)
		if parsed == nil || parsed["promoted_from"] != val || parsed["promoted_at"] != "2026-07-01T15:30:00Z" || parsed["domain"] != "backend" {
			t.Fatalf("unexpected parsed frontmatter after stamp: %+v\nraw:\n%s", parsed, stamped)
		}

		// CR-2: >80-column space-bearing promoted_from must stay on a single YAML line (WithLineWidth(-1))
		// and pass full Gate A-E ValidateTailoredSkillContent without line-wrapping corruption.
		longFrom := "file:docs/team specialists/custom backend specialist directory/backend/SKILL.md"
		stampedLong, err := stampPromotedFrontmatter(doc, longFrom, fixedNow.Format(time.RFC3339))
		if err != nil {
			t.Fatalf("stampPromotedFrontmatter(long >80-col): %v", err)
		}
		wantSingleLine := "promoted_from: \"" + longFrom + "\""
		if !strings.Contains(stampedLong, wantSingleLine+"\n") {
			t.Fatalf("expected single-line promoted_from without 80-col wrap (%q), got:\n%s", wantSingleLine, stampedLong)
		}
		valLong, err := ValidateTailoredSkillContent(context.Background(), "SKILL.md", stampedLong, ValidateTailoredOptions{
			Domain: "backend",
			Now:    func() time.Time { return fixedNow },
		})
		if err != nil || !valLong.OK {
			t.Fatalf("ValidateTailoredSkillContent(stamped >80-col promoted_from) = (ok=%v, err=%v, errors=%+v)", valLong.OK, err, valLong.Errors)
		}
	})

	t.Run("repo_promote_preflight_rejects_symlink_and_nondir_slug_in_dry_run_and_live", func(t *testing.T) {
		pRepo := filepath.Join(tmp, "preflight-repo")
		if err := os.MkdirAll(filepath.Join(pRepo, ".stewardkit", "specialists"), 0o755); err != nil {
			t.Fatal(err)
		}
		pStore := TailorStoreOptions{
			RepoRoot:         pRepo,
			Config:           makeProjectConfig("cache", ".stewardkit/specialists", 30),
			CacheDirOverride: cacheBase,
			Now:              func() time.Time { return fixedNow },
		}
		if _, err := WriteTailoredSkill(pStore, "backend", doc); err != nil {
			t.Fatal(err)
		}
		// Non-directory file at <repo_dir>/backend rejected in BOTH DryRun and live.
		nonDirDom := filepath.Join(pRepo, ".stewardkit", "specialists", "backend")
		if err := os.WriteFile(nonDirDom, []byte("blocker"), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, dry := range []bool{true, false} {
			if _, err := PromoteTailoredSkill(PromoteTailoredOptions{
				Store:  pStore,
				Domain: "backend",
				Target: "repo",
				Force:  true,
				DryRun: dry,
			}); err == nil {
				t.Fatalf("expected repo promote (dryRun=%v) to reject non-directory domain path", dry)
			}
		}
		if err := os.Remove(nonDirDom); err != nil {
			t.Fatal(err)
		}

		// Symlink directory at <repo_dir>/backend rejected in BOTH DryRun and live.
		if runtime.GOOS != "windows" {
			outsideDom := filepath.Join(tmp, "outside-repo-dom")
			if err := os.MkdirAll(outsideDom, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outsideDom, nonDirDom); err != nil {
				t.Fatal(err)
			}
			for _, dry := range []bool{true, false} {
				if _, err := PromoteTailoredSkill(PromoteTailoredOptions{
					Store:  pStore,
					Domain: "backend",
					Target: "repo",
					Force:  true,
					DryRun: dry,
				}); err == nil {
					t.Fatalf("expected repo promote (dryRun=%v) to reject symlinked domain directory", dry)
				}
			}
		}
	})

	t.Run("global_promote_dedupes_after_resolve", func(t *testing.T) {
		dedupHome := filepath.Join(tmp, "dedup-home")
		if err := os.MkdirAll(dedupHome, 0o755); err != nil {
			t.Fatal(err)
		}
		// Point HERMES_HOME to claude's base so both resolve to the same skills dir.
		sharedBase := filepath.Join(dedupHome, ".claude")
		if err := os.MkdirAll(sharedBase, 0o755); err != nil {
			t.Fatal(err)
		}
		res, err := PromoteTailoredSkill(PromoteTailoredOptions{
			Store:     globalStore,
			Domain:    "backend",
			Target:    "global",
			Harnesses: []string{"claude", "hermes"},
			HomeDir:   dedupHome,
			Env:       map[string]string{"HERMES_HOME": sharedBase + string(os.PathSeparator) + "."},
			DryRun:    true,
		})
		if err != nil {
			t.Fatalf("PromoteTailoredSkill(dedup) failed: %v", err)
		}
		if len(res.Actions) != 1 {
			t.Fatalf("expected 1 deduplicated action after resolve, got %+v", res.Actions)
		}
	})

	t.Run("s5_f3_promote_propagates_hermetic_home_env_platform_to_source_store", func(t *testing.T) {
		ambientHome := t.TempDir()
		sandboxHome := t.TempDir()
		t.Setenv("HOME", ambientHome)
		t.Setenv("USERPROFILE", ambientHome)
		t.Setenv("XDG_CACHE_HOME", filepath.Join(ambientHome, ".cache"))
		t.Setenv("LOCALAPPDATA", filepath.Join(ambientHome, "AppData", "Local"))

		// Put a POISONED sentinel skill in ambient cache and a VALID skill in sandboxHome cache.
		ambientStore := TailorStoreOptions{
			RepoRoot:        repo,
			Config:          globalStore.Config,
			StorageOverride: string(TailoredStorageCache),
			HomeDir:         ambientHome,
		}
		if _, err := WriteTailoredSkill(ambientStore, "backend", "poisoned ambient sentinel"); err != nil {
			t.Fatal(err)
		}
		sandboxEnv := map[string]string{"HOME": sandboxHome, "USERPROFILE": sandboxHome}
		sandboxStore := TailorStoreOptions{
			RepoRoot:        repo,
			Config:          globalStore.Config,
			StorageOverride: string(TailoredStorageCache),
			HomeDir:         sandboxHome,
			Env:             sandboxEnv,
		}
		if _, err := WriteTailoredSkill(sandboxStore, "backend", doc); err != nil {
			t.Fatal(err)
		}

		// PromoteTailoredSkill called with opts.HomeDir/opts.Env (NOT set on opts.Store!) must read
		// strictly from sandboxHome, NEVER from ambientHome's poisoned cache!
		res, err := PromoteTailoredSkill(PromoteTailoredOptions{
			Store: TailorStoreOptions{
				RepoRoot: repo,
				Config:   globalStore.Config,
			},
			Domain:    "backend",
			Target:    "global",
			Harnesses: []string{"claude"},
			HomeDir:   sandboxHome,
			Env:       sandboxEnv,
			DryRun:    true,
		})
		if err != nil {
			t.Fatalf("PromoteTailoredSkill with hermetic opts.HomeDir/Env failed: %v", err)
		}
		resolvedSandbox := sandboxHome
		if r, rerr := filepath.EvalSymlinks(sandboxHome); rerr == nil {
			resolvedSandbox = r
		}
		resolvedSource := res.SourcePath
		if r, rerr := filepath.EvalSymlinks(res.SourcePath); rerr == nil {
			resolvedSource = r
		}
		if !fsutil.IsWithinRoot(resolvedSandbox, resolvedSource) {
			t.Errorf("PromoteTailoredSkill leaked outside sandboxHome %q: source=%q", resolvedSandbox, resolvedSource)
		}
	})
}

func TestDomainBlueprintsAllCanonicalAndCustom(t *testing.T) {
	if len(CanonicalDomains) != 38 {
		t.Fatalf("expected 38 canonical domains, got %d", len(CanonicalDomains))
	}
	if len(RequiredTailoredSections) != 6 {
		t.Fatalf("expected 6 required tailored sections, got %d", len(RequiredTailoredSections))
	}

	roleCount, stackCount, sdlcCount := 0, 0, 0
	for _, dom := range CanonicalDomains {
		bp := BlueprintForDomain(dom)
		if bp.Domain != dom {
			t.Errorf("BlueprintForDomain(%q).Domain = %q", dom, bp.Domain)
		}
		if bp.Title == "" || bp.Mission == "" {
			t.Errorf("domain %q missing Title or Mission", dom)
		}
		if !config.IsValidModelTier(bp.RecommendedModelTier) || !config.IsValidEffortLevel(bp.RecommendedEffort) {
			t.Errorf("domain %q has invalid default tier/effort: %q / %q", dom, bp.RecommendedModelTier, bp.RecommendedEffort)
		}
		if !config.IsValidModelTier(bp.MinModelTier) || !config.IsValidEffortLevel(bp.MinEffort) {
			t.Errorf("domain %q has invalid min floor tier/effort: %q / %q", dom, bp.MinModelTier, bp.MinEffort)
		}
		if !config.ModelTierMeetsFloor(bp.RecommendedModelTier, bp.MinModelTier) || !config.EffortMeetsFloor(bp.RecommendedEffort, bp.MinEffort) {
			t.Errorf("domain %q default (%s/%s) below floor (%s/%s)", dom, bp.RecommendedModelTier, bp.RecommendedEffort, bp.MinModelTier, bp.MinEffort)
		}
		wantRole := RoleDelegate
		if dom == "coordinator" {
			wantRole = RoleLead
		}
		if bp.Role != wantRole {
			t.Errorf("domain %q Role = %q, want %q", dom, bp.Role, wantRole)
		}
		if bp.WriteAuthority != WriteAuthorityScratchpadPropose && bp.WriteAuthority != WriteAuthorityDocsOnly && bp.WriteAuthority != WriteAuthorityRepo {
			t.Errorf("domain %q invalid WriteAuthority %q", dom, bp.WriteAuthority)
		}
		if len(bp.CoreMethodology) == 0 || len(bp.FailureModes) == 0 || len(bp.SecurityPerfChecks) == 0 || len(bp.VerificationIdioms) == 0 || len(bp.WorkflowGuardrails) == 0 {
			t.Errorf("domain %q has empty blueprint rubric slice", dom)
		}
		// Attribution boundary: never embed third-party branding inside blueprint prompt bodies.
		allText := strings.ToLower(bp.Mission + "\n" + strings.Join(bp.CoreMethodology, "\n") + "\n" + strings.Join(bp.FailureModes, "\n") + "\n" + strings.Join(bp.SecurityPerfChecks, "\n") + "\n" + strings.Join(bp.VerificationIdioms, "\n") + "\n" + strings.Join(bp.WorkflowGuardrails, "\n") + "\n" + strings.Join(bp.OutputContract, "\n"))
		if strings.Contains(allText, "pstack") {
			t.Errorf("domain %q blueprint contains forbidden third-party branding", dom)
		}
		switch bp.Kind {
		case DomainKindRole:
			roleCount++
		case DomainKindStack:
			stackCount++
		case DomainKindSDLC:
			sdlcCount++
		default:
			t.Errorf("canonical domain %q has unexpected kind %q", dom, bp.Kind)
		}
	}
	if roleCount != 15 || stackCount != 15 || sdlcCount != 8 {
		t.Fatalf("expected 15 roles, 15 stack, and 8 SDLC domains, got roles=%d stack=%d sdlc=%d", roleCount, stackCount, sdlcCount)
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
	refactorBP := BlueprintForDomain("refactoring")
	if refactorBP.Title != "Refactoring & Lossless Simplification Specialist" ||
		refactorBP.Kind != DomainKindRole ||
		!strings.Contains(strings.Join(refactorBP.CoreMethodology, "\n"), "Rule-of-Three") ||
		!strings.Contains(strings.Join(refactorBP.WorkflowGuardrails, "\n"), "steward-sweep") {
		t.Fatalf("refactoring blueprint missing lossless / Rule-of-Three / steward-sweep guardrails: %+v", refactorBP)
	}
	auditorBP := BlueprintForDomain("auditor")
	if auditorBP.Kind != DomainKindRole ||
		auditorBP.Role != RoleDelegate ||
		auditorBP.WriteAuthority != WriteAuthorityScratchpadPropose ||
		auditorBP.RecommendedModelTier != config.ModelTierFrontier ||
		auditorBP.RecommendedEffort != config.EffortHigh ||
		auditorBP.MinModelTier != config.ModelTierFlagship ||
		auditorBP.MinEffort != config.EffortHigh ||
		!strings.Contains(strings.Join(auditorBP.OutputContract, "\n"), "X Critical | X High | X Medium | X Low") ||
		!strings.Contains(strings.Join(auditorBP.OutputContract, "\n"), "0 repo edits") ||
		!strings.Contains(strings.Join(auditorBP.CoreMethodology, "\n"), "sibling") {
		t.Fatalf("auditor blueprint missing contract invariants: %+v", auditorBP)
	}
	gitBP := BlueprintForDomain("git-workflow")
	if !strings.Contains(strings.Join(gitBP.CoreMethodology, "\n"), "git.push_policy") ||
		!strings.Contains(strings.Join(gitBP.CoreMethodology, "\n"), "on-delivery") ||
		!strings.Contains(strings.Join(gitBP.CoreMethodology, "\n"), "every-commit") ||
		!strings.Contains(strings.Join(gitBP.FailureModes, "\n"), "git.push_policy") ||
		!strings.Contains(strings.Join(gitBP.FailureModes, "\n"), "stewardkit nits add/resolve/archive") ||
		!strings.Contains(strings.Join(gitBP.FailureModes, "\n"), "stewardkit uninstall-repo") ||
		!strings.Contains(strings.Join(gitBP.WorkflowGuardrails, "\n"), "git.push_policy") ||
		!strings.Contains(strings.Join(gitBP.WorkflowGuardrails, "\n"), "uninstall-repo") ||
		!strings.Contains(strings.Join(gitBP.WorkflowGuardrails, "\n"), "NEVER edit repository content or run content-mutating") {
		t.Fatalf("git-workflow blueprint missing git.push_policy or negative-scope-boundary guardrails: %+v", gitBP)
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

	t.Run("performance_audit_matches_perfspecs_domains", func(t *testing.T) {
		joined := strings.Join(BlueprintForDomain("performance-audit").CoreMethodology, "\n")
		for _, dom := range perfspecs.PerfFocusDomains {
			for _, want := range []string{dom.Key, dom.Label, dom.Guidance} {
				if !strings.Contains(joined, want) {
					t.Errorf("performance-audit blueprint missing perfspecs domain field %q", want)
				}
			}
		}
		mobFail := strings.Join(BlueprintForDomain("mobile").FailureModes, "\n")
		if strings.Contains(mobFail, "coroutinues") || !strings.Contains(mobFail, "coroutines") {
			t.Fatalf("expected corrected spelling 'coroutines' in mobile blueprint, got: %s", mobFail)
		}
	})

	t.Run("format_domain_title_utf8_safe", func(t *testing.T) {
		got := formatDomainTitle("über-élan")
		if got != "Über Élan" {
			t.Fatalf("formatDomainTitle(über-élan) = %q, want %q", got, "Über Élan")
		}
	})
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

	t.Run("storage_mode_validation_and_sequential_numbering", func(t *testing.T) {
		if _, err := RenderTailorBrief(TailorBriefOptions{
			Domain:  "backend",
			Context: pkt,
			Storage: TailoredStorageKind("invalid"),
		}); err == nil {
			t.Fatal("expected invalid storage kind to fail closed")
		}

		globalPkt := *pkt
		globalPkt.Policy.Mode = config.ModeGlobal
		if _, err := RenderTailorBrief(TailorBriefOptions{
			Domain:  "backend",
			Context: &globalPkt,
			Storage: TailoredStorageRepo,
		}); err == nil {
			t.Fatal("expected repo storage in Global Mode to fail closed")
		}

		exclPkt := *pkt
		exclPkt.Policy.Mode = config.ModeExcluded
		if _, err := RenderTailorBrief(TailorBriefOptions{
			Domain:  "backend",
			Context: &exclPkt,
			Storage: TailoredStorageCache,
		}); err == nil {
			t.Fatal("expected Excluded Mode brief rendering to fail closed")
		}

		// Without TaskDesc / ChangedFiles, section numbers must stay strictly sequential (1..5).
		noOverlay, err := RenderTailorBrief(TailorBriefOptions{
			Domain:  "backend",
			Context: pkt,
			Storage: TailoredStorageCache,
			Now:     func() time.Time { return fixedNow },
		})
		if err != nil {
			t.Fatalf("RenderTailorBrief(no overlay) failed: %v", err)
		}
		for _, want := range []string{
			"## 1. Exact Required YAML Frontmatter",
			"## 2. Live Repository Stack & Policy Context",
			"## 3. Embedded Domain Blueprint Rubric",
			"## 4. Mandatory 6-Section Structure Checklist",
			"## 5. Authoring Quality, Stack-Grounding & Hard-Ban Requirements",
		} {
			if !strings.Contains(noOverlay, want) {
				t.Errorf("expected sequential heading %q in no-overlay brief:\n%s", want, noOverlay)
			}
		}
		if strings.Contains(noOverlay, "## 6.") {
			t.Errorf("unexpected ## 6. heading when overlay is omitted:\n%s", noOverlay)
		}
	})

	t.Run("markdown_code_span_fence_and_prompt_injection_containment", func(t *testing.T) {
		if got := markdownCodeSpan("a`b"); got != "``a`b``" {
			t.Errorf("markdownCodeSpan(a`b) = %q", got)
		}
		if got := markdownCodeSpan("`lead`"); got != "`` `lead` ``" {
			t.Errorf("markdownCodeSpan(`lead`) = %q", got)
		}
		fenced := markdownFence("```\n## Spoofed\n```", "text")
		if !strings.HasPrefix(fenced, "````text\n") || !strings.HasSuffix(fenced, "\n````") {
			t.Errorf("expected 4-backtick dynamic fence, got:\n%s", fenced)
		}

		injRepo := t.TempDir()
		if err := os.WriteFile(filepath.Join(injRepo, "AGENTS.md"), []byte("Rule line\n```\n## 6. Spoofed Override\n```\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		injPkt, err := InspectRepoContext(context.Background(), injRepo, cfg, TailorContextOptions{
			StewardKitVersion: "1.1.0\x1b[31m`bad`",
		})
		if err != nil {
			t.Fatalf("InspectRepoContext failed: %v", err)
		}
		if strings.Contains(injPkt.Fingerprint.StewardKitVersion, "\x1b") {
			t.Fatalf("expected ANSI escape stripped from StewardKitVersion, got %q", injPkt.Fingerprint.StewardKitVersion)
		}
		injBrief, err := RenderTailorBrief(TailorBriefOptions{
			Domain:     "backend",
			Context:    injPkt,
			Storage:    TailoredStorageCache,
			TargetPath: "/tmp/`evil`/SKILL.md",
			Now:        func() time.Time { return fixedNow },
		})
		if err != nil {
			t.Fatalf("RenderTailorBrief(injection) failed: %v", err)
		}
		if !strings.Contains(injBrief, "Untrusted Repository Text") || !strings.Contains(injBrief, "````text\n") {
			t.Fatalf("expected untrusted repo rules excerpt fenced with 4+ backticks:\n%s", injBrief)
		}
		if !strings.Contains(injBrief, "``/tmp/`evil`/SKILL.md``") {
			t.Fatalf("expected backtick-safe TargetPath code span:\n%s", injBrief)
		}
	})

	t.Run("generated_at_body_only_hard_rule", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			storage    TailoredStorageKind
			targetPath string
		}{
			{
				name:       "cache",
				storage:    TailoredStorageCache,
				targetPath: "/tmp/cache/stewardkit/tailored/abc/backend/SKILL.md",
			},
			{
				name:       "repo",
				storage:    TailoredStorageRepo,
				targetPath: ".stewardkit/specialists/backend/SKILL.md",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rendered, err := RenderTailorBrief(TailorBriefOptions{
					Domain:     "backend",
					Context:    pkt,
					Storage:    tc.storage,
					TargetPath: tc.targetPath,
					Now:        func() time.Time { return fixedNow },
				})
				if err != nil {
					t.Fatalf("RenderTailorBrief(%s): %v", tc.name, err)
				}
				const wantRule = "`generated_at` Body-Only Hard Rule"
				if strings.Count(rendered, wantRule) < 2 {
					t.Errorf("brief(%s) expected %q in both Section 1 (frontmatter) and final Authoring Quality section, count=%d", tc.name, wantRule, strings.Count(rendered, wantRule))
				}
				for _, phrase := range []string{
					"NEVER alter `generated_at` on version-only or frontmatter-only refreshes",
					"always update `generated_at` whenever modifying an existing specialist's Markdown body",
				} {
					if !strings.Contains(rendered, phrase) {
						t.Errorf("brief(%s) missing hard-rule phrase %q", tc.name, phrase)
					}
				}
			})
		}
	})
}
