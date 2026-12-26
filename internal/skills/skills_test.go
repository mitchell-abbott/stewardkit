package skills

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
	"sync"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/testutil"
)

func writeSkillFixture(t *testing.T, root, relDir, name, description, rawContent string) string {
	t.Helper()
	skillDir := filepath.Join(root, filepath.FromSlash(relDir))
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", skillDir, err)
	}
	skillMD := filepath.Join(skillDir, "SKILL.md")
	content := rawContent
	if content == "" {
		var lines []string
		lines = append(lines, "---")
		if name != "" {
			lines = append(lines, "name: "+name)
		}
		if description != "" {
			lines = append(lines, "description: "+description)
		}
		heading := name
		if heading == "" {
			heading = filepath.Base(skillDir)
		}
		lines = append(lines, "---", "", "# "+heading, "")
		content = strings.Join(lines, "\n")
	}
	if err := os.WriteFile(skillMD, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", skillMD, err)
	}
	return skillMD
}

func runGitCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
}

func initGitRepo(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	cmd := exec.Command("git", "init", "-b", "main", dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v\n%s", err, string(out))
	}
	runGitCmd(t, dir, "config", "user.email", "t@example.invalid")
	runGitCmd(t, dir, "config", "user.name", "Test User")
	runGitCmd(t, dir, "config", "commit.gpgsign", "false")
}

func TestParseFrontmatterVariantsAndEdgeCases(t *testing.T) {
	// Folded with BOM + CRLF
	folded := ParseFrontmatter("\ufeff---\r\nname: folded-skill\r\ndescription: >-\r\n  First folded line\r\n  second folded line.\r\n\r\n  Second paragraph.\r\ntags:\r\n  - security\r\n  - audit\r\n---\r\n# Body\r\n")
	if folded == nil {
		t.Fatal("expected valid folded frontmatter")
	}
	if folded["name"] != "folded-skill" {
		t.Fatalf("name = %q, want folded-skill", folded["name"])
	}
	if folded["description"] != "First folded line second folded line.\nSecond paragraph." {
		t.Fatalf("description = %q", folded["description"])
	}

	// Literal block with indented '  ---' divider inside scalar (must not close frontmatter)
	lit := ParseFrontmatter("---\nname: divider\ndescription: |\n  above\n  ---\n  below\n---\n# Body\n")
	if lit == nil || lit["name"] != "divider" || lit["description"] != "above\n---\nbelow" {
		t.Fatalf("unexpected literal parse: %#v", lit)
	}

	// Lone CR line endings
	crOnly := ParseFrontmatter("---\rname: cr-skill\rdescription: Handles CR\r---\r# Body")
	if crOnly == nil || crOnly["name"] != "cr-skill" || crOnly["description"] != "Handles CR" {
		t.Fatalf("unexpected CR-only parse: %#v", crOnly)
	}

	// Plain indented continuation & comments
	cont := ParseFrontmatter("---\n# comment\nname: cont-skill\ndescription: First part\n  second part\n---\n")
	if cont == nil || cont["description"] != "First part second part" {
		t.Fatalf("unexpected continuation parse: %#v", cont)
	}

	// Single quotes, escaped '', double quotes, and YAML 1.2 32-bit Unicode escapes
	assertFrontmatterFields(t, "quotes",
		"---\nname: 'single-quoted'\nsgl: 'Architect''s toolkit'\ndbl: \"Handles \\\"quoted\\\" & single's values\"\ndesc_unicode: \"Valid Unicode escape \\U0001F680 launch\"\ndesc_esc: \"\\\\uD800 literal\"\n---\n",
		map[string]string{
			"sgl":          "Architect's toolkit",
			"dbl":          `Handles "quoted" & single's values`,
			"desc_unicode": "Valid Unicode escape 🚀 launch",
			"desc_esc":     `\uD800 literal`,
		},
	)

	// YAML aliases are never expanded (zero alias-bomb amplification)
	aliased := ParseFrontmatter("---\nanchor: &a base-val\nname: safe-skill\ndescription: *a\n---\n")
	if aliased == nil || aliased["name"] != "safe-skill" || aliased["description"] != "" {
		t.Fatalf("expected alias value unexpanded (empty), got %#v", aliased)
	}

	// Valid empty frontmatter returns non-nil empty map
	emptyFM := ParseFrontmatter("---\n---\n# Body\n")
	if emptyFM == nil || len(emptyFM) != 0 {
		t.Fatalf("emptyFM = %#v, want non-nil empty map", emptyFM)
	}

	// Missing, unclosed, malformed, or unpaired-surrogate YAML return nil
	for _, bad := range []string{
		"",
		"# No frontmatter\n",
		"---\nname: unclosed\n",
		"---\nnot a key value line\n---\n",
		"---\n: empty key\n---\n",
		"---\nname: \"surrogate-\\uD800-skill\"\n---\n",
		"---\nmulti_dbl: \"foo\" and \"bar\"\n---\n",
	} {
		if got := ParseFrontmatter(bad); got != nil {
			t.Fatalf("ParseFrontmatter(%q) = %#v, want nil", bad, got)
		}
	}
}

func assertFrontmatterFields(t *testing.T, label, input string, want map[string]string) {
	t.Helper()
	got := ParseFrontmatter(input)
	if got == nil {
		t.Fatalf("expected valid %s frontmatter", label)
	}
	for k, w := range want {
		if got[k] != w {
			t.Fatalf("%s[%q] = %q, want %q", label, k, got[k], w)
		}
	}
}

func assertWarningContainsAll(t *testing.T, warnings []string, label string, substrs ...string) {
	t.Helper()
	for _, w := range warnings {
		matched := true
		for _, sub := range substrs {
			if !strings.Contains(w, sub) {
				matched = false
				break
			}
		}
		if matched {
			return
		}
	}
	t.Fatalf("expected %s warning containing %v, got %v", label, substrs, warnings)
}

func TestDiscoverSkillsFlatNestedHermesAltDirAndManagedFiltering(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	agDir := filepath.Join(home, ".gemini", "config", "skills")
	claudeDir := filepath.Join(home, ".claude", "skills")
	hermesDir := filepath.Join(home, ".hermes", "skills")
	codexAltDir := filepath.Join(home, ".codex", "skills")
	windsurfAltDir := filepath.Join(home, ".windsurf", "skills")

	writeSkillFixture(t, agDir, "backend-architect", "agency-backend-architect", "Designs resilient backend systems", "")
	writeSkillFixture(t, claudeDir, "security/appsec-engineer", "agency-appsec-engineer", "Performs application security reviews", "")
	writeSkillFixture(t, hermesDir, "devops/k8s-helper", "hermes-k8s-helper", "Manages Kubernetes clusters", "")
	writeSkillFixture(t, codexAltDir, "codex-alt-skill", "codex-alt-skill", "Codex alt dir skill", "")
	writeSkillFixture(t, windsurfAltDir, "windsurf-alt-skill", "windsurf-alt-skill", "Windsurf alt dir skill", "")

	// Hidden directories and plain files must be skipped silently
	writeSkillFixture(t, agDir, ".hidden-skill", "hidden-skill", "Should be ignored", "")
	writeSkillFixture(t, claudeDir, ".hidden-cat/visible-sub", "hidden-cat-skill", "Should be ignored", "")
	if err := os.WriteFile(filepath.Join(agDir, "README.txt"), []byte("not a skill"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Managed skills (by dir_name and by frontmatter name)
	writeSkillFixture(t, claudeDir, installer.ManagedSkillNames[0], installer.ManagedSkillNames[0], "Managed onboarding", "")
	writeSkillFixture(t, agDir, "custom-wrapper", installer.ManagedSkillNames[1], "Managed orchestration wrapper", "")

	inv, err := DiscoverSkills(context.Background(), DiscoverOptions{
		HomeDir:        home,
		IncludeManaged: false,
	})
	if err != nil {
		t.Fatalf("DiscoverSkills failed: %v", err)
	}
	if !reflect.DeepEqual(inv.HarnessesScanned, harnesses.CanonicalIDs()) {
		t.Fatalf("HarnessesScanned = %v, want all 19 canonical harnesses", inv.HarnessesScanned)
	}
	if len(inv.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", inv.Warnings)
	}
	if inv.RequireSpecialistSkills {
		t.Fatal("expected RequireSpecialistSkills == false")
	}
	if inv.RecommendedSpecialistCatalog != config.DefaultSpecialistCatalog {
		t.Fatalf("catalog = %q", inv.RecommendedSpecialistCatalog)
	}

	var gotNames []string
	byName := make(map[string]DiscoveredSkill)
	for _, s := range inv.Skills {
		gotNames = append(gotNames, s.Name)
		byName[s.Name] = s
	}
	wantNames := []string{
		"agency-appsec-engineer",
		"agency-backend-architect",
		"codex-alt-skill",
		"hermes-k8s-helper",
		"windsurf-alt-skill",
	}
	if !reflect.DeepEqual(gotNames, wantNames) {
		t.Fatalf("discovered names = %v, want %v", gotNames, wantNames)
	}
	if byName["agency-appsec-engineer"].Category == nil || *byName["agency-appsec-engineer"].Category != "security" {
		t.Fatalf("expected category=security, got %v", byName["agency-appsec-engineer"].Category)
	}
	if byName["hermes-k8s-helper"].Category == nil || *byName["hermes-k8s-helper"].Category != "devops" {
		t.Fatalf("expected hermes category=devops, got %v", byName["hermes-k8s-helper"].Category)
	}
	if !reflect.DeepEqual(byName["hermes-k8s-helper"].Harnesses, []string{"hermes"}) {
		t.Fatalf("hermes harnesses = %v", byName["hermes-k8s-helper"].Harnesses)
	}
	if byName["agency-backend-architect"].Category != nil {
		t.Fatalf("expected nil category for flat skill, got %v", *byName["agency-backend-architect"].Category)
	}

	// IncludeManaged: true returns managed skills flagged Managed=true
	invAll, err := DiscoverSkills(context.Background(), DiscoverOptions{
		HomeDir:        home,
		IncludeManaged: true,
	})
	if err != nil {
		t.Fatalf("DiscoverSkills(IncludeManaged) failed: %v", err)
	}
	managedFound := 0
	for _, s := range invAll.Skills {
		if s.Name == installer.ManagedSkillNames[0] || s.Name == installer.ManagedSkillNames[1] {
			if !s.Managed {
				t.Fatalf("expected %s to have Managed=true", s.Name)
			}
			managedFound++
		}
	}
	if managedFound != 2 {
		t.Fatalf("expected 2 managed skills, found %d", managedFound)
	}
}

func TestDiscoverSkillsCanonicalSymlinkDedupAndResilience(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")

	sharedCatalog := filepath.Join(tmp, "shared-catalog")
	canonicalRaw := writeSkillFixture(t, sharedCatalog, "security-auditor", "agency-security-auditor", "Audits security posture", "")
	canonicalMD, err := filepath.EvalSymlinks(canonicalRaw)
	if err != nil {
		t.Fatal(err)
	}
	sharedSource := filepath.Dir(canonicalRaw)

	linkTargets := []string{
		filepath.Join(home, ".claude", "skills", "security-auditor"),
		filepath.Join(home, ".gemini", "config", "skills", "security-auditor"),
		filepath.Join(home, ".agents", "skills", "security-auditor"),
		filepath.Join(home, ".codeium", "windsurf", "skills", "security-auditor"),
		filepath.Join(home, ".windsurf", "skills", "security-auditor"),
	}
	for _, link := range linkTargets {
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(sharedSource, link); err != nil {
			t.Fatal(err)
		}
	}

	inv, err := DiscoverSkills(context.Background(), DiscoverOptions{
		Harnesses: []string{"windsurf", "codex", "claude", "antigravity", "claude"},
		HomeDir:   home,
	})
	if err != nil {
		t.Fatalf("DiscoverSkills failed: %v", err)
	}
	wantScanned := []string{"antigravity", "claude", "codex", "windsurf"}
	if !reflect.DeepEqual(inv.HarnessesScanned, wantScanned) {
		t.Fatalf("HarnessesScanned = %v, want %v", inv.HarnessesScanned, wantScanned)
	}
	if len(inv.Skills) != 1 {
		t.Fatalf("expected 1 deduplicated skill, got %d", len(inv.Skills))
	}
	if inv.Skills[0].Path != canonicalMD {
		t.Fatalf("path = %q, want %q", inv.Skills[0].Path, canonicalMD)
	}
	if !reflect.DeepEqual(inv.Skills[0].Harnesses, wantScanned) {
		t.Fatalf("harnesses = %v, want %v", inv.Skills[0].Harnesses, wantScanned)
	}

	// Broken symlinks, cyclic symlinks, invalid UTF-8, short incomplete UTF-8, malformed frontmatter
	sdir := filepath.Join(home, ".claude", "skills")
	if err := os.Symlink(filepath.Join(tmp, "does-not-exist"), filepath.Join(sdir, "broken-dir")); err != nil {
		t.Fatal(err)
	}
	loopA := filepath.Join(sdir, "loop-a")
	loopB := filepath.Join(sdir, "loop-b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}
	brokenMDDir := filepath.Join(sdir, "broken-md-skill")
	if err := os.MkdirAll(brokenMDDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(tmp, "missing.md"), filepath.Join(brokenMDDir, "SKILL.md")); err != nil {
		t.Fatal(err)
	}

	badUTF8Dir := filepath.Join(sdir, "bad-utf8")
	if err := os.MkdirAll(badUTF8Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badUTF8Dir, "SKILL.md"), []byte("---\nname: bad\n---\n\xff\xfe\x00"), 0o644); err != nil {
		t.Fatal(err)
	}

	shortUTF8Dir := filepath.Join(sdir, "short-incomplete-utf8")
	if err := os.MkdirAll(shortUTF8Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shortUTF8Dir, "SKILL.md"), []byte("---\nname: short\n---\n\xe2\x82"), 0o644); err != nil {
		t.Fatal(err)
	}

	writeSkillFixture(t, sdir, "missing-fm-skill", "", "", "# No frontmatter\n")

	inv2, err := DiscoverSkills(context.Background(), DiscoverOptions{
		Harnesses: []string{"claude"},
		HomeDir:   home,
	})
	if err != nil {
		t.Fatalf("DiscoverSkills resilient scan failed: %v", err)
	}
	if len(inv2.Skills) != 2 {
		t.Fatalf("expected 2 surviving skills (security-auditor + missing-fm-skill fallback), got %v", inv2.Skills)
	}
	joined := strings.Join(inv2.Warnings, "\n")
	for _, wantSubstr := range []string{"broken-dir", "loop-a", "broken-md-skill", "bad-utf8", "short-incomplete-utf8", "frontmatter"} {
		if !strings.Contains(joined, wantSubstr) {
			t.Errorf("expected warning mentioning %q; got:\n%s", wantSubstr, joined)
		}
	}
}

func TestDiscoverSkills64KiBMultibyteUTF8TruncationSafety(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	sdir := filepath.Join(home, ".claude", "skills")

	// 1. 3-byte UTF-8 '€' straddling 65,536
	header3 := []byte("---\nname: large-euro\ndescription: Handles euro currency\n---\n")
	pad3 := make([]byte, (MaxSkillReadBytes-1)-len(header3))
	for i := range pad3 {
		pad3[i] = 'a'
	}
	if err := os.MkdirAll(filepath.Join(sdir, "large-euro"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sdir, "large-euro", "SKILL.md"), append(append(header3, pad3...), []byte("€tail")...), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. 4-byte UTF-8 '🚀' straddling 65,536
	header4 := []byte("---\nname: large-rocket\ndescription: Launches rockets\n---\n")
	pad4 := make([]byte, (MaxSkillReadBytes-2)-len(header4))
	for i := range pad4 {
		pad4[i] = 'b'
	}
	if err := os.MkdirAll(filepath.Join(sdir, "large-rocket"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sdir, "large-rocket", "SKILL.md"), append(append(header4, pad4...), []byte("🚀more")...), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Invalid 0xFF at byte 65,535 must still warn invalid UTF-8
	headerBad := []byte("---\nname: large-corrupt\ndescription: Bad tail byte\n---\n")
	padBad := make([]byte, (MaxSkillReadBytes-1)-len(headerBad))
	for i := range padBad {
		padBad[i] = 'c'
	}
	if err := os.MkdirAll(filepath.Join(sdir, "large-corrupt"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sdir, "large-corrupt", "SKILL.md"), append(append(headerBad, padBad...), []byte("\xfftrailing")...), 0o644); err != nil {
		t.Fatal(err)
	}

	inv, err := DiscoverSkills(context.Background(), DiscoverOptions{
		Harnesses: []string{"claude"},
		HomeDir:   home,
	})
	if err != nil {
		t.Fatalf("DiscoverSkills failed: %v", err)
	}
	if len(inv.Skills) != 2 || inv.Skills[0].Name != "large-euro" || inv.Skills[1].Name != "large-rocket" {
		t.Fatalf("unexpected skills: %+v", inv.Skills)
	}
	if len(inv.Warnings) != 1 || !strings.Contains(inv.Warnings[0], "large-corrupt") || !strings.Contains(inv.Warnings[0], "invalid UTF-8") {
		t.Fatalf("unexpected warnings: %v", inv.Warnings)
	}
}

func TestMatchSkillsRankingPrefixBoundariesStopwordsAndDeterminism(t *testing.T) {
	makeSkill := func(name, desc, category string) DiscoveredSkill {
		var cat *string
		if category != "" {
			c := category
			cat = &c
		}
		return DiscoveredSkill{
			Name:        name,
			DirName:     name,
			Category:    cat,
			Description: desc,
			Path:        "/skills/" + name + "/SKILL.md",
			Harnesses:   []string{"claude"},
		}
	}

	inv := &SkillsInventory{
		Skills: []DiscoveredSkill{
			makeSkill("agency-api-tester", "Expert API testing and contract validation specialist", "testing"),
			makeSkill("agency-backend-architect", "Senior backend architecture specialist with security best practices", "engineering"),
			makeSkill("agency-code-reviewer", "Expert code review specialist focusing on correctness and maintainability", "engineering"),
			makeSkill("agency-cpp-specialist", "Systems developer proficient in C++, C#, CI/CD pipelines, and Node.js", "engineering"),
			makeSkill("agency-rapid-prototyper", "Builds fast MVP prototypes and quick proof-of-concept demos", "engineering"),
			makeSkill("agency-security-auditor", "Security compliance auditor performing threat modeling and audit checks", "security"),
			makeSkill("agency-security-ops", "Cloud security operations engineer", "operations"),
			makeSkill("alpha-tied", "Specialized widget handler for the platform", ""),
			makeSkill("beta-tied", "Specialized widget handler for the platform", ""),
			makeSkill("greenhouse-keeper", "Manages the apiculture greenhouse and tends the goblin fern", ""),
		},
		HarnessesScanned:             []string{"claude"},
		RecommendedSpecialistCatalog: config.DefaultSpecialistCatalog,
		OrchestrationMode:            "auto",
	}

	// 1. Multi-word coverage bonus
	auditMatches, err := MatchSkills("security audit", inv, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(auditMatches) < 2 || auditMatches[0].Skill.Name != "agency-security-auditor" {
		t.Fatalf("unexpected audit matches: %+v", auditMatches)
	}
	if !reflect.DeepEqual(auditMatches[0].MatchedTokens, []string{"security", "audit"}) {
		t.Fatalf("matched_tokens = %v", auditMatches[0].MatchedTokens)
	}
	if auditMatches[0].Score <= auditMatches[1].Score {
		t.Fatalf("expected top score > second score: %v <= %v", auditMatches[0].Score, auditMatches[1].Score)
	}

	// 2. Prefix/stem matching
	revMatches, err := MatchSkills("review", inv, 3)
	if err != nil || len(revMatches) == 0 || revMatches[0].Skill.Name != "agency-code-reviewer" {
		t.Fatalf("review matches = %+v, err=%v", revMatches, err)
	}
	archMatches, err := MatchSkills("architecture", inv, 3)
	if err != nil || len(archMatches) == 0 || archMatches[0].Skill.Name != "agency-backend-architect" {
		t.Fatalf("arch matches = %+v, err=%v", archMatches, err)
	}

	// 3. Short phrase boundary guard: 'api' matches api-tester, NOT rapid-prototyper or apiculture
	apiMatches, err := MatchSkills("the api", inv, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(apiMatches) != 1 || apiMatches[0].Skill.Name != "agency-api-tester" {
		t.Fatalf("api matches = %+v, want only agency-api-tester", apiMatches)
	}
	goMatches, err := MatchSkills("the go", inv, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(goMatches) != 0 {
		t.Fatalf("expected 0 matches for 'the go' against 'goblin', got %+v", goMatches)
	}

	// 4. Special symbols and compounds
	for _, q := range []string{"c++", "c#", "ci/cd", "node.js"} {
		m, err := MatchSkills(q, inv, 3)
		if err != nil || len(m) == 0 || m[0].Skill.Name != "agency-cpp-specialist" {
			t.Fatalf("query %q -> %+v, err=%v", q, m, err)
		}
	}

	// 5. Stopwords & all-stopword fallback
	withStop, err := MatchSkills("the security for an audit", inv, 3)
	if err != nil || len(withStop) == 0 || withStop[0].Skill.Name != "agency-security-auditor" {
		t.Fatalf("withStop = %+v, err=%v", withStop, err)
	}
	allStop, err := MatchSkills("the", inv, 5)
	if err != nil || len(allStop) != 3 {
		t.Fatalf("allStop = %+v, err=%v", allStop, err)
	}

	// 6. Deterministic tie-breaking & limit cap
	tied, err := MatchSkills("widget handler", inv, 2)
	if err != nil || len(tied) != 2 || tied[0].Skill.Name != "alpha-tied" || tied[1].Skill.Name != "beta-tied" {
		t.Fatalf("tied = %+v, err=%v", tied, err)
	}
	if tied[0].Score != tied[1].Score {
		t.Fatalf("expected tied scores, got %v vs %v", tied[0].Score, tied[1].Score)
	}
	capped, err := MatchSkills("widget handler", inv, 1)
	if err != nil || len(capped) != 1 || capped[0].Skill.Name != "alpha-tied" {
		t.Fatalf("capped = %+v, err=%v", capped, err)
	}

	// 7. Zero-match & punctuation-only
	if m, err := MatchSkills("quantum underwater basket weaving", inv, 5); err != nil || len(m) != 0 {
		t.Fatalf("expected empty matches, got %+v, err=%v", m, err)
	}
	if m, err := MatchSkills("---", inv, 5); err != nil || len(m) != 0 {
		t.Fatalf("expected empty matches for punctuation, got %+v, err=%v", m, err)
	}
}

func TestValidationErrors(t *testing.T) {
	tmp := t.TempDir()
	emptyInv := &SkillsInventory{HarnessesScanned: []string{"claude"}}

	if _, err := DiscoverSkills(context.Background(), DiscoverOptions{Harnesses: []string{"bogus"}, HomeDir: tmp}); err == nil || !strings.Contains(err.Error(), "unknown harness") {
		t.Fatalf("expected unknown harness error, got %v", err)
	}
	if _, err := DiscoverSkills(context.Background(), DiscoverOptions{Harnesses: []string{}, HomeDir: tmp}); err == nil || !strings.Contains(err.Error(), "at least one harness") {
		t.Fatalf("expected at least one harness error, got %v", err)
	}
	if _, err := DiscoverSkills(context.Background(), DiscoverOptions{RepoRoot: filepath.Join(tmp, "missing"), HomeDir: tmp}); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("expected does not exist error, got %v", err)
	}
	plain := filepath.Join(tmp, "plain.txt")
	if err := os.WriteFile(plain, []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := DiscoverSkills(context.Background(), DiscoverOptions{RepoRoot: plain, HomeDir: tmp}); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("expected not a directory error, got %v", err)
	}

	if _, err := MatchSkills("   ", emptyInv, 5); err == nil || !strings.Contains(err.Error(), "non-empty") {
		t.Fatalf("expected non-empty query error, got %v", err)
	}
	if _, err := MatchSkills("security", emptyInv, 0); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("expected limit error, got %v", err)
	}
	if _, err := MatchSkillsFromPaths([]string{"src/app.py"}, emptyInv, MatchFromPathsOptions{Limit: 0}); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("expected limit error, got %v", err)
	}

	var se *SkillsError
	_, err := MatchSkills("", emptyInv, 5)
	if !errors.As(err, &se) {
		t.Fatalf("expected *SkillsError, got %T", err)
	}

	t.Run("RenderTailorBriefValidationCommand", func(t *testing.T) {
		pkt := &RepoContextPacket{
			RepoCacheID: "deadbeef01",
			Policy:      RepoPolicyCues{Mode: config.ModeProject, Profile: "strict"},
			Fingerprint: TailorFingerprint{
				StewardKitVersion: "2.0.0",
				StackManifestHash: "1111111111111111",
				RulesHash:         "2222222222222222",
			},
		}
		target := "/tmp/cache dir/stewardkit/tailored/deadbeef01/auditor/SKILL.md"
		brief, err := RenderTailorBrief(TailorBriefOptions{
			Domain:     "auditor",
			Context:    pkt,
			Storage:    TailoredStorageCache,
			TargetPath: target,
		})
		if err != nil {
			t.Fatalf("RenderTailorBrief: %v", err)
		}
		want := "stewardkit skills validate --domain auditor -- '" + target + "'"
		if !strings.Contains(brief, want) {
			t.Errorf("RenderTailorBrief missing quoted validation command %q:\n%s", want, brief)
		}
		noTarget, err := RenderTailorBrief(TailorBriefOptions{
			Domain:  "coordinator",
			Context: pkt,
			Storage: TailoredStorageCache,
		})
		if err != nil {
			t.Fatalf("RenderTailorBrief(no target): %v", err)
		}
		wantPlaceholder := "stewardkit skills validate --domain coordinator -- <target-skill-path>"
		if !strings.Contains(noTarget, wantPlaceholder) {
			t.Errorf("RenderTailorBrief(no target) missing placeholder command %q", wantPlaceholder)
		}

		// T2: filter SKILL.md entries (including Windows-separator paths) from ChangedFiles;
		// omit Section 3 and keep sequential headings when TaskDesc == "" and only SKILL.md changed.
		mixedBrief, err := RenderTailorBrief(TailorBriefOptions{
			Domain:  "backend",
			Context: pkt,
			Storage: TailoredStorageCache,
			ChangedFiles: []string{
				"internal/app/run.go",
				".stewardkit/specialists/backend/SKILL.md",
				`skills\steward-orchestrate\skill.md`,
			},
		})
		if err != nil {
			t.Fatalf("RenderTailorBrief(mixed ChangedFiles): %v", err)
		}
		if !strings.Contains(mixedBrief, "internal/app/run.go") {
			t.Errorf("mixed brief dropped non-SKILL.md file:\n%s", mixedBrief)
		}
		if strings.Contains(mixedBrief, ".stewardkit/specialists/backend/SKILL.md") || strings.Contains(mixedBrief, `skills\steward-orchestrate\skill.md`) {
			t.Errorf("mixed brief leaked SKILL.md entry into ChangedFiles:\n%s", mixedBrief)
		}
		onlySkillBrief, err := RenderTailorBrief(TailorBriefOptions{
			Domain:  "backend",
			Context: pkt,
			Storage: TailoredStorageCache,
			ChangedFiles: []string{
				".stewardkit/specialists/backend/SKILL.md",
				`C:\repo\skills\steward-sweep\SKILL.MD`,
			},
		})
		if err != nil {
			t.Fatalf("RenderTailorBrief(only SKILL.md ChangedFiles): %v", err)
		}
		if strings.Contains(onlySkillBrief, "Active Task & Branch Focus Overlay") {
			t.Errorf("expected Active Task & Branch Focus Overlay omitted when only SKILL.md changed:\n%s", onlySkillBrief)
		}
		if !strings.Contains(onlySkillBrief, "## 3. Embedded Domain Blueprint Rubric") {
			t.Errorf("expected sequential heading '## 3. Embedded Domain Blueprint Rubric' when overlay omitted:\n%s", onlySkillBrief)
		}
	})
}

func TestInferDomainsAndOrchestrationModeMatrix(t *testing.T) {
	paths := []string{
		".github/workflows/ci.yml",
		"scripts/release.py",
		"Dockerfile.prod",
		"Makefile",
		"charts/app/values.yaml",
		"docs/guide.md",
		"README.md",
		"tests/test_app.py",
		"src/widget.spec.ts",
		"src/App.tsx",
		"styles/main.scss",
		"vite.config.ts",
		"tauri.conf.json",
		"migrations/001_init.sql",
		"prisma/schema.prisma",
		"ios/AppDelegate.swift",
		"android/MainActivity.kt",
		"app/src/main/res/layout-land/activity_main.xml",
		"scenes/player.gd",
		"shaders/water.gdshader",
		"project.godot",
		"skills/custom-skill/SKILL.md",
		"src/server.py",
		"cmd/worker.go",
	}

	inferred := InferDomainsFromPaths(paths, InferDomainsOptions{
		SecuritySensitive:    true,
		SecurityFiles:        []string{".github/workflows/ci.yml"},
		PerformanceSensitive: true,
		PerformanceFiles:     []string{"migrations/001_init.sql"},
		IncludeGitWorkflow:   true,
		IncludeTriage:        true,
	})

	gotOrder := make([]string, len(inferred))
	byDom := make(map[string]InferredDomain, len(inferred))
	for i, d := range inferred {
		gotOrder[i] = d.Domain
		byDom[d.Domain] = d
	}
	wantOrder := []string{
		"devops",
		"documentation",
		"testing",
		"systems-cli",
		"desktop",
		"frontend",
		"database",
		"mobile",
		"game-dev",
		"prompt-engineering",
		"backend",
		"code-review",
		"security-audit",
		"performance-audit",
		"git-workflow",
		"triage",
	}
	if !reflect.DeepEqual(gotOrder, wantOrder) {
		t.Fatalf("domain order = %v, want %v", gotOrder, wantOrder)
	}

	// Companion & language parity checks: vite.config.ts -> frontend; tauri.conf.json -> desktop; cmd/worker.go -> systems-cli; charts/app/values.yaml -> devops; layout-land XML -> mobile
	if !contains(byDom["frontend"].Files, "vite.config.ts") {
		t.Fatalf("expected vite.config.ts in frontend: %v", byDom["frontend"].Files)
	}
	if !contains(byDom["desktop"].Files, "tauri.conf.json") {
		t.Fatalf("expected tauri.conf.json in desktop: %v", byDom["desktop"].Files)
	}
	if !contains(byDom["systems-cli"].Files, "cmd/worker.go") {
		t.Fatalf("expected cmd/worker.go in systems-cli: %v", byDom["systems-cli"].Files)
	}
	if !contains(byDom["devops"].Files, "charts/app/values.yaml") {
		t.Fatalf("expected Helm values.yaml in devops: %v", byDom["devops"].Files)
	}
	if !contains(byDom["mobile"].Files, "app/src/main/res/layout-land/activity_main.xml") {
		t.Fatalf("expected Android layout XML in mobile: %v", byDom["mobile"].Files)
	}
	if !contains(byDom["game-dev"].Files, "project.godot") {
		t.Fatalf("expected project.godot in game-dev: %v", byDom["game-dev"].Files)
	}

	// Orchestration mode x require_specialist_skills pause_required matrix
	skills := []DiscoveredSkill{
		{Name: "agency-backend-architect", DirName: "backend-architect", Description: "Backend software architecture engineering", Path: "/b/SKILL.md", Harnesses: []string{"claude"}},
		{Name: "agency-code-reviewer", DirName: "code-reviewer", Description: "Code reviewer review correctness", Path: "/c/SKILL.md", Harnesses: []string{"claude"}},
	}

	matrix := []struct {
		mode      string
		require   bool
		wantPause bool
	}{
		{"subagents", true, true},
		{"auto", true, true},
		{"single-agent", true, false},
		{"subagents", false, false},
		{"auto", false, false},
		{"single-agent", false, false},
	}

	for _, tc := range matrix {
		// Legacy tailor_missing = "off" enforces require_specialist_skills pause when unmatched.
		invOff := &SkillsInventory{
			Skills:                       skills,
			HarnessesScanned:             []string{"claude"},
			RequireSpecialistSkills:      tc.require,
			RecommendedSpecialistCatalog: config.DefaultSpecialistCatalog,
			OrchestrationMode:            tc.mode,
			HasSpecialistsConfig:         true,
			TailorMissing:                "off",
		}
		routingOff, err := MatchSkillsFromPaths([]string{"src/server.py", "scenes/player.gd"}, invOff, MatchFromPathsOptions{
			Limit: 2,
		})
		if err != nil {
			t.Fatalf("off mode=%s require=%v err=%v", tc.mode, tc.require, err)
		}
		if !reflect.DeepEqual(routingOff.UnmatchedDomains, []string{"game-dev"}) {
			t.Fatalf("unmatched = %v, want [game-dev]", routingOff.UnmatchedDomains)
		}
		if routingOff.PauseRequired != tc.wantPause {
			t.Errorf("off mode=%s require=%v: PauseRequired=%v, want %v", tc.mode, tc.require, routingOff.PauseRequired, tc.wantPause)
		}

		// Default v1.1.0 tailor_missing = "auto" emits tailor_required without pausing on unmatched domains.
		invAuto := &SkillsInventory{
			Skills:                       skills,
			HarnessesScanned:             []string{"claude"},
			RequireSpecialistSkills:      tc.require,
			RecommendedSpecialistCatalog: config.DefaultSpecialistCatalog,
			OrchestrationMode:            tc.mode,
		}
		routingAuto, err := MatchSkillsFromPaths([]string{"src/server.py", "scenes/player.gd"}, invAuto, MatchFromPathsOptions{
			Limit: 2,
		})
		if err != nil {
			t.Fatalf("auto mode=%s require=%v err=%v", tc.mode, tc.require, err)
		}
		if routingAuto.PauseRequired {
			t.Errorf("auto mode=%s require=%v: expected PauseRequired=false for auto-tailor, got true", tc.mode, tc.require)
		}
		if len(routingAuto.TailorRequiredDomains) != 1 || routingAuto.TailorRequiredDomains[0].Domain != "game-dev" {
			t.Errorf("auto mode=%s: expected game-dev in TailorRequiredDomains, got %+v", tc.mode, routingAuto.TailorRequiredDomains)
		}
	}

	t.Run("mts and cts source files match backend domain", func(t *testing.T) {
		mtsPaths := []string{"src/server.mts", "src/worker.cts"}
		got := InferDomainsFromPaths(mtsPaths, InferDomainsOptions{})
		var backendDom *InferredDomain
		for i := range got {
			if got[i].Domain == "backend" {
				backendDom = &got[i]
				break
			}
		}
		if backendDom == nil {
			t.Fatalf("InferDomainsFromPaths(%v) missing backend domain: %+v", mtsPaths, got)
		}
		if !reflect.DeepEqual(backendDom.Files, mtsPaths) {
			t.Errorf("backend Files = %v, want %v", backendDom.Files, mtsPaths)
		}
	})
}

func TestMatchSkillsFromDiffEndToEndAndAuditToggles(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	sdir := filepath.Join(home, ".claude", "skills")

	writeSkillFixture(t, sdir, "backend-architect", "agency-backend-architect", "Backend software architecture engineering expert", "")
	writeSkillFixture(t, sdir, "code-reviewer", "agency-code-reviewer", "Code reviewer review correctness expert", "")
	writeSkillFixture(t, sdir, "appsec-engineer", "agency-appsec-engineer", "Application security audit appsec specialist", "")
	writeSkillFixture(t, sdir, "performance-benchmarker", "agency-performance-benchmarker", "Expert performance testing and optimization specialist", "")
	writeSkillFixture(t, sdir, "devops-automator", "agency-devops-automator", "Devops ci cd github actions automation engineer", "")
	writeSkillFixture(t, sdir, "git-workflow-master", "agency-git-workflow-master", "Expert in git workflow branching commits and pull requests", "")
	writeSkillFixture(t, sdir, "reality-checker", "agency-reality-checker", "Evidence verification qa reality checker specialist", "")

	repo := filepath.Join(tmp, "repo")
	initGitRepo(t, repo)

	writeConfig := func(profile, mode string, requireSkills, secAudit, perfAudit bool) {
		cfg, err := config.DefaultConfigForProfile(profile)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Harnesses = []string{"claude"}
		cfg.OrchestrationMode = mode
		cfg.RequireSpecialistSkills = requireSkills
		cfg.Bar.SecurityAudit = secAudit
		cfg.Bar.PerformanceAudit = perfAudit
		cfg.Bar.RequireTestsDocParity = false
		cfg.Hygiene.MinFreeDiskGB = 0
		cfg.Specialists.TailorMissing = "off"
		if _, err := config.WriteConfig(repo, cfg, false); err != nil {
			t.Fatal(err)
		}
	}

	writeConfig("standard", "subagents", true, true, true)
	if err := os.MkdirAll(filepath.Join(repo, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "src", "app.py"), []byte("X = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "docs", "findings.md"), []byte("# Findings\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repo, "add", "-A")
	runGitCmd(t, repo, "commit", "-m", "initial")
	runGitCmd(t, repo, "checkout", "-b", "feat/routing")

	// Committed changes: backend + CI workflow (sec) + query_engine.py (perf) + exempt findings.md (with subprocess!)
	if err := os.WriteFile(filepath.Join(repo, "src", "app.py"), []byte("X = 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, ".github", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".github", "workflows", "ci.yml"), []byte("name: CI\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "src", "query_engine.py"), []byte("import re\nPAT = re.compile(r'abc')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "docs", "findings.md"), []byte("# Findings\n- subprocess.run(['id'])\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repo, "add", "-A")
	runGitCmd(t, repo, "commit", "-m", "feature changes")

	// Uncommitted working tree change in unmatched domain (game-dev)
	if err := os.MkdirAll(filepath.Join(repo, "scenes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "scenes", "level.gd"), []byte("extends Node\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Committed-only: all domains matched, pause_required = false, exempt excluded
	pathsCommitted, routingCommitted, inv, err := MatchSkillsFromDiff(context.Background(), repo, MatchFromDiffOptions{
		HomeDir:            home,
		IncludeWorkingTree: Bool(false),
	})
	if err != nil {
		t.Fatalf("MatchSkillsFromDiff committed failed: %v", err)
	}
	if contains(pathsCommitted, "docs/findings.md") {
		t.Fatalf("exempt docs/findings.md must be excluded: %v", pathsCommitted)
	}
	if contains(pathsCommitted, "scenes/level.gd") {
		t.Fatalf("working tree file should be excluded: %v", pathsCommitted)
	}
	if routingCommitted.PauseRequired {
		t.Fatalf("expected PauseRequired=false, unmatched=%v", routingCommitted.UnmatchedDomains)
	}
	if routingCommitted.BaseRef == nil || *routingCommitted.BaseRef != "main" {
		t.Fatalf("base_ref = %v, want main", routingCommitted.BaseRef)
	}
	domSet := make(map[string]DomainSkillMatch)
	for _, d := range routingCommitted.Domains {
		domSet[d.Domain] = d
	}
	for _, wantDom := range []string{"devops", "backend", "code-review", "security-audit", "performance-audit", "git-workflow", "triage"} {
		if _, ok := domSet[wantDom]; !ok {
			t.Errorf("missing expected domain %q in %v", wantDom, domSet)
		}
	}
	if domSet["performance-audit"].Matches[0].Skill.Name != "agency-performance-benchmarker" {
		t.Fatalf("unexpected perf match: %+v", domSet["performance-audit"].Matches)
	}

	// 2. Including working tree: game-dev unmatched -> pause_required = true; check JSON shape
	pathsWT, routingWT, invWT, err := MatchSkillsFromDiff(context.Background(), repo, MatchFromDiffOptions{
		HomeDir:            home,
		IncludeWorkingTree: Bool(true),
	})
	if err != nil {
		t.Fatalf("MatchSkillsFromDiff WT failed: %v", err)
	}
	if !contains(pathsWT, "scenes/level.gd") {
		t.Fatalf("expected scenes/level.gd in %v", pathsWT)
	}
	if !reflect.DeepEqual(routingWT.UnmatchedDomains, []string{"game-dev"}) {
		t.Fatalf("unmatched = %v, want [game-dev]", routingWT.UnmatchedDomains)
	}
	if !routingWT.PauseRequired {
		t.Fatal("expected PauseRequired=true in subagents mode")
	}

	// Verify exact JSON payload keys for list, match, and from-diff
	listBytes, err := json.Marshal(inv.ToListJSONPayload())
	if err != nil {
		t.Fatal(err)
	}
	var listMap map[string]any
	if err := json.Unmarshal(listBytes, &listMap); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"ok", "count", "harnesses_scanned", "orchestration_mode", "require_specialist_skills", "recommended_specialist_catalog", "warnings", "skills"} {
		if _, ok := listMap[key]; !ok {
			t.Errorf("skills list JSON missing key %q", key)
		}
	}

	diffBytes, err := json.Marshal(ToDiffMatchJSONPayload(3, pathsWT, routingWT, invWT))
	if err != nil {
		t.Fatal(err)
	}
	var diffMap map[string]any
	if err := json.Unmarshal(diffBytes, &diffMap); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"ok", "mode", "base_ref", "limit", "files", "harnesses_scanned", "warnings", "domains", "unmatched_domains", "require_specialist_skills", "recommended_specialist_catalog", "pause_required", "orchestration_mode"} {
		if _, ok := diffMap[key]; !ok {
			t.Errorf("skills match --from-diff JSON missing key %q", key)
		}
	}

	// 3. Light profile omits triage, single-agent mode omits git-workflow + triage and never pauses
	writeConfig("light", "single-agent", true, false, false)
	_, routingSingle, _, err := MatchSkillsFromDiff(context.Background(), repo, MatchFromDiffOptions{
		HomeDir:            home,
		IncludeWorkingTree: Bool(true),
	})
	if err != nil {
		t.Fatalf("MatchSkillsFromDiff single-agent failed: %v", err)
	}
	if routingSingle.PauseRequired {
		t.Fatal("single-agent mode must never set PauseRequired=true")
	}
	for _, d := range routingSingle.Domains {
		if d.Domain == "security-audit" || d.Domain == "performance-audit" || d.Domain == "git-workflow" || d.Domain == "triage" {
			t.Errorf("unexpected domain %q when audit toggles off and single-agent+light", d.Domain)
		}
	}

	// 4. Invalid option-like base ref fails closed
	if _, _, _, err := MatchSkillsFromDiff(context.Background(), repo, MatchFromDiffOptions{
		BaseRef: String("--evil"),
		HomeDir: home,
	}); err == nil || !strings.Contains(err.Error(), "invalid base ref") {
		t.Fatalf("expected invalid base ref error, got %v", err)
	}

	// 5. GATE-13: MatchSkillsFromDiff honors security_audit_mode ("always"/"off"),
	// security_audit_paths, and performance_audit_paths.
	t.Run("gate13_audit_modes_and_paths", func(t *testing.T) {
		writeSkillFile := func(t *testing.T, p, content string) {
			t.Helper()
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
			}
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatalf("write %s: %v", p, err)
			}
		}
		gRepo := t.TempDir()
		initGitRepo(t, gRepo)
		writeSkillFile(t, filepath.Join(gRepo, "pkg", "hello.go"), "package pkg\n\nfunc Hello() string { return \"a\" }\n")
		runGitCmd(t, gRepo, "add", "-A")
		runGitCmd(t, gRepo, "commit", "-m", "init")
		runGitCmd(t, gRepo, "checkout", "-b", "feat/gate13-routing")
		writeSkillFile(t, filepath.Join(gRepo, "pkg", "hello.go"), "package pkg\n\nfunc Hello() string { return \"b\" }\n")
		runGitCmd(t, gRepo, "add", "-A")
		runGitCmd(t, gRepo, "commit", "-m", "benign edit")

		writeBarTOML := func(barBody string) {
			t.Helper()
			writeSkillFile(t, filepath.Join(gRepo, ".stewardkit.toml"),
				"[stewardkit]\nschema_version = 1\nprofile = \"standard\"\norchestration_mode = \"subagents\"\n\n[stewardkit.git]\ndefault_branch = \"main\"\n\n[stewardkit.bar]\n"+barBody,
			)
		}
		hasDomain := func(r DiffSkillRouting, name string) bool {
			for _, d := range r.Domains {
				if d.Domain == name {
					return true
				}
			}
			return false
		}

		// security_audit_mode = "always" binds security-audit on benign diff.
		writeBarTOML("security_audit_mode = \"always\"\nperformance_audit_mode = \"auto\"\n")
		_, rAlways, _, err := MatchSkillsFromDiff(context.Background(), gRepo, MatchFromDiffOptions{
			HomeDir:            home,
			IncludeWorkingTree: Bool(false),
		})
		if err != nil {
			t.Fatalf("MatchSkillsFromDiff(always): %v", err)
		}
		if !hasDomain(rAlways, "security-audit") {
			t.Errorf("expected security-audit domain under security_audit_mode=always, got %+v", rAlways.Domains)
		}

		// security_audit_paths & performance_audit_paths bind their domains on matching paths.
		writeBarTOML("security_audit_mode = \"auto\"\nperformance_audit_mode = \"auto\"\nsecurity_audit_paths = [\"pkg/hello.go\"]\nperformance_audit_paths = [\"pkg/*.go\"]\n")
		_, rPaths, _, err := MatchSkillsFromDiff(context.Background(), gRepo, MatchFromDiffOptions{
			HomeDir:            home,
			IncludeWorkingTree: Bool(false),
		})
		if err != nil {
			t.Fatalf("MatchSkillsFromDiff(audit_paths): %v", err)
		}
		if !hasDomain(rPaths, "security-audit") || !hasDomain(rPaths, "performance-audit") {
			t.Errorf("expected security-audit and performance-audit from configured paths, got %+v", rPaths.Domains)
		}

		// security_audit_mode = "off" suppresses security-audit even when a security path is configured/changed.
		writeSkillFile(t, filepath.Join(gRepo, "pkg", "auth_token.go"), "package pkg\n\nfunc Verify() bool { return true }\n")
		runGitCmd(t, gRepo, "add", "pkg/auth_token.go")
		runGitCmd(t, gRepo, "commit", "-m", "add auth file")
		writeBarTOML("security_audit_mode = \"off\"\nperformance_audit_mode = \"off\"\nsecurity_audit_paths = [\"pkg/**\"]\n")
		_, rOff, _, err := MatchSkillsFromDiff(context.Background(), gRepo, MatchFromDiffOptions{
			HomeDir:            home,
			IncludeWorkingTree: Bool(false),
		})
		if err != nil {
			t.Fatalf("MatchSkillsFromDiff(off): %v", err)
		}
		if hasDomain(rOff, "security-audit") || hasDomain(rOff, "performance-audit") {
			t.Errorf("mode=off must suppress audit domains, got %+v", rOff.Domains)
		}
	})

	t.Run("PRE130B_SEC6_CoreIgnorecaseMonorepoScopeParity", func(t *testing.T) {
		ctx := context.Background()
		writeSkillFile := func(t *testing.T, p, content string) {
			t.Helper()
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
			}
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatalf("write %s: %v", p, err)
			}
		}
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		mono := filepath.Join(tmp, "mono")
		if err := os.MkdirAll(filepath.Join(mono, "Services", "Api"), 0o755); err != nil {
			t.Fatal(err)
		}
		runGitCmd(t, mono, "init", "-b", "main")
		runGitCmd(t, mono, "config", "user.email", "test@example.com")
		runGitCmd(t, mono, "config", "user.name", "Test")
		runGitCmd(t, mono, "config", "core.ignorecase", "true")

		tomlCfg := "[stewardkit]\nschema_version = 1\nprofile = \"standard\"\norchestration_mode = \"subagents\"\n\n[stewardkit.git]\ndefault_branch = \"main\"\n\n[stewardkit.bar]\nsecurity_audit_mode = \"auto\"\n"
		writeSkillFile(t, filepath.Join(mono, "Services", "Api", ".stewardkit.toml"), tomlCfg)
		writeSkillFile(t, filepath.Join(mono, "Services", "Api", "main.go"), "package api\n\nfunc Health() string { return \"ok\" }\n")
		runGitCmd(t, mono, "add", ".")
		runGitCmd(t, mono, "commit", "-m", "initial monorepo service")
		runGitCmd(t, mono, "checkout", "-b", "feat/icase-skills")

		authSrc := "package api\n\nimport \"crypto/subtle\"\n\nfunc VerifyToken(a, b []byte) bool {\n\treturn subtle.ConstantTimeCompare(a, b) == 1\n}\n"
		writeSkillFile(t, filepath.Join(mono, "Services", "Api", "auth.go"), authSrc)
		runGitCmd(t, mono, "add", "Services/Api/auth.go")
		runGitCmd(t, mono, "commit", "-m", "add auth verification")

		// Simulate uppercase git index prefix (Services/Api) vs lowercase on-disk repo subpath (services/api)
		// deterministically across case-insensitive (macOS/Windows) and case-sensitive (Linux) filesystems.
		subDir := filepath.Join(mono, "services", "api")
		if _, err := os.Stat(subDir); err == nil {
			// Case-insensitive FS: two-step rename so resolved on-disk path is lowercase services/api
			// while Git index/HEAD retains Services/Api.
			if err := os.Rename(filepath.Join(mono, "Services"), filepath.Join(mono, "Services_tmp")); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(mono, "Services_tmp"), filepath.Join(mono, "services")); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(mono, "services", "Api"), filepath.Join(mono, "services", "Api_tmp")); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(mono, "services", "Api_tmp"), subDir); err != nil {
				t.Fatal(err)
			}
		} else {
			// Case-sensitive FS: mirror config/files under lowercase services/api and exclude /services/
			// from untracked status so git status/diff only sees tracked Services/Api/... entries.
			writeSkillFile(t, filepath.Join(subDir, ".stewardkit.toml"), tomlCfg)
			writeSkillFile(t, filepath.Join(subDir, "main.go"), "package api\n\nfunc Health() string { return \"ok\" }\n")
			writeSkillFile(t, filepath.Join(subDir, "auth.go"), authSrc)
			writeSkillFile(t, filepath.Join(mono, ".git", "info", "exclude"), "/services/\n")
		}

		// 1. Committed change under Services/Api/auth.go discovered via :(icase,literal)services/api.
		changedCommitted, routingCommitted, _, err := MatchSkillsFromDiff(ctx, subDir, MatchFromDiffOptions{
			HomeDir:            home,
			IncludeWorkingTree: Bool(false),
		})
		if err != nil {
			t.Fatalf("MatchSkillsFromDiff(icase monorepo committed): %v", err)
		}
		if !contains(changedCommitted, "auth.go") {
			t.Fatalf("MatchSkillsFromDiff(committed) changed = %v, want auth.go", changedCommitted)
		}
		foundSec := false
		for _, d := range routingCommitted.Domains {
			if d.Domain == "security-audit" {
				foundSec = true
				break
			}
		}
		if !foundSec {
			t.Errorf("MatchSkillsFromDiff(committed) domains = %+v, want security-audit", routingCommitted.Domains)
		}

		// 2. Working-tree modification under Services/Api/main.go discovered by MatchSkillsFromDiff & CollectTailorChangedFiles.
		writeSkillFile(t, filepath.Join(mono, "Services", "Api", "main.go"), "package api\n\nfunc Health() string { return \"dirty\" }\n")
		changedWT, _, _, err := MatchSkillsFromDiff(ctx, subDir, MatchFromDiffOptions{
			HomeDir:            home,
			IncludeWorkingTree: Bool(true),
		})
		if err != nil {
			t.Fatalf("MatchSkillsFromDiff(icase monorepo wt): %v", err)
		}
		if !contains(changedWT, "auth.go") || !contains(changedWT, "main.go") {
			t.Errorf("MatchSkillsFromDiff(wt) changed = %v, want auth.go and main.go", changedWT)
		}

		loadedCfg, err := config.Load(ctx, subDir, config.LoadOptions{HomeDir: home})
		if err != nil {
			t.Fatalf("config.Load(subDir): %v", err)
		}
		tailorChanged, err := CollectTailorChangedFiles(ctx, subDir, loadedCfg, "main", true)
		if err != nil {
			t.Fatalf("CollectTailorChangedFiles(icase monorepo): %v", err)
		}
		if !contains(tailorChanged, "auth.go") || !contains(tailorChanged, "main.go") {
			t.Errorf("CollectTailorChangedFiles(icase monorepo) = %v, want auth.go and main.go", tailorChanged)
		}
	})

	t.Run("R4_8_RepoAndHomeDirErrorsRedactSecrets", func(t *testing.T) {
		ctx := context.Background()
		secretTok := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
		tmp := t.TempDir()
		missingRepo := filepath.Join(tmp, "missing-"+secretTok)
		fileRepo := filepath.Join(tmp, "file-"+secretTok)
		if err := os.WriteFile(fileRepo, []byte("not a dir"), 0o644); err != nil {
			t.Fatal(err)
		}

		assertRedactedErr := func(label string, err error) {
			t.Helper()
			if err == nil {
				t.Fatalf("R4-8 %s: expected error, got nil", label)
			}
			var sErr *SkillsError
			if !errors.As(err, &sErr) {
				t.Fatalf("R4-8 %s: expected *SkillsError, got %T (%v)", label, err, err)
			}
			if strings.Contains(err.Error(), secretTok) {
				t.Fatalf("R4-8 %s: error leaked raw secret token: %q", label, err.Error())
			}
		}

		for _, tc := range []struct {
			label string
			repo  string
		}{
			{"missing", missingRepo},
			{"regular_file", fileRepo},
		} {
			_, err := ListBlueprints(ctx, ListBlueprintsOptions{RepoRoot: tc.repo})
			assertRedactedErr("ListBlueprints/"+tc.label, err)

			_, err = MatchSkillsForPresetOrDomains(ctx, tc.repo, PresetOrDomainsMatchOptions{Preset: "arena"})
			assertRedactedErr("MatchSkillsForPresetOrDomains/"+tc.label, err)

			_, _, _, err = MatchSkillsFromDiff(ctx, tc.repo, MatchFromDiffOptions{})
			assertRedactedErr("MatchSkillsFromDiff/"+tc.label, err)

			_, err = DiscoverSkills(ctx, DiscoverOptions{RepoRoot: tc.repo})
			assertRedactedErr("DiscoverSkills/"+tc.label, err)
		}

		if runtime.GOOS != "windows" {
			validRepo := filepath.Join(tmp, "valid-repo")
			if err := os.MkdirAll(validRepo, 0o755); err != nil {
				t.Fatal(err)
			}
			loopA := filepath.Join(tmp, "loop-a-"+secretTok)
			loopB := filepath.Join(tmp, "loop-b-"+secretTok)
			if err := os.Symlink(loopB, loopA); err != nil {
				t.Skipf("os.Symlink unavailable: %v", err)
			}
			if err := os.Symlink(loopA, loopB); err != nil {
				t.Fatal(err)
			}

			_, err := ListBlueprints(ctx, ListBlueprintsOptions{RepoRoot: validRepo, HomeDir: loopA})
			assertRedactedErr("ListBlueprints/cyclic_home", err)

			_, err = MatchSkillsForPresetOrDomains(ctx, validRepo, PresetOrDomainsMatchOptions{Preset: "arena", HomeDir: loopA})
			assertRedactedErr("MatchSkillsForPresetOrDomains/cyclic_home", err)

			_, _, _, err = MatchSkillsFromDiff(ctx, validRepo, MatchFromDiffOptions{HomeDir: loopA})
			assertRedactedErr("MatchSkillsFromDiff/cyclic_home", err)

			_, err = DiscoverSkills(ctx, DiscoverOptions{HomeDir: loopA})
			assertRedactedErr("DiscoverSkills/cyclic_home", err)

			_, err = CollectTailorChangedFiles(ctx, loopA, nil, "main", true)
			assertRedactedErr("CollectTailorChangedFiles/cyclic_repo", err)
		}

		// R5-3: Invalid --base ref redacts embedded secret across MatchSkillsFromDiff and CollectTailorChangedFiles.
		gitRepo := filepath.Join(tmp, "r5-3-git")
		initGitRepo(t, gitRepo)
		if err := os.WriteFile(filepath.Join(gitRepo, "README.md"), []byte("# R5-3\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmd(t, gitRepo, "add", "README.md")
		runGitCmd(t, gitRepo, "commit", "-m", "init")
		badBase := "refs/heads/bad.." + secretTok
		_, _, _, err := MatchSkillsFromDiff(ctx, gitRepo, MatchFromDiffOptions{BaseRef: String(badBase), HomeDir: t.TempDir()})
		assertRedactedErr("MatchSkillsFromDiff/invalid_base_ref", err)
		_, err = CollectTailorChangedFiles(ctx, gitRepo, nil, badBase, true)
		assertRedactedErr("CollectTailorChangedFiles/invalid_base_ref", err)

		// R5-3: Direct *SkillsError constructors redact Msg while preserving errors.Is/Unwrap.
		directErr := newSkillsError("raw token %s", secretTok)
		assertRedactedErr("newSkillsError", directErr)
		wrappedErr := wrapSkillsError(os.ErrPermission, "wrapped %s", secretTok)
		assertRedactedErr("wrapSkillsError", wrappedErr)
		if !errors.Is(wrappedErr, os.ErrPermission) {
			t.Fatalf("R5-3 wrapSkillsError lost errors.Is(os.ErrPermission): %v", wrappedErr)
		}
	})
}

func TestDetectAuditSurfacesPathAndHunkRules(t *testing.T) {
	diff := strings.Join([]string{
		"diff --git a/src/runner.py b/src/runner.py",
		"--- a/src/runner.py",
		"+++ b/src/runner.py",
		"@@ -1,2 +1,7 @@",
		" def run(items):",
		"+    subprocess.run(['id'])",
		"+    for x in items:",
		"+        for y in items:",
		"+            items.sort()",
		"diff --git a/link_evil b/link_evil",
		"new file mode 120000",
		"index 0000000..1111111 120000",
		"--- /dev/null",
		"+++ b/link_evil",
		"@@ -0,0 +1 @@",
		"+/etc/passwd",
		"diff --git a/tests/test_perf.py b/tests/test_perf.py",
		"--- a/tests/test_perf.py",
		"+++ b/tests/test_perf.py",
		"@@ -1 +1,3 @@",
		"+for a in xs:",
		"+    for b in ys:",
	}, "\n")

	sec, perf := DetectAuditSurfaces(
		[]string{"src/OAuth2Token.py", "src/runner.py", "link_evil", "tests/test_perf.py"},
		diff,
		AuditSurfaceOptions{
			IncludeSecurity:    true,
			IncludePerformance: true,
		},
	)

	foundAuth := false
	foundSubproc := false
	foundSymlink := false
	for _, s := range sec {
		if s.Category == "auth_crypto_secrets" && s.Path == "src/OAuth2Token.py" {
			foundAuth = true
		}
		if s.Category == "shell_exec" && s.Path == "src/runner.py" {
			foundSubproc = true
		}
		if s.Category == "filesystem_symlink" && s.Path == "link_evil" {
			foundSymlink = true
		}
	}
	if !foundAuth || !foundSubproc || !foundSymlink {
		t.Fatalf("missing security triggers: auth=%v subproc=%v symlink=%v; got=%+v", foundAuth, foundSubproc, foundSymlink, sec)
	}

	foundNested := false
	for _, p := range perf {
		if p.Path == "tests/test_perf.py" {
			t.Fatalf("test file should be skipped from perf triggers: %+v", p)
		}
		if p.Category == "nested_loops_complexity" && p.Path == "src/runner.py" {
			foundNested = true
		}
	}
	if !foundNested {
		t.Fatalf("expected nested_loops_complexity trigger, got %+v", perf)
	}

	buildDiff := func(relPath string, lines ...string) string {
		var b strings.Builder
		b.WriteString("diff --git a/" + relPath + " b/" + relPath + "\n")
		b.WriteString("--- /dev/null\n+++ b/" + relPath + "\n")
		b.WriteString("@@ -0,0 +1,10 @@\n")
		for _, ln := range lines {
			b.WriteByte('+')
			b.WriteString(ln)
			b.WriteByte('\n')
		}
		return b.String()
	}

	t.Run("LP1_R1_1_lang_comments_and_block_strip", func(t *testing.T) {
		assertSecurityDiffTriggers(t, buildDiff, []secDiffCase{
			{"go_block", "src/a.go", `/* ok */ exec.Command("sh", "-c", cmd)`},
			{"go_multi_block", "src/a.go", `/* a */ /* b */ exec.Command("sh")`},
			{"ps_block", "src/a.ps1", `<# ok #> Invoke-Expression $payload`},
			{"go_star_ptr", "src/a.go", `*ptr = unsafe.Pointer(x)`},
			{"py_star_unpack", "src/a.py", `*_, out = subprocess.run(["id"])`},
			{"c_define", "src/a.c", `#define RUN(x) system(x)`},
			{"py_quote_eval", "src/a.py", `'a' + eval(user_input)`},
			{"js_quote_eval", "src/a.js", `'a' + eval(userInput)`},
			{"go_dash_exec", "src/a.go", `--i; exec.Command("id")`},
			{"lua_block_code", "src/a.lua", `--[[ ok ]] os.execute(cmd)`},
			{"lua_lvl1_code", "src/a.lua", `--[=[ ok ]=] os.execute(cmd)`},
			{"lua_lvl2_code", "src/a.lua", `--[==[ ok ]==] os.execute(cmd)`},
		})

		// Perf hunk: `--i; os.ReadFile(p)` must not be suppressed in Go.
		if hits := DetectPerformanceSurfaces(nil, buildDiff("src/a.go", `--i; os.ReadFile(p)`), ""); len(hits) == 0 {
			t.Errorf("expected perf trigger on Go `--i; os.ReadFile(p)`")
		}

		// Genuine language-accurate full-line comments stay suppressed.
		assertSecurityDiffSuppressed(t, buildDiff, []secDiffCase{
			{"go_slash", "src/a.go", `// exec.Command("sh")`},
			{"go_block", "src/a.go", `/* exec.Command("sh") */`},
			{"go_unclosed", "src/a.go", `/* unclosed exec.Command("sh")`},
			{"py_hash", "src/a.py", `# subprocess.run(["id"])`},
			{"lua_dash", "src/a.lua", `-- os.execute(cmd)`},
			{"lua_block", "src/a.lua", `--[[ os.execute(cmd) ]]`},
			{"lua_lvl1", "src/a.lua", `--[=[ os.execute(cmd) ]=]`},
			{"lua_lvl1_unclosed", "src/a.lua", `--[=[ os.execute(cmd)`},
			{"vb_quote", "src/a.vb", `' Process.Start(cmd)`},
			{"cbl_free", "src/a.cbl", `      *> CALL 'SYSTEM' USING CMD.`},
			{"cbl_fixed", "src/a.cbl", `      * CALL 'SYSTEM' USING CMD.`},
			{"ps_block", "src/a.ps1", `<# Invoke-Expression $payload #>`},
		})
	})

	t.Run("LP1_R1_3_all_5_needle_fixes", func(t *testing.T) {
		assertSecurityDiffTriggers(t, buildDiff, []secDiffCase{
			{"kt_setJSEnabled", "src/Web.kt", `webView.settings.setJavaScriptEnabled(true)`},
			{"kt_jsEnabledProp", "src/Web.kt", `webView.settings.javaScriptEnabled = true`},
			{"swift_nstask", "src/Run.swift", `let task = NSTask()`},
			{"ex_eval_quoted", "lib/a.ex", `Code.eval_quoted(ast)`},
			{"ex_eval_file", "lib/a.ex", `Code.eval_file(path)`},
			{"pl_storable_retrieve", "lib/A.pm", `my $d = Storable::retrieve($path);`},
			{"helm_hostnet_spaces", "charts/app/templates/pod.yaml", `hostNetwork:  true`},
			{"helm_hostnet_compact", "charts/app/templates/pod.yaml", `hostNetwork:true`},
			{"helm_hostnet_tab", "charts/app/templates/pod.yaml", "hostNetwork:\ttrue"},
		})
	})

	t.Run("LP1_R1_6_loop_header_precision", func(t *testing.T) {
		hasNested := func(hits []PerformanceTrigger) bool {
			for _, h := range hits {
				if h.Category == "nested_loops_complexity" {
					return true
				}
			}
			return false
		}
		// Bare `range` inside an outer loop must NOT trigger nested_loops_complexity.
		if hits := DetectPerformanceSurfaces(nil, buildDiff("src/A.cs", "foreach (var item in xs) {", "    Range slice = item.Slice;"), ""); hasNested(hits) {
			t.Errorf("C# bare Range decl falsely triggered nested_loops_complexity: %+v", hits)
		}
		if hits := DetectPerformanceSurfaces(nil, buildDiff("src/a.py", "for item in xs:", "    range = item.bounds"), ""); hasNested(hits) {
			t.Errorf("Python bare range assignment falsely triggered nested_loops_complexity: %+v", hits)
		}
		// Multiline COBOL PERFORM VARYING ... / UNTIL ... is ONE loop, not nested.
		if hits := DetectPerformanceSurfaces(nil, buildDiff("src/A.cbl", "PERFORM VARYING I FROM 1 BY 1", "    UNTIL I > 10"), ""); hasNested(hits) {
			t.Errorf("multiline COBOL PERFORM VARYING/UNTIL falsely triggered nested_loops_complexity: %+v", hits)
		}
		// Genuine nested COBOL PERFORM VARYING must still trigger.
		if hits := DetectPerformanceSurfaces(nil, buildDiff("src/A.cbl", "PERFORM VARYING I FROM 1 BY 1 UNTIL I > 10", "    PERFORM VARYING J FROM 1 BY 1 UNTIL J > 10"), ""); !hasNested(hits) {
			t.Errorf("nested COBOL PERFORM VARYING missed nested_loops_complexity: %+v", hits)
		}
	})

	t.Run("LP1_R1_7_sec_ext_dedup", func(t *testing.T) {
		for ext, rules := range extToSecurityRules {
			seen := make(map[string]bool, len(rules))
			for _, r := range rules {
				key := r.Category + "|" + r.Reason
				if seen[key] {
					t.Errorf("duplicate security rule %q registered for ext %q", key, ext)
				}
				seen[key] = true
			}
		}
	})

	t.Run("LP1_R2_sec_comment_bypass_fixes", func(t *testing.T) {
		eq65 := strings.Repeat("=", 65)
		eq128 := strings.Repeat("=", 128)

		assertSecurityDiffTriggers(t, buildDiff, []secDiffCase{
			// LP1-R2-SEC-1: Lua arbitrary long-bracket levels & overlapping closers.
			{"lua_lvl65_exec", "src/a.lua", "--[" + eq65 + "[ ok ]" + eq65 + `] os.execute(cmd)`},
			{"lua_lvl128_exec", "src/a.lua", "--[" + eq128 + "[ ok ]" + eq128 + `] os.execute(cmd)`},
			{"lua_overlap_1_exec", "src/a.lua", `--[=[ ]]=] os.execute(cmd)`},
			{"lua_overlap_2_exec", "src/a.lua", `--[==[ ]=]==] os.execute(cmd)`},
			// LP1-R2-SEC-2: PHP 8+ #[Attribute] syntax must not be stripped as `#` comment.
			{"php8_attr_shell", "src/a.php", `#[Route('/a')] shell_exec($cmd);`},
			{"php8_blk_attr_pass", "src/a.php", `/* ok */ #[Attr] passthru($cmd);`},
			// LP1-R2-SEC-3: Helm/YAML must not strip HTML `<!--` comments.
			{"helm_yaml_html_open", "charts/app/templates/pod.yaml", `<!-- {{ lookup "v1" "Secret" "default" "tok" }}`},
			{"helm_yaml_html_closed", "charts/app/templates/pod.yaml", `<!-- {{ lookup "v1" "Secret" "default" "tok" }} -->`},
			{"helm_tpl_html_open", "charts/app/templates/_helpers.tpl", `<!-- {{ lookup "v1" "Secret" "default" "tok" }}`},
			// LP1-R2-SEC-4: SQL MySQL/MariaDB executable conditional comments `/*! ... */` and `/*M! ... */`.
			{"sql_mysql_grant", "db/m.sql", `/*! GRANT ALL ON *.* TO 'u'@'%' */`},
			{"sql_mysql_ver_user", "db/m.sql", `/*!50000 CREATE USER 'b'@'%' */`},
			{"sql_blk_then_exec", "db/m.sql", `/* ok */ /*! EXECUTE IMMEDIATE 'DROP TABLE t' */`},
			{"sql_mariadb_grant", "db/m.sql", `/*M! GRANT ALL ON *.* TO 'u'@'%' */`},
			{"sql_mariadb_ver_user", "db/m.sql", `/*M!100201 CREATE USER 'b'@'%' */`},
			{"sql_blk_then_mariadb", "db/m.sql", `/* ok */ /*M! EXECUTE IMMEDIATE 'DROP TABLE t' */`},
			// LP1-R2-SEC-5: Nested `/* /* */ // */` across Rust, Kotlin, Swift, Dart, Scala.
			{"rs_nested_cmd", "src/a.rs", `/* /* */ // */ Command::new("sh")`},
			{"kt_nested_proc", "src/A.kt", `/* /* */ // */ ProcessBuilder("sh")`},
			{"swift_nested_proc", "src/A.swift", `/* /* */ // */ Process()`},
			{"dart_nested_proc", "lib/a.dart", `/* /* */ // */ Process.run("sh", [])`},
			{"scala_nested_proc", "src/A.scala", `/* /* */ // */ ProcessBuilder("sh")`},
		})

		// LP1-R2-SEC-5: WGSL nested `/* /* */ // */` followed by live shader sink.
		if hits := DetectPerformanceSurfaces(nil, buildDiff("shaders/p.wgsl", `/* /* */ // */ discard;`), ""); len(hits) == 0 {
			t.Errorf("wgsl_nested_discard: missed performance trigger on nested block comment")
		}

		assertSecurityDiffSuppressed(t, buildDiff, []secDiffCase{
			{"lua_lvl65_unclosed", "src/a.lua", "--[" + eq65 + `[ os.execute(cmd)`},
			{"php_hash_comment", "src/a.php", `# shell_exec($cmd);`},
			{"helm_yaml_hash_cmt", "charts/app/templates/pod.yaml", `# privileged: true`},
			{"sql_plain_blk_cmt", "db/m.sql", `/* GRANT ALL ON *.* TO 'u'@'%' */`},
			{"sql_dash_cmt", "db/m.sql", `-- GRANT ALL ON *.* TO 'u'@'%'`},
			{"rs_nested_unclosed", "src/a.rs", `/* /* */ Command::new("sh")`},
			{"kt_nested_unclosed", "src/A.kt", `/* /* */ ProcessBuilder("sh")`},
			{"swift_nested_unclosed", "src/A.swift", `/* /* */ Process()`},
			{"dart_nested_unclosed", "lib/a.dart", `/* /* */ Process.run("sh", [])`},
			{"scala_nested_unclosed", "src/A.scala", `/* /* */ ProcessBuilder("sh")`},
		})

		if hits := DetectPerformanceSurfaces(nil, buildDiff("shaders/p.wgsl", `/* /* */ discard;`), ""); len(hits) != 0 {
			t.Errorf("wgsl_nested_unclosed: unclosed nested comment falsely triggered perf: %+v", hits)
		}
	})

	t.Run("LP1_R3_sec_comment_hardening", func(t *testing.T) {
		assertSecurityDiffTriggers(t, buildDiff, []secDiffCase{
			// LP1-R3-2: SQL dialect-ambiguous nested `/*`.
			{"sql_pg_nested_grant", "db/m.sql", `/* /* */ -- */ GRANT ALL ON schema_app TO public;`},
			{"sql_mysql_nested_grant", "db/m.sql", `/* /* */ GRANT ALL ON *.* TO 'u'@'%';`},
			// LP1-R3-5: Multi-language templates/markdown (.vue, .svelte, .astro, .mdx, .Rmd).
			{"vue_slash_eval", "src/A.vue", `// eval(x)`},
			{"svelte_cblock_eval", "src/A.svelte", `/* eval(x) */`},
			{"astro_slash_eval", "src/A.astro", `// eval(x)`},
			{"mdx_html_eval", "docs/A.mdx", `<!-- eval(x) -->`},
			{"mdx_slash_eval", "docs/A.mdx", `// eval(x)`},
			{"rmd_heading_eval", "reports/a.Rmd", "# Title `r eval(parse(text = x))`"},
		})

		// Negative controls: genuine comments must stay suppressed.
		assertSecurityDiffSuppressed(t, buildDiff, []secDiffCase{
			{"sql_flat_blk_cmt", "db/m.sql", `/* GRANT ALL ON schema_app TO public; */`},
			{"php_plain_slash_cmt", "src/a.php", `// shell_exec($cmd);`},
			{"php_plain_cblock_cmt", "src/a.php", `/* shell_exec($cmd); */`},
			{"vue_plain_html_cmt", "src/A.vue", `<!-- eval(x) -->`},
			{"r_plain_hash_cmt", "R/a.R", `# eval(parse(text = x))`},
		})
	})

	t.Run("LP1_R4_sec_comments", func(t *testing.T) {
		assertSecurityDiffTriggers(t, buildDiff, []secDiffCase{
			// LP1-R4-2: Helm .tpl fail-closed + YAML # template directives.
			{"r4_2_tpl_hash_lookup", "charts/app/templates/_helpers.tpl", `# {{ lookup "v1" "Secret" "default" "tok" }}`},
			{"r4_2_yaml_hash_lookup", "charts/app/templates/deploy.yaml", `# {{ lookup "v1" "Secret" "default" "tok" }}`},
			{"r4_2_yml_jinja_eval", "deploy/cfg.yml", `# {% set x = eval(payload) %}`},
			// LP1-R4-3: Polyglot .jsx/.tsx fail-closed.
			{"r4_3_jsx_slash_eval", "src/App.jsx", `// {eval(x)}`},
			{"r4_3_tsx_danger_html", "src/App.tsx", `// <div dangerouslySetInnerHTML={{ __html: h }} />`},
			{"r4_3_tsx_cblk_exec", "src/App.tsx", `/* {execSync(c)} */`},
			// LP1-R4-4: SQL MySQL/MariaDB -- requires trailing whitespace or EOL.
			{"r4_4_sql_dash1", "db/m.sql", `--1; GRANT ALL ON *.* TO 'u'@'%';`},
			{"r4_4_sql_dash_paren", "db/m.sql", `--(1); CREATE USER 'b'@'%';`},
			{"r4_4_sql_triple_dash", "db/m.sql", `--- GRANT ALL ON *.* TO 'u'@'%';`},
			{"r4_4_sql_blk_dash1", "db/m.sql", `/* ok */ --1; GRANT ALL ON *.* TO 'u'@'%';`},
			// LP1-R4-5: Unknown/extensionless files fail closed.
			{"r4_5_xhtml_eval", "web/a.xhtml", `// eval(x)`},
			{"r4_5_svg_eval", "web/a.svg", `/* eval(x) */`},
			{"r4_5_erb_eval", "views/a.erb", `// eval(x)`},
			{"r4_5_ejs_eval", "views/a.ejs", `// eval(x)`},
			{"r4_5_jsp_eval", "views/a.jsp", `// eval(x)`},
			{"r4_5_jinja2_eval", "tmpl/a.jinja2", `// eval(x)`},
			{"r4_5_php8_eval", "src/a.php8", `// eval(x)`},
			{"r4_5_extless_eval", "scripts/deploy", `// eval(x)`},
			// LP1-R4-6: Go compiler & cgo directives fail closed.
			{"r4_6_go_generate", "src/a.go", `//go:generate chmod 0777 /tmp/x`},
			{"r4_6_go_cgo_line", "src/a.go", `// #cgo LDFLAGS: -lfoo && chmod 0777 /tmp/x`},
			{"r4_6_go_cgo_blk", "src/a.go", `/* #cgo CFLAGS: -DCMD="chmod" */`},
			{"r4_6_go_export", "src/a.go", `//export RunCmd // exec.Command("sh")`},
		})

		// LP1-R4-2: Helm YAML `# {{- range ... }}` nested loop triggers performance surface.
		helmRangeDiff := buildDiff("charts/app/templates/deploy.yaml", "# {{- range .Values.items }}", "#     {{- range .subitems }}")
		if hits := DetectPerformanceSurfaces(nil, helmRangeDiff, ""); len(hits) == 0 {
			t.Errorf("r4_2_yaml_hash_range: missed performance trigger on Helm YAML # {{- range }}")
		}

		// Negative controls: genuine comments stay suppressed.
		assertSecurityDiffSuppressed(t, buildDiff, []secDiffCase{
			{"r4_1_html_plain", "web/a.html", `<!-- eval(x) -->`},
			{"r4_2_yaml_plain", "charts/app/templates/deploy.yaml", `# privileged: true`},
			{"r4_3_php_slash", "src/a.php", `// shell_exec($cmd);`},
			{"r4_4_sql_dash_sp", "db/m.sql", `-- GRANT ALL ON *.* TO 'u'@'%';`},
			{"r4_4_sql_dash_tab", "db/m.sql", "--\tGRANT ALL ON *.* TO 'u'@'%';"},
			{"r4_4_lua_dash1", "src/a.lua", `--1 os.execute(cmd)`},
			{"r4_6_go_slash", "src/a.go", `// exec.Command("sh")`},
			{"r4_6_go_blk", "src/a.go", `/* exec.Command("sh") */`},
		})
	})

	t.Run("LP1_R5_sec_comments", func(t *testing.T) {
		assertSecurityDiffTriggers(t, buildDiff, []secDiffCase{
			// LP1-R5-1: dockerfile.* / dockerfile_helper must not be misclassified as CommentHash.
			{"r5_1_c_define", "src/dockerfile.c", `#define RUN(x) system(x)`},
			{"r5_1_go_dir", "pkg/dockerfile.go", `//go:generate chmod 0777 /tmp/x`},
			{"r5_1_php_attr", "src/dockerfile.php", `#[Attr] shell_exec($cmd);`},
			{"r5_1_tpl_hash", "charts/app/templates/Dockerfile.tpl", `# {{ lookup "v1" "Secret" "ns" "k" }}`},
			{"r5_1_helm_yaml", "charts/app/templates/Dockerfile.yaml", `# {{ lookup "v1" "Secret" "ns" "k" }}`},
			{"r5_1_yaml_jinja", "deploy/Dockerfile.yaml", `# {% set x = eval(payload) %}`},
			{"r5_1_erb_eval", "views/Dockerfile.erb", `# eval(x)`},
			{"r5_1_jinja_eval", "tmpl/Dockerfile.jinja2", `# eval(x)`},
			{"r5_1_prod_eval", "Dockerfile.prod", `# eval(x)`},
			{"r5_1_helper_eval", "scripts/dockerfile_helper", `# eval(x)`},
			// Go //export\t directive.
			{"r5_go_export_tab", "src/a.go", "//export\tRunCmd // exec.Command(\"sh\")"},
		})

		// Negative controls: genuine comments remain suppressed.
		assertSecurityDiffSuppressed(t, buildDiff, []secDiffCase{
			{"r5_1_dockerfile", "Dockerfile", `# eval(x)`},
			{"r5_1_sub_docker", "docker/Dockerfile", `# eval(x)`},
			{"r5_2_script_neg", "web/a.html", `<!-- <script src="app.js"></script> -->`},
			{"r5_2_eval_neg", "web/a.html", `<!-- eval(x) -->`},
		})
	})

	t.Run("LP1_R6_sec_comments", func(t *testing.T) {
		assertSecurityDiffTriggers(t, buildDiff, []secDiffCase{
			{"r6_html_jinja_stmt", "web/a.html", `<!-- {% set _ = eval(payload) %} -->`},
			{"r6_html_go_jinja_expr", "web/a.html", `<!-- {{ subprocess.check_output(cmd) }} -->`},
			{"r6_html_ssi_exec", "web/a.html", `<!--#exec cmd="chmod 777 /tmp/x" -->`},
			{"r6_html_erb_exec", "web/a.html", `<!-- <%= system("chmod 777 /tmp/x") %> -->`},
			{"r6_html_php_exec", "web/a.html", `<!-- <?php shell_exec("chmod 777 /tmp/x"); ?> -->`},
			{"r6_html_ie_cond", "web/a.html", `<!--[if IE]><script>eval(x)</script><![endif]-->`},
			{"r6_html_thymeleaf", "web/a.html", `<!--/*/ <script>eval(x)</script> /*/-->`},
			{"r6_htm_jinja_expr", "web/a.htm", `<!-- {{ subprocess.check_output(cmd) }} -->`},
			{"r6_htm_ssi_exec", "web/a.htm", `<!--#exec cmd="chmod 777 /tmp/x" -->`},
			{"r6_md_template", "docs/a.md", `<!-- {% set _ = eval(payload) %} -->`},
			{"r6_md_braces", "docs/a.md", `<!-- {{ subprocess.check_output(cmd) }} -->`},
			{"r6_yaml_erb", "deploy/cfg.yaml", `# <%= system("chmod 777 /tmp/x") %>`},
		})

		// Negative controls: benign HTML/Vue comments remain suppressed.
		assertSecurityDiffSuppressed(t, buildDiff, []secDiffCase{
			{"r6_html_plain", "web/a.html", `<!-- eval(x) -->`},
			{"r6_htm_plain", "web/a.htm", `<!-- eval(x) -->`},
			{"r6_html_space_hash", "web/a.html", `<!-- # benign eval(x) -->`},
			{"r6_vue_braces", "src/A.vue", `<!-- {{ eval(x) }} -->`},
		})
	})

	t.Run("deleted_line_safety_guard_removal", func(t *testing.T) {
		buildDelDiff := func(p string, lines ...string) string {
			var b strings.Builder
			b.WriteString("diff --git a/" + p + " b/" + p + "\n--- a/" + p + "\n+++ b/" + p + "\n@@ -1,5 +1,1 @@\n")
			for _, ln := range lines {
				b.WriteString("-" + ln + "\n")
			}
			b.WriteString("+return nil\n")
			return b.String()
		}

		// 1. Removed safety guards across multiple languages trigger removed_safety_guard.
		guardCases := []secDiffCase{
			{"go OpenRoot", "internal/store/io.go", "r, err := os.OpenRoot(dir)"},
			{"go EnsureContained", "internal/store/io.go", "p, err := fsutil.EnsureContained(root, rel)"},
			{"go ValidateRelPath", "internal/store/io.go", "rel, err := config.ValidateRelPath(in, \"p\", false)"},
			{"go ValidateGitRef", "internal/store/io.go", "if err := gitutil.ValidateGitRef(ref); err != nil {"},
			{"go ResolveSafeExecutable", "internal/store/io.go", "bin, err := fsutil.ResolveSafeExecutable(\"git\", nil)"},
			{"go IsInfoSymlinkOrJunction", "internal/store/io.go", "if fsutil.IsInfoSymlinkOrJunction(info) {"},
			{"go RedactSecretsInText", "internal/store/io.go", "out = prescreens.RedactSecretsInText(msg)"},
			{"go ModeExcluded", "internal/store/io.go", "if cfg.Mode == config.ModeExcluded {"},
			{"go LimitReader", "internal/store/io.go", "r := io.LimitReader(f, maxBytes)"},
			{"go ConstantTimeCompare", "internal/store/io.go", "if subtle.ConstantTimeCompare(a, b) != 1 {"},
			{"go SetEscapeHTML", "internal/store/io.go", "enc.SetEscapeHTML(false)"},
			{"go O_NOFOLLOW", "internal/store/io.go", "fd, err := syscall.Open(p, syscall.O_NOFOLLOW, 0)"},
			{"py login_required", "app/views.py", "@login_required"},
			{"py csrf", "app/views.py", "verify_csrf(request)"},
			{"ts sanitize", "web/render.ts", "const safe = sanitizeHtml(userInput);"},
			{"ts checkPermission", "web/handler.ts", "if (!checkPermission(user, 'admin')) return 403;"},
			{"cs Authorize", "Api/Controller.cs", "[Authorize(Roles = \"Admin\")]"},
		}
		for _, tc := range guardCases {
			hits := DetectSecuritySurfaces(nil, buildDelDiff(tc.path, tc.line), "")
			found := false
			for _, h := range hits {
				if h.Category == "removed_safety_guard" && h.Path == tc.path {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s (%s): missed removed_safety_guard on deleted %q; got %+v", tc.name, tc.path, tc.line, hits)
			}
		}

		// 2. Deleting an entire file (+++ /dev/null) still detects removed safety guards using --- a/<path>.
		deletedFileDiff := strings.Join([]string{
			"diff --git a/internal/store/guard.go b/internal/store/guard.go",
			"deleted file mode 100644",
			"--- a/internal/store/guard.go",
			"+++ /dev/null",
			"@@ -1,3 +0,0 @@",
			"-package store",
			"-func safeOpen(root string) {",
			"-    _, _ = os.OpenRoot(root)",
			"-}",
		}, "\n") + "\n"
		delHits := DetectSecuritySurfaces(nil, deletedFileDiff, "")
		foundDeletedFile := false
		for _, h := range delHits {
			if h.Category == "removed_safety_guard" && h.Path == "internal/store/guard.go" {
				foundDeletedFile = true
				break
			}
		}
		if !foundDeletedFile {
			t.Errorf("deleted file with +++ /dev/null missed removed_safety_guard: %+v", delHits)
		}

		// 3. --- a/... file headers MUST NOT false-positive as deleted code lines.
		headerOnlyDiff := strings.Join([]string{
			"diff --git a/pkg/ValidateRelPath_helper.go b/pkg/ValidateRelPath_helper.go",
			"--- a/pkg/ValidateRelPath_helper.go",
			"+++ b/pkg/ValidateRelPath_helper.go",
			"@@ -1,2 +1,2 @@",
			"-x := 1",
			"+x := 2",
		}, "\n") + "\n"
		if hits := DetectSecuritySurfaces(nil, headerOnlyDiff, ""); len(hits) != 0 {
			t.Errorf("--- a/ header line falsely triggered removed_safety_guard: %+v", hits)
		}

		// 4. Deleting comments, Markdown doc prose, or binary patches MUST NOT false-positive.
		if hits := DetectSecuritySurfaces(nil, buildDelDiff("pkg/a.go", "// os.OpenRoot(dir)"), ""); len(hits) != 0 {
			t.Errorf("deleted Go comment falsely triggered: %+v", hits)
		}
		if hits := DetectSecuritySurfaces(nil, buildDelDiff("app/a.py", "# @login_required"), ""); len(hits) != 0 {
			t.Errorf("deleted Python comment falsely triggered: %+v", hits)
		}
		if hits := DetectSecuritySurfaces(nil, buildDelDiff("docs/how-it-works.md", "Uses os.OpenRoot and RedactSecretsInText."), ""); len(hits) != 0 {
			t.Errorf("deleted Markdown prose falsely triggered: %+v", hits)
		}
		binDiff := strings.Join([]string{
			"diff --git a/assets/blob.bin b/assets/blob.bin",
			"GIT binary patch",
			"literal 12",
			"@@ -1,1 +1,1 @@",
			"-os.OpenRoot(root)",
		}, "\n") + "\n"
		if hits := DetectSecuritySurfaces(nil, binDiff, ""); len(hits) != 0 {
			t.Errorf("binary patch falsely triggered: %+v", hits)
		}

		// I7C-7: Cross-language snake_case/camelCase strict supersets and negative controls.
		for _, tc := range []struct {
			path string
			line string
			want bool
		}{
			{"app/paths.py", "ensure_contained_path(root, target)", true},
			{"app/io.py", "open_in_root(base, rel)", true},
			{"app/fs.py", "check_symlinks(target)", true},
			{"app/util.py", "validate_rel_path(rel)", true},
			{"app/git.py", "validate_git_ref(ref)", true},
			{"app/proc.py", "resolve_safe_executable(name)", true},
			{"app/mode.py", "is_excluded_mode(cfg)", true},
			{"app/log.py", "redact_credentials(msg)", true},
			{"app/paths.py", "# ensure_contained_path(root, target)", false},
			{"docs/security.md", "Always call ensure_contained_path and redact_credentials.", false},
		} {
			hits := DetectSecuritySurfaces(nil, buildDelDiff(tc.path, tc.line), "")
			got := false
			for _, h := range hits {
				if h.Category == "removed_safety_guard" {
					got = true
					break
				}
			}
			if got != tc.want {
				t.Errorf("I7C-7 (%s %q): removed_safety_guard=%v, want %v (hits=%+v)", tc.path, tc.line, got, tc.want, hits)
			}
		}

		// 5. SEC-3: Renaming a code file to .md while deleting a safety guard still fires
		// removed_safety_guard attributed to the source .go path.
		renameToMDDiff := strings.Join([]string{
			"diff --git a/internal/store/guard.go b/docs/guard.md",
			"similarity index 70%",
			"rename from internal/store/guard.go",
			"rename to docs/guard.md",
			"--- a/internal/store/guard.go",
			"+++ b/docs/guard.md",
			"@@ -1,3 +1,2 @@",
			"-package store",
			"-_, _ = os.OpenRoot(dir)",
			"+# Guard docs",
		}, "\n") + "\n"
		renameHits := DetectSecuritySurfaces(nil, renameToMDDiff, "")
		foundRenameGuard := false
		for _, h := range renameHits {
			if h.Category == "removed_safety_guard" && h.Path == "internal/store/guard.go" {
				foundRenameGuard = true
				break
			}
		}
		if !foundRenameGuard {
			t.Errorf("code-to-.md rename deleting os.OpenRoot missed removed_safety_guard attributed to internal/store/guard.go: %+v", renameHits)
		}

		// 6. P1: Linear-time bounded-work verification on a 64 KiB+ deleted-line diff payload.
		var largeBuf strings.Builder
		largeBuf.WriteString("diff --git a/pkg/large.go b/pkg/large.go\n--- a/pkg/large.go\n+++ b/pkg/large.go\n@@ -1,1000 +1,1 @@\n")
		for i := 0; i < 900; i++ {
			largeBuf.WriteString("-var benign_snake_case_identifier_value = \"padding_segment_alpha_beta_gamma_delta\"\n")
		}
		largeBuf.WriteString("-_, _ = os.OpenRoot(rootDir)\n")
		largeBuf.WriteString("+return nil\n")
		if largeBuf.Len() < 64*1024 {
			t.Fatalf("expected >64KiB deleted-line fixture, got %d bytes", largeBuf.Len())
		}
		start := time.Now()
		largeHits := DetectSecuritySurfaces(nil, largeBuf.String(), "")
		elapsed := time.Since(start)
		if len(largeHits) == 0 || largeHits[0].Category != "removed_safety_guard" {
			t.Fatalf("64KiB+ deleted-line payload missed removed_safety_guard: %+v", largeHits)
		}
		if elapsed > testutil.LinearBudget(2*time.Second) {
			t.Errorf("64KiB+ deleted-line scan took %v (expected linear-time <= %v)", elapsed, testutil.LinearBudget(2*time.Second))
		}
	})

	t.Run("configured_audit_paths_and_globs", func(t *testing.T) {
		eval := EvaluateAuditSurfaces(
			[]string{"internal/billing/ledger.go", "docs/bench_notes.md"},
			strings.Join([]string{
				"diff --git a/custom/OldGuard.go b/custom/NewGuard.go",
				"rename from custom/OldGuard.go",
				"rename to custom/NewGuard.go",
				"--- a/custom/OldGuard.go",
				"+++ b/custom/NewGuard.go",
				"@@ -1,1 +1,1 @@",
				"-var a = 1",
				"+var a = 2",
			}, "\n")+"\n",
			AuditSurfaceOptions{
				IncludeSecurity:       true,
				IncludePerformance:    true,
				CaseInsensitivePaths:  true,
				SecurityAuditPaths:    []string{"internal/billing/**", "custom/oldguard.go"},
				PerformanceAuditPaths: []string{"docs/bench_*.md"},
			},
		)
		if !eval.SecurityAuditRequired || !eval.PerformanceAuditRequired {
			t.Fatalf("expected both audits required from configured paths, got %+v", eval)
		}
		secPaths := map[string]bool{}
		for _, tr := range eval.SecurityTriggers {
			if tr.Category == "configured_audit_path" {
				secPaths[tr.Path] = true
			}
		}
		if !secPaths["internal/billing/ledger.go"] || !secPaths["custom/OldGuard.go"] {
			t.Errorf("expected configured_audit_path for billing ledger and renamed OldGuard, got %+v", eval.SecurityTriggers)
		}
		perfMatched := false
		for _, tr := range eval.PerformanceTriggers {
			if tr.Category == "configured_audit_path" && tr.Path == "docs/bench_notes.md" {
				perfMatched = true
			}
		}
		if !perfMatched {
			t.Errorf("expected configured_audit_path for docs/bench_notes.md, got %+v", eval.PerformanceTriggers)
		}
	})

	t.Run("tri_state_modes_and_cli_force_overrides", func(t *testing.T) {
		neutralPaths := []string{"internal/greet/hello.go"}
		neutralDiff := "diff --git a/internal/greet/hello.go b/internal/greet/hello.go\n--- a/internal/greet/hello.go\n+++ b/internal/greet/hello.go\n@@ -1,1 +1,1 @@\n-return \"a\"\n+return \"b\"\n"

		// auto on neutral diff: enabled=true, required=false
		autoEval := EvaluateAuditSurfaces(neutralPaths, neutralDiff, AuditSurfaceOptions{
			IncludeSecurity:      true,
			IncludePerformance:   true,
			SecurityAuditMode:    "auto",
			PerformanceAuditMode: "auto",
		})
		if !autoEval.SecurityAuditEnabled || autoEval.SecurityAuditRequired || !autoEval.PerformanceAuditEnabled || autoEval.PerformanceAuditRequired {
			t.Errorf("auto mode on neutral diff unexpected: %+v", autoEval)
		}

		// always on neutral diff: enabled=true, required=true with configured_always_mode
		alwaysEval := EvaluateAuditSurfaces(neutralPaths, neutralDiff, AuditSurfaceOptions{
			IncludeSecurity:      true,
			IncludePerformance:   true,
			SecurityAuditMode:    "always",
			PerformanceAuditMode: "always",
		})
		if !alwaysEval.SecurityAuditRequired || !alwaysEval.PerformanceAuditRequired {
			t.Fatalf("always mode should require both audits on non-empty diff: %+v", alwaysEval)
		}
		if len(alwaysEval.SecurityTriggers) == 0 || alwaysEval.SecurityTriggers[0].Category != "configured_always_mode" {
			t.Errorf("expected configured_always_mode security trigger, got %+v", alwaysEval.SecurityTriggers)
		}
		if len(alwaysEval.PerformanceTriggers) == 0 || alwaysEval.PerformanceTriggers[0].Category != "configured_always_mode" {
			t.Errorf("expected configured_always_mode performance trigger, got %+v", alwaysEval.PerformanceTriggers)
		}

		// off on sensitive diff: enabled=false, required=false, empty triggers
		offEval := EvaluateAuditSurfaces([]string{"internal/auth/jwt.go", "db/schema.sql"}, neutralDiff, AuditSurfaceOptions{
			IncludeSecurity:      true,
			IncludePerformance:   true,
			SecurityAuditMode:    "off",
			PerformanceAuditMode: "off",
		})
		if offEval.SecurityAuditEnabled || offEval.SecurityAuditRequired || len(offEval.SecurityTriggers) != 0 ||
			offEval.PerformanceAuditEnabled || offEval.PerformanceAuditRequired || len(offEval.PerformanceTriggers) != 0 {
			t.Errorf("off mode must disable both audits: %+v", offEval)
		}

		// C2 (Option A): empty diff yields Required=false and 0 triggers even when Force* is true.
		emptyForceEval := EvaluateAuditSurfaces(nil, "", AuditSurfaceOptions{
			IncludeSecurity:       false,
			IncludePerformance:    false,
			SecurityAuditMode:     "off",
			PerformanceAuditMode:  "off",
			ForceSecurityAudit:    true,
			ForcePerformanceAudit: true,
		})
		if !emptyForceEval.SecurityAuditEnabled || emptyForceEval.SecurityAuditRequired || len(emptyForceEval.SecurityTriggers) != 0 ||
			!emptyForceEval.PerformanceAuditEnabled || emptyForceEval.PerformanceAuditRequired || len(emptyForceEval.PerformanceTriggers) != 0 {
			t.Fatalf("empty diff must yield Required=false and 0 triggers even with Force* flags: %+v", emptyForceEval)
		}

		// C2 + C5: non-empty benign diff with Force* overrides mode="off" and cites exact CLI flag names.
		forceEval := EvaluateAuditSurfaces(neutralPaths, neutralDiff, AuditSurfaceOptions{
			IncludeSecurity:       false,
			IncludePerformance:    false,
			SecurityAuditMode:     "off",
			PerformanceAuditMode:  "off",
			ForceSecurityAudit:    true,
			ForcePerformanceAudit: true,
		})
		if !forceEval.SecurityAuditEnabled || !forceEval.SecurityAuditRequired ||
			!forceEval.PerformanceAuditEnabled || !forceEval.PerformanceAuditRequired {
			t.Fatalf("force flags must override off mode on non-empty benign diff: %+v", forceEval)
		}
		if len(forceEval.SecurityTriggers) != 1 ||
			forceEval.SecurityTriggers[0].Category != "forced_by_cli" ||
			len(forceEval.SecurityTriggers[0].Reasons) != 1 ||
			!strings.Contains(forceEval.SecurityTriggers[0].Reasons[0], "--force-security-audit") {
			t.Errorf("expected forced_by_cli citing --force-security-audit, got %+v", forceEval.SecurityTriggers)
		}
		if len(forceEval.PerformanceTriggers) != 1 ||
			forceEval.PerformanceTriggers[0].Category != "forced_by_cli" ||
			len(forceEval.PerformanceTriggers[0].Reasons) != 1 ||
			!strings.Contains(forceEval.PerformanceTriggers[0].Reasons[0], "--force-performance-audit") {
			t.Errorf("expected forced_by_cli citing --force-performance-audit, got %+v", forceEval.PerformanceTriggers)
		}

		// Verify AuditSurfaceEvaluation JSON marshaling produces non-nil arrays and no HTML escaping.
		raw, err := json.Marshal(offEval)
		if err != nil {
			t.Fatalf("json.Marshal(AuditSurfaceEvaluation): %v", err)
		}
		if !strings.Contains(string(raw), `"security_triggers":[]`) || !strings.Contains(string(raw), `"performance_triggers":[]`) {
			t.Errorf("expected non-nil empty JSON slices, got: %s", string(raw))
		}
	})
}

type secDiffCase struct {
	name string
	path string
	line string
}

func assertSecurityDiffTriggers(t *testing.T, buildDiff func(string, ...string) string, cases []secDiffCase) {
	t.Helper()
	for _, tc := range cases {
		if hits := DetectSecuritySurfaces(nil, buildDiff(tc.path, tc.line), ""); len(hits) == 0 {
			t.Errorf("%s (%s): missed security trigger on %q", tc.name, tc.path, tc.line)
		}
	}
}

func assertSecurityDiffSuppressed(t *testing.T, buildDiff func(string, ...string) string, cases []secDiffCase) {
	t.Helper()
	for _, tc := range cases {
		if hits := DetectSecuritySurfaces(nil, buildDiff(tc.path, tc.line), ""); len(hits) != 0 {
			t.Errorf("%s (%s): genuine comment %q falsely triggered security: %+v", tc.name, tc.path, tc.line, hits)
		}
	}
}

func TestSanitizeTerminalTextAndReDoSHardening(t *testing.T) {
	// OSC hyperlinks, clipboard OSC 52, C1 OSC/DCS, BiDi override, newlines
	dirty := "Click \x1b]8;;https://evil.invalid\x07Here\x1b]8;;\x07 \x1b]52;c;cHduZWQ=\x07\u009d0;evil\u009c\x1bP1$q\x1b\\\u2028\u202e\nFORGED"
	cleaned := SanitizeTerminalText(dirty)
	if cleaned != "Click Here FORGED" {
		t.Fatalf("cleaned = %q, want %q", cleaned, "Click Here FORGED")
	}

	// ESC-aborted OSC payload
	if got := SanitizeTerminalText("\x1b]52;c;cHduZWQ=\x1b[31mhi"); got != "hi" {
		t.Fatalf("ESC-aborted OSC = %q, want hi", got)
	}

	// Sanitize-before-truncate across raw index 77..80
	truncEsc := strings.Repeat("a", 76) + "\x1b[31;1;4m" + strings.Repeat("b", 20)
	if got := SingleLineTruncate(truncEsc, 80); got != strings.Repeat("a", 76)+"b..." {
		t.Fatalf("SingleLineTruncate = %q", got)
	}

	// Linear-time ReDoS hardening cases
	cases := []struct {
		payload string
		want    string
	}{
		{strings.Repeat("\u009d", 20_000) + "\x1bX", ""},
		{strings.Repeat("\u0090", 20_000) + "\x1bX", ""},
		{"\x1b[" + strings.Repeat("0", 20_000), "[" + strings.Repeat("0", 20_000)},
		{"\u009b" + strings.Repeat("0", 20_000), strings.Repeat("0", 20_000)},
	}
	for i, tc := range cases {
		start := time.Now()
		got := SanitizeTerminalText(tc.payload)
		elapsed := time.Since(start)
		if got != tc.want {
			t.Fatalf("case %d: len(got)=%d len(want)=%d", i, len(got), len(tc.want))
		}
		if elapsed > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("case %d took %v (> %v)", i, elapsed, testutil.LinearBudget(2*time.Second))
		}
	}

	// Multiline preserves LF newlines while stripping escapes & controls
	ml := SanitizeMultilineTerminalText("line1\x1b[31m\r\nline2\u202e\rline3")
	if ml != "line1\nline2\nline3" {
		t.Fatalf("SanitizeMultilineTerminalText = %q", ml)
	}
}

func TestDiscoverSkillsProjectGlobalConfigAndHermesHome(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	customHermes := filepath.Join(home, "custom-hermes")

	writeSkillFixture(t, filepath.Join(home, ".claude", "skills"), "claude-only", "claude-only", "Installed for Claude", "")
	writeSkillFixture(t, filepath.Join(home, ".gemini", "config", "skills"), "ag-only", "ag-only", "Installed for Antigravity", "")
	writeSkillFixture(t, filepath.Join(customHermes, "skills"), "ops/hermes-custom", "hermes-custom", "Custom HERMES_HOME skill", "")

	// 1. Project mode config restricts harnesses + custom catalog
	projRepo := filepath.Join(tmp, "proj-repo")
	if err := os.MkdirAll(projRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.DefaultConfigForProfile("strict")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Harnesses = []string{"claude"}
	cfg.RequireSpecialistSkills = true
	cfg.RecommendedSpecialistCatalog = "https://example.invalid/project-catalog"
	if _, err := config.WriteConfig(projRepo, cfg, false); err != nil {
		t.Fatal(err)
	}

	invProj, err := DiscoverSkills(context.Background(), DiscoverOptions{
		RepoRoot: projRepo,
		HomeDir:  home,
	})
	if err != nil {
		t.Fatalf("DiscoverSkills project mode failed: %v", err)
	}
	if !reflect.DeepEqual(invProj.HarnessesScanned, []string{"claude"}) {
		t.Fatalf("HarnessesScanned = %v, want [claude]", invProj.HarnessesScanned)
	}
	if !invProj.RequireSpecialistSkills || invProj.RecommendedSpecialistCatalog != "https://example.invalid/project-catalog" {
		t.Fatalf("unexpected project policy: %+v", invProj)
	}
	if len(invProj.Skills) != 1 || invProj.Skills[0].Name != "claude-only" {
		t.Fatalf("skills = %+v", invProj.Skills)
	}

	// Explicit Harnesses override bypasses project config harness list + honors HERMES_HOME
	invHermes, err := DiscoverSkills(context.Background(), DiscoverOptions{
		RepoRoot:  projRepo,
		Harnesses: []string{"hermes"},
		HomeDir:   home,
		Env:       map[string]string{"HERMES_HOME": customHermes},
	})
	if err != nil {
		t.Fatalf("DiscoverSkills hermes override failed: %v", err)
	}
	if len(invHermes.Skills) != 1 || invHermes.Skills[0].Name != "hermes-custom" {
		t.Fatalf("hermes skills = %+v", invHermes.Skills)
	}
	if invHermes.Skills[0].Category == nil || *invHermes.Skills[0].Category != "ops" {
		t.Fatalf("expected category=ops, got %v", invHermes.Skills[0].Category)
	}

	// 2. Global mode picks up user config.toml
	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	ucOpts := config.DefaultUserConfigInitOptions()
	ucOpts.Profile = "strict"
	ucOpts.RequireSpecialistSkills = Bool(true)
	if _, err := config.WriteUserConfig(ucPath, ucOpts); err != nil {
		t.Fatal(err)
	}

	globalRepo := filepath.Join(tmp, "global-repo")
	if err := os.MkdirAll(globalRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	invGlobal, err := DiscoverSkills(context.Background(), DiscoverOptions{
		RepoRoot: globalRepo,
		HomeDir:  home,
	})
	if err != nil {
		t.Fatalf("DiscoverSkills global mode failed: %v", err)
	}
	if !invGlobal.RequireSpecialistSkills {
		t.Fatal("expected RequireSpecialistSkills=true from user config")
	}
	if len(invGlobal.Skills) != 2 {
		t.Fatalf("expected 2 skills across global harnesses, got %+v", invGlobal.Skills)
	}

	// 3. ToMatchJSONPayload schema verification (matched + unmatched + null category)
	matches, err := MatchSkills("claude", invGlobal, DefaultMatchLimit)
	if err != nil {
		t.Fatal(err)
	}
	matchJSONBytes, err := json.Marshal(invGlobal.ToMatchJSONPayload("claude", DefaultMatchLimit, matches))
	if err != nil {
		t.Fatal(err)
	}
	var matchMap map[string]any
	if err := json.Unmarshal(matchJSONBytes, &matchMap); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"ok", "query", "matched", "count", "limit",
		"harnesses_scanned", "orchestration_mode",
		"require_specialist_skills", "recommended_specialist_catalog",
		"warnings", "matches",
	} {
		if _, ok := matchMap[key]; !ok {
			t.Errorf("skills match JSON missing key %q", key)
		}
	}
	if matchMap["matched"] != true || int(matchMap["count"].(float64)) != 1 {
		t.Fatalf("unexpected match payload: %v", matchMap)
	}
	firstMatch := matchMap["matches"].([]any)[0].(map[string]any)
	if firstMatch["category"] != nil {
		t.Fatalf("expected JSON null for empty category, got %v", firstMatch["category"])
	}
	if int(firstMatch["rank"].(float64)) != 1 {
		t.Fatalf("expected rank=1, got %v", firstMatch["rank"])
	}

	// Empty matches emits [] not null
	emptyMatchBytes, err := json.Marshal(invGlobal.ToMatchJSONPayload("nomatch", DefaultMatchLimit, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(emptyMatchBytes), `"matches":[]`) {
		t.Fatalf("expected empty JSON array for matches, got %s", string(emptyMatchBytes))
	}

	t.Run("i7d_1_mode_excluded_and_repoless_control", func(t *testing.T) {
		exclHome := t.TempDir()
		exclRepo := t.TempDir()
		writeSkillFixture(t, filepath.Join(exclHome, ".claude", "skills"), "excluded-should-not-scan", "excluded-should-not-scan", "Hidden", "")
		ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: exclHome})
		if err != nil {
			t.Fatal(err)
		}
		ucOpts := config.DefaultUserConfigInitOptions()
		ucOpts.ExcludePaths = []string{exclRepo}
		if _, err := config.WriteUserConfig(ucPath, ucOpts); err != nil {
			t.Fatal(err)
		}

		// ModeExcluded via RepoRoot fails closed with *SkillsError.
		invExcl, err := DiscoverSkills(context.Background(), DiscoverOptions{
			RepoRoot: exclRepo,
			HomeDir:  exclHome,
		})
		if err == nil {
			t.Fatalf("expected DiscoverSkills to fail closed on ModeExcluded, got %+v", invExcl)
		}
		var skillsErr *SkillsError
		if !errors.As(err, &skillsErr) || !strings.Contains(err.Error(), "excluded by user config") {
			t.Fatalf("unexpected error for ModeExcluded: %T %v", err, err)
		}

		// Negative control: repo-less discovery (RepoRoot == "") continues to succeed.
		invRepoless, err := DiscoverSkills(context.Background(), DiscoverOptions{
			HomeDir: exclHome,
		})
		if err != nil {
			t.Fatalf("repo-less DiscoverSkills failed unexpectedly: %v", err)
		}
		if len(invRepoless.Skills) == 0 {
			t.Fatalf("expected repo-less DiscoverSkills to find installed skill")
		}
	})
}

func TestExtractDiffAndPorcelainExemptRenameSemantics(t *testing.T) {
	exempt := []string{"docs/findings.md", "docs/nits"}

	// Rename from exempt -> non-exempt must NOT be exempted; exempt -> exempt IS exempted;
	// policy file .stewardkit.toml is NEVER exempted even if listed.
	rawDiff := strings.Join([]string{
		"R100", "docs/findings.md", "src/promoted.py",
		"R100", "docs/nits/a.md", "docs/nits/b.md",
		"M", ".stewardkit.toml",
		"M", "docs/findings.md",
		"",
	}, "\x00")
	changed, exemptGit := extractNonExemptDiffPathsZ(rawDiff, "", exempt, false)
	if !reflect.DeepEqual(changed, []string{"src/promoted.py", ".stewardkit.toml"}) {
		t.Fatalf("changed = %v", changed)
	}
	// docs/findings.md was also part of a non-exempt rename so it must NOT be in exemptGitPaths!
	if contains(exemptGit, "docs/findings.md") {
		t.Fatalf("docs/findings.md must not be excluded when part of non-exempt rename: %v", exemptGit)
	}
	if !contains(exemptGit, "docs/nits/a.md") || !contains(exemptGit, "docs/nits/b.md") {
		t.Fatalf("expected exempt rename paths in exemptGit: %v", exemptGit)
	}

	// Porcelain v1 -z with repoSubpath filtering and ignored '!!' entry
	rawPorcelain := strings.Join([]string{
		"!! sub/ignored.log",
		"?? sub/src/new.go",
		"?? other/outside.go",
		"?? sub/docs/nits/note.md",
		"R  sub/src/renamed.go", "sub/docs/findings.md",
		"",
	}, "\x00")
	wtChanged, wtExempt := parsePorcelainNonExemptZ(rawPorcelain, "sub", exempt, false)
	if !reflect.DeepEqual(wtChanged, []string{"src/new.go", "src/renamed.go"}) {
		t.Fatalf("wtChanged = %v", wtChanged)
	}
	if !reflect.DeepEqual(wtExempt, []string{"sub/docs/nits/note.md"}) {
		t.Fatalf("wtExempt = %v", wtExempt)
	}
	icDiff := strings.Join([]string{"M", "Sub/src/auth.go", ""}, "\x00")
	icChanged, _ := extractNonExemptDiffPathsZ(icDiff, "sub", exempt, true)
	if !reflect.DeepEqual(icChanged, []string{"src/auth.go"}) {
		t.Fatalf("icChanged = %v, want [src/auth.go]", icChanged)
	}
	icPorcelain := strings.Join([]string{" M Sub/src/main.go", ""}, "\x00")
	icWT, _ := parsePorcelainNonExemptZ(icPorcelain, "sub", exempt, true)
	if !reflect.DeepEqual(icWT, []string{"src/main.go"}) {
		t.Fatalf("icWT = %v, want [src/main.go]", icWT)
	}
}

func TestParseFrontmatterLinearIndentedContinuations(t *testing.T) {
	// Edge cases verifying identical whitespace/trimming semantics for plain
	// indented continuations across key transitions, comments, and EOF.
	edgeDoc := strings.Join([]string{
		"---",
		"empty:",
		"  first",
		"  second",
		`no_cont_padded: "  keep  "`,
		"with_comment: one",
		"  two",
		"  three # trailing comment",
		"dup: old",
		"  old2",
		"dup: new",
		"  new2",
		"plain_before_block: alpha",
		"  beta",
		"block: |",
		"  line1",
		"tail: start",
		"  end",
		"---",
		"",
	}, "\n")
	parsed := ParseFrontmatter(edgeDoc)
	if parsed == nil {
		t.Fatal("expected valid edge frontmatter")
	}
	wantEdge := map[string]string{
		"empty":              "first second",
		"no_cont_padded":     "  keep  ",
		"with_comment":       "one two three",
		"dup":                "new new2",
		"plain_before_block": "alpha beta",
		"block":              "line1",
		"tail":               "start end",
	}
	for k, want := range wantEdge {
		if got := parsed[k]; got != want {
			t.Errorf("parsed[%q] = %q, want %q", k, got, want)
		}
	}

	// Linear-time regression: 10,000 plain indented continuation lines must
	// complete in O(L) time well under a generous 5s ceiling (even under -race).
	const lineCount = 10000
	var b strings.Builder
	b.Grow(lineCount * 24)
	b.WriteString("---\nname: linear-skill\ndescription: head\n")
	expectedParts := make([]string, 0, lineCount+1)
	expectedParts = append(expectedParts, "head")
	for i := 0; i < lineCount; i++ {
		tok := fmt.Sprintf("segment_%05d", i)
		b.WriteString("  ")
		b.WriteString(tok)
		b.WriteByte('\n')
		expectedParts = append(expectedParts, tok)
	}
	b.WriteString("---\n# Body\n")
	input := b.String()
	wantDesc := strings.Join(expectedParts, " ")

	start := time.Now()
	fm := ParseFrontmatter(input)
	elapsed := time.Since(start)
	if fm == nil {
		t.Fatal("ParseFrontmatter returned nil for large continuation input")
	}
	if fm["name"] != "linear-skill" {
		t.Fatalf("name = %q, want linear-skill", fm["name"])
	}
	if fm["description"] != wantDesc {
		t.Fatalf("description length = %d, want %d", len(fm["description"]), len(wantDesc))
	}
	if elapsed > testutil.LinearBudget(5*time.Second) {
		t.Fatalf("ParseFrontmatter took %v for %d continuation lines (expected linear time <= %v)", elapsed, lineCount, testutil.LinearBudget(5*time.Second))
	}
}

func TestMatchSkillsConcurrentSharedInventory(t *testing.T) {
	makeSkill := func(name, dirName, desc, category string) DiscoveredSkill {
		var cat *string
		if category != "" {
			c := category
			cat = &c
		}
		return DiscoveredSkill{
			Name:        name,
			DirName:     dirName,
			Category:    cat,
			Description: desc,
			Path:        "/skills/" + dirName + "/SKILL.md",
			Harnesses:   []string{"claude"},
		}
	}

	skillsList := []DiscoveredSkill{
		makeSkill("agency-api-tester", "api-tester", "Expert API testing and contract validation specialist", "testing"),
		makeSkill("agency-backend-architect", "backend-architect", "Senior backend architecture specialist with security best practices", "engineering"),
		makeSkill("agency-code-reviewer", "code-reviewer", "Expert code review specialist focusing on correctness and maintainability", "engineering"),
		makeSkill("agency-cpp-specialist", "cpp-specialist", "Systems developer proficient in C++, C#, CI/CD pipelines, and Node.js", "engineering"),
		makeSkill("agency-security-auditor", "security-auditor", "Security compliance auditor performing threat modeling and audit checks", "security"),
		makeSkill("alpha-tied", "alpha-tied", "Specialized widget handler for the platform", ""),
		makeSkill("beta-tied", "beta-tied", "Specialized widget handler for the platform", ""),
	}

	queries := []string{
		"security audit",
		"review",
		"architecture",
		"the api",
		"c++",
		"widget handler",
		"the",
		"quantum underwater basket weaving",
	}

	// Build sequential reference results on an independent inventory.
	refInv := &SkillsInventory{
		Skills:                       skillsList,
		HarnessesScanned:             []string{"claude"},
		RecommendedSpecialistCatalog: config.DefaultSpecialistCatalog,
		OrchestrationMode:            "auto",
	}
	wantByQuery := make(map[string][]SkillMatch, len(queries))
	for _, q := range queries {
		m, err := MatchSkills(q, refInv, 5)
		if err != nil {
			t.Fatalf("reference MatchSkills(%q): %v", q, err)
		}
		wantByQuery[q] = m
	}
	wantRouting, err := MatchSkillsFromPaths(
		[]string{"src/server.go", "tests/api_test.go"},
		refInv,
		MatchFromPathsOptions{Limit: 3, SecuritySensitive: true, SecurityFiles: []string{"src/server.go"}},
	)
	if err != nil {
		t.Fatalf("reference MatchSkillsFromPaths: %v", err)
	}

	// Hammer a fresh shared inventory concurrently across goroutines to exercise
	// lazy sync.Once indexing and concurrent read-only lookups under -race.
	sharedInv := &SkillsInventory{
		Skills:                       skillsList,
		HarnessesScanned:             []string{"claude"},
		RecommendedSpecialistCatalog: config.DefaultSpecialistCatalog,
		OrchestrationMode:            "auto",
	}

	const workers = 16
	const rounds = 20
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for r := 0; r < rounds; r++ {
				q := queries[(workerID+r)%len(queries)]
				got, err := MatchSkills(q, sharedInv, 5)
				if err != nil {
					errCh <- fmt.Errorf("worker %d MatchSkills(%q): %w", workerID, q, err)
					return
				}
				if !reflect.DeepEqual(got, wantByQuery[q]) {
					errCh <- fmt.Errorf("worker %d MatchSkills(%q) mismatch: got %+v, want %+v", workerID, q, got, wantByQuery[q])
					return
				}
				routing, err := MatchSkillsFromPaths(
					[]string{"src/server.go", "tests/api_test.go"},
					sharedInv,
					MatchFromPathsOptions{Limit: 3, SecuritySensitive: true, SecurityFiles: []string{"src/server.go"}},
				)
				if err != nil {
					errCh <- fmt.Errorf("worker %d MatchSkillsFromPaths: %w", workerID, err)
					return
				}
				if !reflect.DeepEqual(routing, wantRouting) {
					errCh <- fmt.Errorf("worker %d MatchSkillsFromPaths mismatch", workerID)
					return
				}
			}
		}(w)
	}

	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}
}

func contains(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func TestSkillsGitErrDetailRedactsSecretsAndURLUserinfo(t *testing.T) {
	pat := "ghp_" + strings.Repeat("Q1w2E3r4T5", 4)
	emailPass := "MySec" + "ret99"
	atPass := "p@ss" + "word123"

	stderrMsg := prescreens.FormatGitErrDetail(
		errors.New("exit status 128"),
		"fatal: unable to access https://alice@corp.com:"+emailPass+"@github.com/org/repo.git "+
			"or https://user:"+atPass+"@github.com/org/repo.git with "+pat,
	)

	for _, secret := range []string{"alice@corp.com", emailPass, atPass, pat} {
		if strings.Contains(stderrMsg, secret) {
			t.Fatalf("FormatGitErrDetail leaked secret %q: %q", secret, stderrMsg)
		}
	}
	if strings.Count(stderrMsg, "https://***REDACTED***@github.com/org/repo.git") != 2 ||
		!strings.Contains(stderrMsg, "ghp_***REDACTED***") {
		t.Fatalf("unexpected FormatGitErrDetail output: %q", stderrMsg)
	}

	errMsg := prescreens.FormatGitErrDetail(errors.New("fatal https://user:"+atPass+"@github.com/org/repo.git "+pat), "")
	for _, secret := range []string{atPass, pat} {
		if strings.Contains(errMsg, secret) {
			t.Fatalf("FormatGitErrDetail err branch leaked secret %q: %q", secret, errMsg)
		}
	}
}

func TestMatchSkillsFromDiffExcludedModeFailsClosed(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	excludedRepo := filepath.Join(tmp, "excluded-repo")
	initGitRepo(t, excludedRepo)

	if err := os.WriteFile(filepath.Join(excludedRepo, "README.md"), []byte("# Excluded\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, excludedRepo, "add", "-A")
	runGitCmd(t, excludedRepo, "commit", "-m", "initial")

	ucPath, err := config.UserConfigPath(config.ResolveOptions{HomeDir: home})
	if err != nil {
		t.Fatal(err)
	}
	ucOpts := config.DefaultUserConfigInitOptions()
	ucOpts.ExcludePaths = []string{excludedRepo}
	if _, err := config.WriteUserConfig(ucPath, ucOpts); err != nil {
		t.Fatal(err)
	}

	paths, routing, inv, err := MatchSkillsFromDiff(context.Background(), excludedRepo, MatchFromDiffOptions{
		HomeDir: home,
	})
	if err == nil {
		t.Fatal("expected MatchSkillsFromDiff to fail closed in ModeExcluded")
	}
	var skillsErr *SkillsError
	if !errors.As(err, &skillsErr) {
		t.Fatalf("expected *SkillsError, got %T (%v)", err, err)
	}
	if !strings.Contains(err.Error(), "excluded by user config") {
		t.Fatalf("unexpected error message: %q", err.Error())
	}
	if paths != nil || inv != nil || len(routing.Domains) != 0 {
		t.Fatalf("expected empty results on ModeExcluded failure, got paths=%v inv=%v routing=%+v", paths, inv, routing)
	}

	t.Run("user_config_masked_propagates_deduplicated", func(t *testing.T) {
		maskedHome := filepath.Join(tmp, "masked-home")
		if err := os.MkdirAll(maskedHome, 0o700); err != nil {
			t.Fatal(err)
		}
		xdgTmp, err := os.MkdirTemp("", "stewardkit-skills-xdg-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(xdgTmp) })
		maskedEnv := map[string]string{
			"HOME":            maskedHome,
			"XDG_CONFIG_HOME": xdgTmp,
		}
		repo := filepath.Join(tmp, "masked-repo")
		initGitRepo(t, repo)
		if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# Masked\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmd(t, repo, "add", "-A")
		runGitCmd(t, repo, "commit", "-m", "initial")
		if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		assertMaskedOnce := func(label string, warnings []string) {
			t.Helper()
			count := 0
			for _, w := range warnings {
				if strings.Contains(w, "user_config_masked") {
					count++
				}
			}
			if count != 1 {
				t.Fatalf("%s: expected exactly 1 user_config_masked warning, got %d in %v", label, count, warnings)
			}
		}

		dInv, err := DiscoverSkills(context.Background(), DiscoverOptions{
			RepoRoot: repo,
			HomeDir:  maskedHome,
			Env:      maskedEnv,
			Platform: "linux",
		})
		if err != nil {
			t.Fatalf("DiscoverSkills: %v", err)
		}
		assertMaskedOnce("DiscoverSkills", dInv.Warnings)

		bpRes, err := ListBlueprints(context.Background(), ListBlueprintsOptions{
			RepoRoot: repo,
			HomeDir:  maskedHome,
			Env:      maskedEnv,
			Platform: "linux",
		})
		if err != nil {
			t.Fatalf("ListBlueprints: %v", err)
		}
		assertMaskedOnce("ListBlueprints", bpRes.Warnings)

		_, _, fdInv, err := MatchSkillsFromDiff(context.Background(), repo, MatchFromDiffOptions{
			HomeDir:  maskedHome,
			Env:      maskedEnv,
			Platform: "linux",
		})
		if err != nil {
			t.Fatalf("MatchSkillsFromDiff: %v", err)
		}
		assertMaskedOnce("MatchSkillsFromDiff", fdInv.Warnings)

		pRes, err := MatchSkillsForPresetOrDomains(context.Background(), repo, PresetOrDomainsMatchOptions{
			Preset:   "arena",
			HomeDir:  maskedHome,
			Env:      maskedEnv,
			Platform: "linux",
		})
		if err != nil {
			t.Fatalf("MatchSkillsForPresetOrDomains: %v", err)
		}
		assertMaskedOnce("MatchSkillsForPresetOrDomains", pRes.Warnings)
	})
}
