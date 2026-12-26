package stewardkit_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit"
	"github.com/mitchell-abbott/stewardkit/internal/doctor"
	"github.com/mitchell-abbott/stewardkit/internal/harnesses"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
)

func TestKitAssetsEmbedded(t *testing.T) {
	t.Parallel()

	requiredFiles := []string{
		"rules/AGENTS.md",
		"assets/logo.svg",
		"hooks.json",
		"hooks/hooks.json",
		"plugin.json",
		".claude-plugin/plugin.json",
		".claude-plugin/marketplace.json",
		"skills/steward-init/SKILL.md",
		"skills/steward-orchestrate/SKILL.md",
		"skills/steward-sweep/SKILL.md",
		"skills/steward-intent-bar/SKILL.md",
		"skills/steward-simplify/SKILL.md",
	}

	for _, rel := range requiredFiles {
		t.Run(rel, func(t *testing.T) {
			t.Parallel()

			data, err := stewardkit.KitAssets.ReadFile(rel)
			if err != nil {
				t.Fatalf("ReadFile(%q) failed: %v", rel, err)
			}
			if len(strings.TrimSpace(string(data))) == 0 {
				t.Fatalf("embedded asset %q is empty", rel)
			}

			if strings.HasSuffix(rel, ".json") {
				var obj map[string]any
				if err := json.Unmarshal(data, &obj); err != nil {
					t.Fatalf("embedded manifest %q is not valid JSON: %v", rel, err)
				}
				if len(obj) == 0 {
					t.Fatalf("embedded manifest %q decoded to empty JSON object", rel)
				}
			}

			if strings.HasSuffix(rel, ".svg") {
				svgText := string(data)
				lower := strings.ToLower(svgText)
				if !strings.Contains(lower, "<svg") || !strings.Contains(svgText, "viewBox=") {
					t.Fatalf("embedded SVG %q missing <svg or viewBox=", rel)
				}
				for _, forbidden := range []string{"<script", "<foreignobject", "javascript:", "xlink:href", "onload=", "onclick="} {
					if strings.Contains(lower, forbidden) {
						t.Fatalf("embedded SVG %q contains forbidden construct %q", rel, forbidden)
					}
				}
			}
		})
	}
}

func TestBundledKitAssetsAndOdysseusContract(t *testing.T) {
	t.Parallel()

	tempKit := t.TempDir()
	var embeddedSkills []string
	err := fs.WalkDir(stewardkit.KitAssets, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == "." {
			return nil
		}
		dest := filepath.Join(tempKit, filepath.FromSlash(p))
		if d.IsDir() {
			return os.MkdirAll(dest, 0o755)
		}
		data, err := stewardkit.KitAssets.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dest, data, 0o644); err != nil {
			return err
		}
		parts := strings.Split(p, "/")
		if len(parts) == 3 && parts[0] == "skills" && parts[2] == "SKILL.md" {
			embeddedSkills = append(embeddedSkills, parts[1])
		}
		return nil
	})
	if err != nil {
		t.Fatalf("extracting stewardkit.KitAssets failed: %v", err)
	}

	// Create embed.go sentinel so source-checkout rules (including marketplace.json) are enforced.
	if err := os.WriteFile(filepath.Join(tempKit, "embed.go"), []byte("package stewardkit\n"), 0o644); err != nil {
		t.Fatalf("writing embed.go sentinel failed: %v", err)
	}

	if errs := doctor.ValidateKitManifests(tempKit); len(errs) != 0 {
		t.Fatalf("ValidateKitManifests(extracted KitAssets) failed:\n- %s", strings.Join(errs, "\n- "))
	}

	// Assert 1:1 set parity between skills/*/SKILL.md in KitAssets and installer.ManagedSkillNames.
	sort.Strings(embeddedSkills)
	wantSkills := slices.Clone(installer.ManagedSkillNames)
	sort.Strings(wantSkills)
	if !slices.Equal(embeddedSkills, wantSkills) {
		t.Fatalf("embedded skills/*/SKILL.md = %v, want 1:1 parity with installer.ManagedSkillNames = %v", embeddedSkills, wantSkills)
	}

	// Assert rules/AGENTS.md in KitAssets respects Antigravity byte cap, lists all 5 Hard Bans,
	// and mentions every skill in installer.ManagedSkillNames.
	rulesBytes, err := stewardkit.KitAssets.ReadFile("rules/AGENTS.md")
	if err != nil {
		t.Fatalf("ReadFile(rules/AGENTS.md) failed: %v", err)
	}
	if len(rulesBytes) > harnesses.AntigravityMaxRuleBytes {
		t.Fatalf("embedded rules/AGENTS.md is %d bytes, exceeds AntigravityMaxRuleBytes (%d)", len(rulesBytes), harnesses.AntigravityMaxRuleBytes)
	}
	rulesText := string(rulesBytes)
	requiredHardBans := []string{
		"## Hard Bans",
		"1. **Lead never edits or mutates git",
		"2. **No un-swept post-sweep pushes:",
		"3. **Mandatory independent triage & fix verification:",
		"4. **Turn-0, branch, & post-compaction re-read:",
		"5. **Whole-class sibling sweep:**",
	}
	for _, want := range requiredHardBans {
		if !strings.Contains(rulesText, want) {
			t.Errorf("embedded rules/AGENTS.md missing required Hard Ban marker %q", want)
		}
	}
	if strings.Contains(rulesText, "\n6. **") {
		t.Errorf("embedded rules/AGENTS.md unexpectedly contains a 6th Hard Ban entry")
	}
	for _, skill := range installer.ManagedSkillNames {
		if !strings.Contains(rulesText, "`"+skill+"`") {
			t.Errorf("embedded rules/AGENTS.md does not mention managed skill %q", skill)
		}
	}
}

func TestNoMachineSpecificPathsInKitAssets(t *testing.T) {
	t.Parallel()

	forbiddenPatterns := []struct {
		label      string
		needle     string
		ignoreCase bool
	}{
		{label: "/Users/", needle: "/Users/"},
		{label: `C:\Users\`, needle: `c:\users\`, ignoreCase: true},
		{label: "/home/", needle: "/home/"},
	}

	filesChecked := 0
	err := fs.WalkDir(stewardkit.KitAssets, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		filesChecked++
		data, err := stewardkit.KitAssets.ReadFile(p)
		if err != nil {
			return err
		}
		text := string(data)
		lower := strings.ToLower(text)
		for _, pat := range forbiddenPatterns {
			haystack := text
			if pat.ignoreCase {
				haystack = lower
			}
			if strings.Contains(haystack, pat.needle) {
				t.Errorf("embedded asset %q contains hardcoded machine-specific path prefix %q", p, pat.label)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking stewardkit.KitAssets failed: %v", err)
	}
	if filesChecked == 0 {
		t.Fatal("expected stewardkit.KitAssets to contain at least one file")
	}

	t.Run("no_repo_only_dogfood_leaks_in_rules_and_skills", func(t *testing.T) {
		forbiddenDogfood := []string{
			"os.Root",
			"CGO_ENABLED=0",
			"release/next",
			"bump-version",
			"Code-First Deterministic Skill Rule",
			"Mandatory Self-Dogfooding Rule",
			"ROADMAP.local.md",
		}
		checked := 0
		for _, rootDir := range []string{"rules", "skills"} {
			walkErr := fs.WalkDir(stewardkit.KitAssets, rootDir, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() {
					return nil
				}
				checked++
				data, rerr := stewardkit.KitAssets.ReadFile(p)
				if rerr != nil {
					return rerr
				}
				text := string(data)
				for _, needle := range forbiddenDogfood {
					if strings.Contains(text, needle) {
						t.Errorf("embedded asset %q contains repo-only dogfood leak %q", p, needle)
					}
				}
				return nil
			})
			if walkErr != nil {
				t.Fatalf("walking stewardkit.KitAssets/%s failed: %v", rootDir, walkErr)
			}
		}
		if checked == 0 {
			t.Fatal("expected at least one embedded file under rules/ and skills/")
		}
	})
}
