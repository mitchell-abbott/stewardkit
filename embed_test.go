package stewardkit_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit"
)

func TestKitAssetsEmbedded(t *testing.T) {
	t.Parallel()

	requiredFiles := []string{
		"rules/AGENTS.md",
		"assets/logo.svg",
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
