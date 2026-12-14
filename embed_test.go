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
		"plugin.json",
		".claude-plugin/plugin.json",
		".claude-plugin/marketplace.json",
		"skills/steward-init/SKILL.md",
		"skills/steward-orchestrate/SKILL.md",
		"skills/steward-sweep/SKILL.md",
		"skills/steward-intent-bar/SKILL.md",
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
		})
	}
}
