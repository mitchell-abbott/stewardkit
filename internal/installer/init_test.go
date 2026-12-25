package installer_test

import (
	"context"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/installer"
)

func TestInitRepoArchitectHandoffProfilesAndNoArchitectHandoff(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	strPtr := func(s string) *string { return &s }

	cases := []struct {
		name               string
		profile            string
		noArchitectHandoff bool
		want               string
	}{
		{"light_default", "light", false, "off"},
		{"standard_default", "standard", false, "auto"},
		{"strict_default", "strict", false, "auto"},
		{"standard_no_architect_handoff", "standard", true, "off"},
		{"strict_no_architect_handoff", "strict", true, "off"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			home := t.TempDir()
			if _, err := installer.InitRepo(ctx, repo, installer.InitOptions{
				Profile:            strPtr(tc.profile),
				NoArchitectHandoff: tc.noArchitectHandoff,
			}); err != nil {
				t.Fatalf("InitRepo(%s): %v", tc.name, err)
			}

			loaded, err := config.Load(ctx, repo, config.LoadOptions{HomeDir: home})
			if err != nil {
				t.Fatalf("config.Load(%s): %v", tc.name, err)
			}
			if loaded.Specialists.ArchitectHandoff != tc.want {
				t.Errorf("reloaded Specialists.ArchitectHandoff = %q, want %q", loaded.Specialists.ArchitectHandoff, tc.want)
			}
		})
	}
}
