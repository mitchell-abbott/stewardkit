// Package stewardkit embeds the canonical StewardKit plugin assets (skills,
// standing rules, plugin logo, and Antigravity / Claude Code manifests) into the compiled binary.
package stewardkit

import "embed"

// KitAssets contains the bundled StewardKit skills, standing rules, plugin logo, and plugin manifests.
//
//go:embed skills rules/AGENTS.md assets/logo.svg plugin.json .claude-plugin/plugin.json .claude-plugin/marketplace.json
var KitAssets embed.FS
