# Security Nits

Out-of-bar items in the `security` category (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `internal/cli/skills_tailor.go:536-538,588-590,641-643; internal/skills/tailor_store.go:1169-1226` | Add terminal-control sanitization for cleanTailoredCache res.Skipped and runList warnings output (feat/v1-1-tailor-cli, logged Dec 14, 2026, 7:33 PM CST) |
| `Open` |  | `internal/skills/validate.go:3213-3220` | Advance past leading ASCII horizontal whitespace before taking the 64-byte lookahead in isolateBacktickSpanNegations (feat/v1-1-tailor-cli, logged Dec 14, 2026, 8:43 PM CST) |
| `Open` |  | `internal/skills/routing.go:MatchSkillsFromPaths` | Add defense-in-depth repoMode == config.ModeExcluded check when opts.Config == nil and a caller passes a manually constructed SkillsInventory with RepoMode == ModeExcluded. (feat/v1-1-tailor-routing, logged Dec 14, 2026, 10:09 PM CST) |
| `Open` |  | `internal/skills/skills.go:serializeMatches` | Apply redactRoutingText to optional non-nil Category pointer in serializeMatches / ToListJSONPayload for uniform string redaction across all JSON fields. (feat/v1-1-tailor-routing, logged Dec 14, 2026, 10:32 PM CST) |
| `Open` |  | `internal/skills/validate.go:validateAntiPoisoning,isClauseNegated` | Low-priority / deferred (owner-gated — blocked by AGENTS.md & docs/intent.md 1.17 Hard Blocker until explicitly approved): revisit semantic English double-negation inversions (e.g., Never block <payload>, Won't delay or block <payload>, Cease to block <payload>) and multi-verb English grammar handling in Gate E using a clean structural or dedicated design rather than ad-hoc regex expansion. (feat/v1-1-tailor-docs-skills, logged Dec 15, 2026, 6:30 PM CST) |
| `Open` |  | `.stewardkit/specialists/git-workflow/SKILL.md` | Optional cleanup of promoted_from/promoted_at cache-ID provenance metadata in .stewardkit/specialists/git-workflow/SKILL.md for frontmatter uniformity across committed repo specialists (one-way SHA-256 RepoCacheID prefix, not a secret or path). (chore/repo-tailored-specialists, logged Dec 15, 2026, 8:10 PM CST) |
| `Open` |  | `internal/config/schema.go:781` | Optional defense-in-depth: also reject unicode.Cf, unicode.Zl, and unicode.Zp in validateSimplifyIgnoreGlobs to match validateSpecialistsRepoDir. (feat/v1-2-simplify-config, logged Dec 15, 2026, 9:49 PM CST) |
| `Open` |  | `internal/config/load.go:146` | Optional 32-bit build hardening: range-check int64 against math.MinInt..math.MaxInt in parseIntStrict before converting to int. (feat/v1-2-simplify-config, logged Dec 15, 2026, 9:49 PM CST) |
| `Open` |  | `internal/sweepprep/render.go:662,1375` | Optional inline-code wrapping of peer file path inside `## Static Pre-Screens` Summary cell (already pipe/newline/BiDi-escaped via `escapeMDCell`). (feat/v1-2-dedup-prescreen, logged Dec 15, 2026, 10:59 PM CST) |
