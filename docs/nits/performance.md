# Performance Nits

Out-of-bar items in the `performance` category (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `internal/skills/tailor_store.go:969-979` | Avoid duplicate cache base resolution in WriteTailoredSkill (resolveTailorCacheBaseWithEnv + ResolveTailorCacheRoot) (feat/v1-1-tailor-engine, logged Dec 14, 2026, 3:56 PM CST) |
| `Open` |  | `internal/skills/validate.go, internal/skills/tailor_context.go, internal/skills/routing.go, internal/cli/skills_tailor.go` | Use lazy sync.Once regex compilation in validate.go and tailor_context.go to trim CLI cold-start time on non-skills commands, skip no-op git diff in CollectTailorChangedFiles when baseSHA == headSHA, and deduplicate store-dir resolution in skills_tailor.go (feat/v1-1-tailor-cli, logged Dec 14, 2026, 5:53 PM CST) |
