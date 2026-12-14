# Performance Nits

Out-of-bar items in the `performance` category (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `internal/skills/tailor_store.go:969-979` | Avoid duplicate cache base resolution in WriteTailoredSkill (resolveTailorCacheBaseWithEnv + ResolveTailorCacheRoot) (feat/v1-1-tailor-engine, logged Dec 14, 2026, 3:56 PM CST) |
