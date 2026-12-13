# Performance Nits

Out-of-bar items in the `performance` category (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `internal/cli/config.go:70,84; internal/gitutil/gitutil.go:149-153` | Deduplicate DetectGitContext between ResolveWithSources and stewardkit config in Global/Excluded Mode, and combine main/master git show-ref checks in InferDefaultBranch (feat/go-v1-foundation). (feat/go-v1-foundation, logged Dec 12, 2026, 8:22 PM CST) |
| `Open` |  | `internal/timeutil/timeutil.go:46,64,79,127-131` | Cache validated *time.Location entries in a sync.Map (or return *time.Location from ResolveTimezone) to avoid duplicate loadStrictIANA calls per FormatTimestamp (feat/go-v1-foundation). (feat/go-v1-foundation, logged Dec 12, 2026, 8:22 PM CST) |
