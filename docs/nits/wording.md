# Wording Nits

Optional prose, comments, and phrasing polish outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `docs/configuration.md:41` | Reconcile the `doctor` check-count phrasing between the command overview and diagnostics table heading (Stage 6 R1 Code nit). (feat/go-v1-cutover-and-distribution, logged Dec 13, 2026, 3:19 PM CST) |
| `Open` |  | `docs/intent.md:20` | Align boolean casing on `pause_required` with lowercase TOML/JSON style on next owner-approved intent edit (Stage 6 R1 Code nit). (feat/go-v1-cutover-and-distribution, logged Dec 13, 2026, 3:19 PM CST) |
| `Open` |  | `docs/how-it-works.md:381` | Reorder the `commit-bump` summary bullet clauses to mirror exact workflow step chronology (Stage 6 R2 Code nit). (feat/go-v1-cutover-and-distribution, logged Dec 13, 2026, 3:40 PM CST) |
| `Open` |  | `internal/cli/sweep_prep.go:268-271,internal/sweepprep/render.go:975-978` | Label empty BaseSHA as unresolved rather than unborn when HeadSHA is non-empty and the configured default base ref does not exist (Stage 7 Code Review R1B). (feat/go-v1-code-first-audit, logged Dec 13, 2026, 5:44 PM CST) |
| `Open` |  | `docs/how-it-works.md:309,314` | Include -z in the git grep flag summary at line 309 and mention partially staged divergent (MM/AM/RM/CM/MD) HEAD->index diffs alongside staged-only reverted changes at line 314 (Stage 7 Code Review R2). (feat/go-v1-code-first-audit, logged Dec 13, 2026, 6:08 PM CST) |
