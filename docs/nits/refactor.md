# Refactor Nits

Optional internal structural cleanups outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `internal/config/schema.go:688-694` | Trim leading dot before splitting extension stem in validateSpecialistsRepoDir so .git~1.ext stays symmetric with GIT~1.ext (feat/v1-1-specialists-config, logged Dec 14, 2026, 11:54 AM CST) |
| `Open` |  | `internal/skills/tailor_store.go:184` | Treat mixed leading slashes (\/ and /\) as Windows UNC prefixes in volumeNameForOS for strict parity with Go stdlib filepath.VolumeName (feat/v1-1-tailor-engine, logged Dec 14, 2026, 3:56 PM CST) |
| `Open` |  | `internal/skills/tailor_context.go:1495-1500` | Use rune-safe truncation in shortHash defensively against synthetic non-ASCII inputs (feat/v1-1-tailor-engine, logged Dec 14, 2026, 3:56 PM CST) |
| `Open` |  | `internal/sweepprep/sweepprep.go` | Consolidate writeBundleSafely onto shared fsutil.WriteFileSafelyForRepo to prevent drift between the two safe --out writers (feat/v1-1-tailor-cli, logged Dec 14, 2026, 5:53 PM CST) |
| `Open` |  | `internal/skills/tailor_store.go:resolveTailorCacheBaseWithEnv` | Consolidate test-only resolveTailorCacheBaseWithEnv / resolveTailorCacheRootWithEnv onto resolveTailorCacheBaseForStore so cache-base resolution logic lives in one helper. (feat/v1-1-tailor-routing, logged Dec 14, 2026, 10:32 PM CST) |
| `Open` |  | `internal/skills/validate.go` | Extract shared matchEscapedBacktickSpan helper across the three HTML-comment/backtick scanners to eliminate duplicated cursor state-machine code. (feat/v1-1-tailor-docs-skills, logged Dec 14, 2026, 11:36 PM CST) |
| `Open` |  | `internal/skills/validate.go:maskFalseNegationsSameLen` | Preserve tab alongside space and form-feed in maskFalseNegationsSameLen for direct unit-test callers and tidy curly quotes introduced by gofmt in inline backtick doc comments. (feat/v1-1-tailor-docs-skills, logged Dec 15, 2026, 12:19 PM CST) |
| `Open` |  | `internal/config/schema.go:738` | DefaultSimplifyConfig duplicates ProfileDefaults[profile].SimplifyDedupPrescreen via profile != "light"; could derive from ProfileDefaults with standard fallback. (feat/v1-2-simplify-config, logged Dec 15, 2026, 9:49 PM CST) |
| `Open` |  | `internal/prescreens/dedup.go` | Optional extraction of shared partition-scanner scaffolding between `scanPartitionDiffDedup` and `scanPartitionRepoClusters` (and pre-existing `sweepprep/render.go` Security/Performance section duplication, candidate for future `steward-simplify`). (feat/v1-2-dedup-prescreen, logged Dec 15, 2026, 10:59 PM CST) |
| `Open` |  | `internal/sweepprep/simplify.go:165,249` | `prepareSimplifyScopeSweep` validates `--scope` twice (`ValidateScopePaths` early before checks/tests, then inside `simplify.Analyze`); acceptable TOCTOU defense-in-depth, consider documenting or sharing normalized targets cleanly. (feat/v1-2-simplify-sweep-engine, logged Dec 16, 2026, 9:35 AM CST) |
| `Open` |  | `internal/simplify/simplify.go:939-959` | Add `Occurrences[0].EndLine`, `CloneType`, and `len(Occurrences)` tie-breakers in `filterAndRankCloneClusters` for a strict total sort order. (feat/v1-2-simplify-sweep-engine, logged Dec 16, 2026, 9:35 AM CST) |
