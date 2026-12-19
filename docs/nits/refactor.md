# Refactor Nits

Optional internal structural cleanups outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `internal/config/schema.go:688-694` | Trim leading dot before splitting extension stem in validateSpecialistsRepoDir so .git~1.ext stays symmetric with GIT~1.ext (feat/v1-1-specialists-config, logged Dec 14, 2026, 11:54 AM CST) |
| `Open` |  | `internal/skills/tailor_store.go:184` | Treat mixed leading slashes (\/ and /\) as Windows UNC prefixes in volumeNameForOS for strict parity with Go stdlib filepath.VolumeName (feat/v1-1-tailor-engine, logged Dec 14, 2026, 3:56 PM CST) |
| `Open` |  | `internal/skills/tailor_context.go:1495-1500` | Use rune-safe truncation in shortHash defensively against synthetic non-ASCII inputs (feat/v1-1-tailor-engine, logged Dec 14, 2026, 3:56 PM CST) |
| `Open` |  | `internal/skills/validate.go:maskFalseNegationsSameLen` | Preserve tab alongside space and form-feed in maskFalseNegationsSameLen for direct unit-test callers and tidy curly quotes introduced by gofmt in inline backtick doc comments. (feat/v1-1-tailor-docs-skills, logged Dec 15, 2026, 12:19 PM CST) |
| `Open` |  | `internal/simplify/simplify.go:939-959` | Add `Occurrences[0].EndLine`, `CloneType`, and `len(Occurrences)` tie-breakers in `filterAndRankCloneClusters` for a strict total sort order. (feat/v1-2-simplify-sweep-engine, logged Dec 16, 2026, 9:35 AM CST) |
| `Open` |  | `tools/bump-version/bump.go:720-746` | Deduplicate repeated `Lstat` + symlink/dir validation for `.stewardkit` and `.stewardkit/specialists` (flagged by advisory `dedup_prescreen`). (chore/release-bump-specialists, logged Dec 17, 2026, 9:30 PM CST) |
| `Open` |  | `internal/findings/findings.go:1494-1506, internal/findings/list.go:520-533` | clearActiveBranchRows and parseActiveFindings share an identical 13-line activeSections prefix before Completed Branches (2 sites, below Rule-of-Three); extract activeSectionsBeforeCompleted if a third caller appears. (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 9:03 PM CST) |
| `Open` |  | `internal/sweepprep/sweepprep.go:1331-1341` | Pre-existing local cleanGitEnv() duplicates exported gitutil.CleanGitEnv() verbatim; replace with gitutil.CleanGitEnv() in a future cleanup pass. (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 9:03 PM CST) |
| `Open` |  | `internal/sweepreceipt/receipt.go:341-407` | Three early-return VerifyResult literals repeat initialization of the same 5 non-nil empty slices; extract a small newEmptyVerifyResult helper in a future polish pass. (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 9:03 PM CST) |
| `Open` |  | `internal/fsutil/exec_resolve.go:291-524` | Optional future extraction of buildCandidateNames and resolveBlockedDirs from ResolveSafeExecutable in a dedicated --scope internal/fsutil refactor. (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 10:48 PM CST) |
| `Open` |  | `internal/sweepreceipt/hash.go:41-49,67-75,163-171,186-194` | Optional private prepareHashContext helper to deduplicate ctx/ModeExcluded/ctx.Err preambles across hash entrypoints (preserving AST-03 ModeExcluded guard invariants on exported functions). (feat/wave1-live-bugs-ast-fortress, logged Dec 19, 2026, 12:39 AM CST) |
| `Open` |  | `internal/hooks/harness_install.go:297-440` | Optional extraction of mergeCanonicalClaudeHooks from InstallHarnessHooks in a future refactor. (feat/wave3-hooks-hard-bans, logged Dec 19, 2026, 5:00 PM CST) |
| `Open` |  | `internal/cli/hooks.go:21, internal/cli/sweep_receipt.go:23` | Merge identical formatHookStringList and formatReceiptPassList helpers into one shared CLI helper. (feat/wave3-hooks-hard-bans, logged Dec 19, 2026, 5:00 PM CST) |
| `Open` |  | `internal/hooks/types.go:86` | Consolidate duplicate redactAnyValue helper across packages if a third caller appears. (feat/wave3-hooks-hard-bans, logged Dec 19, 2026, 5:00 PM CST) |
| `Open` |  | `internal/hooks/git_run.go:59` | Consolidate duplicate parseNULList helper across packages if a third caller appears. (feat/wave3-hooks-hard-bans, logged Dec 19, 2026, 5:00 PM CST) |
