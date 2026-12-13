# Refactor Nits

Optional internal structural cleanups outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` | #59 | `src/stewardkit/config.py` | Split `config.py` into smaller internal submodules (`_paths.py`, `_schema.py`, `_loaders.py`, `_serialize.py`) while preserving public re-exports—pure internal readability and maintainability refactor deferred for a future cleanup pass to avoid unnecessary import churn (logged Dec 2, 2026, 6:22 PM CT). |
| `Open` |  | `internal/testparsers/python.go` | Remove dead local variable `expectParam` assigned and discarded in `parseFuncDef` (Stage 3 Round 1 triage). (feat/go-v1-test-parsers, logged Dec 12, 2026, 11:50 PM CST) |
| `Open` |  | `internal/testparsers/perl.go; internal/testparsers/ruby.go; internal/testparsers/scala.go` | Minor naming consistency: unexported pre-charged budget flag is named `budgetReserved` in Perl/Ruby vs `preCharged` in Scala (Stage 3 Round 3 triage). (feat/go-v1-test-parsers, logged Dec 13, 2026, 1:08 AM CST) |
| `Open` |  | `internal/testparsers/types.go` | Add brief doc comment on `ScopeNode.Depth` and `ScopeNode.TotalNameBytes` noting `PushScope` maintains these invariants (Stage 3 Round 3 triage). (feat/go-v1-test-parsers, logged Dec 13, 2026, 1:08 AM CST) |
| `Open` |  | `internal/perfspecs/types.go; internal/perfspecs/companions.go` | Remove dead compiled regexes `webRenderBlockingScriptRE` and `webImgTagRE` (bypassed by custom `Match` predicates; removal also clears advisory `perf_prescreen` notice) (Stage 4 Round 1 triage). (feat/go-v1-bar-and-prescreens, logged Dec 13, 2026, 3:07 AM CST) |
| `Open` |  | `internal/checkbar/checkbar.go` | `ResolveDirStrictCycles` already rejects non-directory repo paths, making the subsequent `IsDir` branch unreachable and slightly shifting error wording vs Python `check_bar.py` (Stage 4 Round 1 triage). (feat/go-v1-bar-and-prescreens, logged Dec 13, 2026, 3:07 AM CST) |
| `Open` |  | `internal/checkbar/checkbar.go` | `findQuantityWithUnitMatches` checks `occupiedMask` before appending each span and `recordMatch` re-checks it on returned spans (benign redundancy) (Stage 4 Round 2 triage). (feat/go-v1-bar-and-prescreens, logged Dec 13, 2026, 5:22 AM CST) |
| `Open` |  | `internal/checkbar/checkbar.go:494` | Reuse isASCIIWhitespace(lower[j]) in findQuantityWithUnitMatches instead of inline ASCII whitespace byte comparisons (Stage 4 Round 5 Code/Perf review nit). (feat/go-v1-bar-and-prescreens, logged Dec 13, 2026, 10:58 AM CST) |
| `Open` |  | `internal/skills/read_unix.go:25` | Retry `syscall.Open` on `syscall.EINTR` in `internal/skills/read_unix.go` and `internal/doctor/disk_unix.go` for resilience on interruptible mounts (Stage 5 R1 Code nit). (feat/go-v1-sweep-and-ops, logged Dec 13, 2026, 12:20 PM CST) |
| `Open` |  | `internal/fsutil/symlink_unix.go:31` | Export `fsutil.IsInfoSymlinkOrJunction(os.FileInfo) bool` to deduplicate identical Unix/Windows `isInfoSymlinkOrJunction` helpers across `fsutil`, `delivery`, and `findings` (Stage 5 R2 Code nit). (feat/go-v1-sweep-and-ops, logged Dec 13, 2026, 1:12 PM CST) |
