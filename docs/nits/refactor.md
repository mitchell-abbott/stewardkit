# Refactor Nits

Optional internal structural cleanups outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` | #59 | `src/stewardkit/config.py` | Split `config.py` into smaller internal submodules (`_paths.py`, `_schema.py`, `_loaders.py`, `_serialize.py`) while preserving public re-exports—pure internal readability and maintainability refactor deferred for a future cleanup pass to avoid unnecessary import churn (logged Dec 2, 2026, 6:22 PM CT). |
| `Open` |  | `internal/testparsers/python.go` | Remove dead local variable `expectParam` assigned and discarded in `parseFuncDef` (Stage 3 Round 1 triage). (feat/go-v1-test-parsers, logged Dec 12, 2026, 11:50 PM CST) |
| `Open` |  | `internal/testparsers/perl.go; internal/testparsers/ruby.go; internal/testparsers/scala.go` | Minor naming consistency: unexported pre-charged budget flag is named `budgetReserved` in Perl/Ruby vs `preCharged` in Scala (Stage 3 Round 3 triage). (feat/go-v1-test-parsers, logged Dec 13, 2026, 1:08 AM CST) |
| `Open` |  | `internal/testparsers/types.go` | Add brief doc comment on `ScopeNode.Depth` and `ScopeNode.TotalNameBytes` noting `PushScope` maintains these invariants (Stage 3 Round 3 triage). (feat/go-v1-test-parsers, logged Dec 13, 2026, 1:08 AM CST) |
