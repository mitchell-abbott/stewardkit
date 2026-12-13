# Refactor Nits

Optional internal structural cleanups outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` | #59 | `src/stewardkit/config.py` | Split `config.py` into smaller internal submodules (`_paths.py`, `_schema.py`, `_loaders.py`, `_serialize.py`) while preserving public re-exports—pure internal readability and maintainability refactor deferred for a future cleanup pass to avoid unnecessary import churn (logged Dec 2, 2026, 6:22 PM CT). |
| `Open` |  | `internal/testparsers/python.go` | Remove dead local variable `expectParam` assigned and discarded in `parseFuncDef` (Stage 3 Round 1 triage). (feat/go-v1-test-parsers, logged Dec 12, 2026, 11:50 PM CST) |
