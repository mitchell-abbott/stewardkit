# Refactor Nits

Optional internal structural cleanups outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Location | Note |
| --- | --- | --- |
| `Open` | `src/stewardkit/config.py` | Split `config.py` into smaller internal submodules (`_paths.py`, `_schema.py`, `_loaders.py`, `_serialize.py`) while preserving public re-exports—pure internal readability and maintainability refactor deferred for a future cleanup pass to avoid unnecessary import churn (logged Dec 2, 2026, 6:22 PM CT). |
| `Open` | `src/stewardkit/test_parity.py:183-186` | `_is_unsupported_language_test_file` could check `UNSUPPORTED_TEST_FILE_RE` before `_match_c_family_adapter` to skip `.rs` reads (`feat/test-parity-c-family-languages`, logged Dec 5, 2026, 5:39 PM CT). |
| `Open` | `src/stewardkit/test_parsers/_c_family.py:400` | Clean up stale inline comment at `_c_family.py:400` (`feat/test-parity-c-family-languages`, logged Dec 5, 2026, 5:39 PM CT). |
