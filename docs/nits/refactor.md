# Refactor Nits

Optional internal structural cleanups outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Location | Note |
| --- | --- | --- |
| `Open` | `src/stewardkit/config.py` | Split `config.py` into smaller internal submodules (`_paths.py`, `_schema.py`, `_loaders.py`, `_serialize.py`) while preserving public re-exports—pure internal readability and maintainability refactor deferred for a future cleanup pass to avoid unnecessary import churn (logged Dec 2, 2026, 6:22 PM CT). |
| `Open` | `src/stewardkit/test_parity.py:183-186` | `_is_unsupported_language_test_file` could check `UNSUPPORTED_TEST_FILE_RE` before `_match_c_family_adapter` to skip `.rs` reads (`feat/test-parity-c-family-languages`, logged Dec 5, 2026, 5:39 PM CT). |
| `Open` | `src/stewardkit/test_parsers/_c_family.py:400` | Clean up stale inline comment at `_c_family.py:400` (`feat/test-parity-c-family-languages`, logged Dec 5, 2026, 5:39 PM CT). |
| `Open` | `src/stewardkit/test_parsers/r_lang.py:14` | Remove unused `skip_balanced` import (`feat/test-parity-scripting-languages`, logged Dec 5, 2026, 7:04 PM CT). |
| `Open` | `src/stewardkit/test_parsers/r_lang.py:117-119` | Track escaped-newline line counts inside backticked identifiers (`feat/test-parity-scripting-languages`, logged Dec 5, 2026, 7:04 PM CT). |
| `Open` | `src/stewardkit/test_parsers/ruby.py:441` | Preserve `_added` line count inside string interpolation instead of discarding it (`feat/test-parity-scripting-languages`, logged Dec 5, 2026, 7:04 PM CT). |
| `Open` | `src/stewardkit/test_parsers/ruby.py:692-694` | Remove unreachable `is_ident_name` setter guard in `_is_ruby_endless_def` (`feat/test-parity-scripting-languages`, logged Dec 5, 2026, 7:20 PM CT). |
