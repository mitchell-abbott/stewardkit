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
| `Open` | `src/stewardkit/test_parsers/vbnet.py` | `:` statement-separator branch comment mentions attributes not spanning statements while only clearing `pending_modifiers` (optional `has_test_attr = False` cleanup) (`feat/test-parity-enterprise-data-languages`, logged Dec 5, 2026, 9:09 PM CT). |
| `Open` | `tests/test_enterprise_data_parsers.py` | `test_check_tests_parity_end_to_end_across_all_enterprise_and_data_languages` asserts exact `SUPPORTED_LANGUAGE_NAMES`/`SUPPORTED_LANGUAGE_SUMMARY` equality (optionally relax to membership + structural checks to avoid PR 5 churn) (`feat/test-parity-enterprise-data-languages`, logged Dec 5, 2026, 9:09 PM CT). |
| `Open` | `src/stewardkit/test_parsers/vbnet.py:370-378` | `_skip_vb_attr_block` rescans contiguous `NEWLINE` runs per newline token; jumping directly to `p_fwd` when allowed avoids redundant inner scans (`feat/test-parity-enterprise-data-languages`, logged Dec 5, 2026, 9:16 PM CT). |
| `Open` | `src/stewardkit/test_parsers/helm.py:58` | Remove unused `n = len(text)` local variable (`NA1`, `feat/test-parity-iac-policy-languages`, logged Dec 5, 2026, 9:49 PM CT). |
| `Open` | `src/stewardkit/test_parsers/helm.py:364-365` | Convert `_parse_yaml_scalar` next-line fallback to an iterative loop and reuse `_is_seq_item` (`NA4`, `feat/test-parity-iac-policy-languages`, logged Dec 5, 2026, 9:49 PM CT). |
| `Open` | `src/stewardkit/test_parsers/helm.py:502-617` | Factor repeated `_is_seq_item` + `_split_yaml_mapping` + `_skip_value_multiline_or_block` skip pattern into a small helper (`R2-N1`, `feat/test-parity-iac-policy-languages`, logged Dec 5, 2026, 9:54 PM CT). |
