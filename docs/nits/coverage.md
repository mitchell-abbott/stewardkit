# Coverage Nits

Optional non-bug edge-case test ideas outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Location | Note |
| --- | --- | --- |
| `Open` | `tests/test_cli_init_sync.py` | Optional coverage test verifying `cfg.config_warnings` (`schema_version > 1`) merges cleanly with `sync_warnings` in `stewardkit config` (logged Dec 5, 2026, 2:19 AM CT). |
| `Open` | `src/stewardkit/test_parity.py:53` | Optional edge-case coverage/handling for Cargo `src/bin/` vs. `"bin"` in `_SKIP_DIRS` (`feat/test-parity-c-family-languages`, logged Dec 5, 2026, 5:39 PM CT). |
| `Open` | `src/stewardkit/test_parsers/csharp.py` | Optional edge-case coverage for C# nullable/array tuple return types and contextual `record` in loops (`feat/test-parity-c-family-languages`, logged Dec 5, 2026, 5:39 PM CT). |
| `Open` | `src/stewardkit/test_parsers/swift.py` | Optional edge-case coverage for Swift `@Suite enum`, `extension` scopes, and non-`Void` XCTest helpers (`feat/test-parity-c-family-languages`, logged Dec 5, 2026, 5:39 PM CT). |
| `Open` | `src/stewardkit/test_parsers/go.py` | Optional edge-case coverage for Go `Example*` functions with parameters or return values (`feat/test-parity-c-family-languages`, logged Dec 5, 2026, 5:39 PM CT). |
| `Open` | `src/stewardkit/test_parsers/_c_family.py`, `src/stewardkit/test_parsers/php.py` | Optional edge-case coverage for PHP single-quoted escape decoding (`_c_family.py`) and Pest `it($name)->todo()` (`php.py`) (`feat/test-parity-c-family-languages`, logged Dec 5, 2026, 5:39 PM CT). |
| `Open` | `tests/test_niche_systems_parsers.py` | Optional test-fixture polish: populate `zig-out`/`deps` skipped dirs with dummy test files and add an explicit `C_FAMILY_ADAPTERS is EXTRA_LANGUAGE_ADAPTERS` alias assertion (`feat/test-parity-niche-systems-languages`, logged Dec 5, 2026, 6:16 PM CT). |
| `Open` | `src/stewardkit/test_parsers/cpp.py` | Optional edge-case handling/coverage for `#error`/`#warning` apostrophes and `splitlines()` vs. `split("\n")` (`feat/test-parity-niche-systems-languages`, logged Dec 5, 2026, 6:16 PM CT). |
