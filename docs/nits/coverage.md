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
| `Open` | `src/stewardkit/test_parsers/bats.py:114` | Optional edge-case coverage for `$$`/`$-` dynamic check in Bats test titles (`feat/test-parity-scripting-languages`, logged Dec 5, 2026, 7:04 PM CT). |
| `Open` | `src/stewardkit/test_parsers/ruby.py` | Optional edge-case coverage for unparenthesized Ruby regexes (`match /don't/`), backtick command literals, and `_is_ruby_cond_opener` after `\|` (`feat/test-parity-scripting-languages`, logged Dec 5, 2026, 7:04 PM CT). |
| `Open` | `src/stewardkit/test_parsers/ruby.py`, `src/stewardkit/test_parsers/perl.py` | Optional edge-case coverage for Ruby/Perl `__DATA__`/`__END__` fixture sections (`feat/test-parity-scripting-languages`, logged Dec 5, 2026, 7:04 PM CT). |
| `Open` | `src/stewardkit/test_parsers/perl.py` | Optional edge-case coverage for Perl autoquoted bareword `subtest auth => sub {}` (`feat/test-parity-scripting-languages`, logged Dec 5, 2026, 7:04 PM CT). |
| `Open` | `src/stewardkit/test_parsers/lua.py` | Optional edge-case coverage for Lua `..` before anonymous `function`, multi-level LuaUnit `M.Suite:testAdd`, and `Suite.testAdd = function() end` (`feat/test-parity-scripting-languages`, logged Dec 5, 2026, 7:04 PM CT). |
| `Open` | `src/stewardkit/test_parsers/bats.py:34-40` | Optional edge-case handling/coverage for `$'...'` `\n`/`\t` control-char decoding (`feat/test-parity-scripting-languages`, logged Dec 5, 2026, 7:20 PM CT). |
| `Open` | `src/stewardkit/test_parsers/perl.py:638-643` | Optional edge-case handling/coverage for v-string `package Foo v1.2.3 { ... }` (`feat/test-parity-scripting-languages`, logged Dec 5, 2026, 7:20 PM CT). |
| `Open` | `tests/test_scripting_parsers.py:367-369, 409-411` | Optional duplicate-name suite prefix assertions for `NamedFixture`/`partial()` (`feat/test-parity-scripting-languages`, logged Dec 5, 2026, 7:20 PM CT). |
| `Open` | `tests/test_scripting_parsers.py:224` | Follow `$_s{key}` / `$$s{key}` with a non-excluded operator like `? 1 : 0` to isolate `N2` tokenizer regressions from `_PERL_INVALID_QUOTE_DELIMS` (`feat/test-parity-scripting-languages`, logged Dec 5, 2026, 7:27 PM CT). |
| `Open` | `src/stewardkit/test_parsers/vbnet.py:609-616` | Symbolic `Operator +` does not increment `method_depth` (`End Operator` safely clamps to `0`) (`feat/test-parity-enterprise-data-languages`, logged Dec 5, 2026, 9:09 PM CT). |
| `Open` | `src/stewardkit/test_parsers/sql.py:274` | pgTAP `runtests()` default matches `^test` vs. intentional documented `test_*` prefix heuristic (`feat/test-parity-enterprise-data-languages`, logged Dec 5, 2026, 9:09 PM CT). |
| `Open` | `src/stewardkit/test_parsers/cobol.py:50` | Fixed-format col-7 `D`/`d` debug lines are not skipped as comments (`feat/test-parity-enterprise-data-languages`, logged Dec 5, 2026, 9:09 PM CT). |
| `Open` | `tests/test_enterprise_data_parsers.py` | `GRANT`/`REVOKE` guard in `sql.py` is not explicitly exercised alongside `DROP`/`ALTER` (`feat/test-parity-enterprise-data-languages`, logged Dec 5, 2026, 9:09 PM CT). |
| `Open` | `src/stewardkit/test_parsers/helm.py:52` | Optional edge-case handling/coverage for `---#foo` YAML doc-marker check (`NA2`, `feat/test-parity-iac-policy-languages`, logged Dec 5, 2026, 9:49 PM CT). |
| `Open` | `src/stewardkit/test_parsers/helm.py:156-161` | Optional edge-case handling/coverage for `_consume_double_quoted_scalar` escaped-newline `_is_doc_marker` guard (`NA3`, `feat/test-parity-iac-policy-languages`, logged Dec 5, 2026, 9:49 PM CT). |
| `Open` | `src/stewardkit/test_parsers/helm.py:488-498` | Optional edge-case support/coverage for flow-style `tests: [{it: "..."}]` items (`NA5`, `feat/test-parity-iac-policy-languages`, logged Dec 5, 2026, 9:49 PM CT). |
| `Open` | `src/stewardkit/test_parsers/terraform.py:289-290` | Optional edge-case handling/coverage for top-level non-object JSON in `.tftest.json` (`NA6`, `feat/test-parity-iac-policy-languages`, logged Dec 5, 2026, 9:49 PM CT). |
| `Open` | `tests/test_iac_policy_parsers.py:442-446` | Optionally assert `bad_report.unsupported_test_files == []` and add Erlang/Julia/Groovy unsupported-language fixtures (`NB1`, `feat/test-parity-iac-policy-languages`, logged Dec 5, 2026, 9:49 PM CT). |
