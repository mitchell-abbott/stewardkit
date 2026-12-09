# Coverage Nits

Optional non-bug edge-case test ideas outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` | #23 | `src/stewardkit/test_parsers/csharp.py` | Optional edge-case coverage for C# nullable/array tuple return types and contextual `record` in loops (`feat/test-parity-c-family-languages`, logged Dec 5, 2026, 5:39 PM CT). |
| `Open` | #24 | `src/stewardkit/test_parsers/swift.py` | Optional edge-case coverage for Swift `@Suite enum`, `extension` scopes, and non-`Void` XCTest helpers (`feat/test-parity-c-family-languages`, logged Dec 5, 2026, 5:39 PM CT). |
| `Open` | #25 | `src/stewardkit/test_parsers/go.py` | Optional edge-case coverage for Go `Example*` functions with parameters or return values (`feat/test-parity-c-family-languages`, logged Dec 5, 2026, 5:39 PM CT). |
| `Open` | #26 | `src/stewardkit/test_parsers/_c_family.py`, `src/stewardkit/test_parsers/php.py` | Optional edge-case coverage for PHP single-quoted escape decoding (`_c_family.py`) and Pest `it($name)->todo()` (`php.py`) (`feat/test-parity-c-family-languages`, logged Dec 5, 2026, 5:39 PM CT). |
| `Open` | #30 | `src/stewardkit/test_parsers/ruby.py` | Optional edge-case coverage for unparenthesized Ruby regexes (`match /don't/`), backtick command literals, and `_is_ruby_cond_opener` after `\|` (`feat/test-parity-scripting-languages`, logged Dec 5, 2026, 7:04 PM CT). |
| `Open` | #32 | `src/stewardkit/test_parsers/perl.py` | Optional edge-case coverage for Perl autoquoted bareword `subtest auth => sub {}` (`feat/test-parity-scripting-languages`, logged Dec 5, 2026, 7:04 PM CT). |
| `Open` | #33 | `src/stewardkit/test_parsers/lua.py` | Optional edge-case coverage for Lua `..` before anonymous `function`, multi-level LuaUnit `M.Suite:testAdd`, and `Suite.testAdd = function() end` (`feat/test-parity-scripting-languages`, logged Dec 5, 2026, 7:04 PM CT). |
| `Open` | #44 | `src/stewardkit/test_parsers/helm.py:488-498` | Optional edge-case support/coverage for flow-style `tests: [{it: "..."}]` items (`NA5`, `feat/test-parity-iac-policy-languages`, logged Dec 5, 2026, 9:49 PM CT). |
| `Open` | #45 | `src/stewardkit/test_parsers/terraform.py:289-290` | Optional edge-case handling/coverage for top-level non-object JSON in `.tftest.json` (`NA6`, `feat/test-parity-iac-policy-languages`, logged Dec 5, 2026, 9:49 PM CT). |
| `Open` | #50 | `src/stewardkit/nits.py:219-236` | `parse_nits_text` does not skip triple-backtick fenced code blocks before the main Markdown table (`NA1`, `feat/nits-archive-and-github-sync`, logged Dec 6, 2026, 3:35 PM CT). |
| `Open` | #51 | `src/stewardkit/nits.py:920,976` | `gh issue create` output parsing checks `#(\d+)` before `/issues/(\d+)` (prefer URL match first if `gh` prints notices) (`NA2`, `feat/nits-archive-and-github-sync`, logged Dec 6, 2026, 3:35 PM CT). |
| `Open` | #52 | `src/stewardkit/nits.py:869-900` | `--dry-run` does not mutate in-memory issue cache when two identical unlinked rows appear in the same run (`NA3`, `feat/nits-archive-and-github-sync`, logged Dec 6, 2026, 3:35 PM CT). |
| `Open` | #53 | `src/stewardkit/doctor.py:901-909` | `_check_nits_hygiene` checks `docs/nits` and active `*.md` symlinks but not `docs/nits/archive` symlink proactively (enforced fail-closed by `archive_nits`) (`NA4`, `feat/nits-archive-and-github-sync`, logged Dec 6, 2026, 3:35 PM CT). |
| `Open` | #54 | `tests/test_nits.py:264` | Internal test comment mentions symlinked archive dir while testing symlinked category file & escaping `--nits-dir` (`NA5`/`NB4`, `feat/nits-archive-and-github-sync`, logged Dec 6, 2026, 3:35 PM CT). |
| `Open` | | `tests/test_harnesses.py`, `tests/test_doctor.py`, `tests/test_install_global.py` | Optional Hermes edge-case test additions: escaping-symlink `$HERMES_HOME` check, `win32` `$HERMES_HOME` auto-detect, broken/cyclic symlink category dir in `_discover_specialist_skills`, and explicit `SOUL.md` symlink refusal (`feat/hermes-harness-support`, logged Dec 9, 2026, 11:37 AM CT). |
