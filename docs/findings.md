# Findings & Sweep Log

Tracks active branch progress, review rounds, kept findings, and follow-ups for `stewardkit`. Exempt from reviewer findings (`bar.exempt_review_files`). Never delete dropped findings or follow-ups—mark them `Dropped` with the reason. All timestamps are in US Central Time (`CT`, 12-hour clock).

## Current Branch Overview

| Branch | Started (CT) | Status | Next Gate |
| --- | --- | --- | --- |
| `feat/test-parity-iac-policy-languages` | Dec 5, 2026, 9:34 PM CT | Clean (0 kept findings across Round 2 fresh re-review) — opening PR 5 | Open PR 5 for owner merge |

## Active Branch Steps & Kept Findings

- **Round 1 Frozen Review & Fixes (Dec 5, 2026, 9:49 PM CT):** Frozen read-only review + independent triage kept 4 `Bar #1` bugs (`F1`–`F4`) and dropped 9 out-of-bar items (`NA1`–`NA6`, `NB1`–`NB3`, logged in `docs/nits/`). All 4 kept finding classes were fixed and pinned with regression tests; ready for Round 2 fresh re-review.
- **Round 2 Fresh Re-Review (`6ab2a543`, Dec 5, 2026, 9:54 PM CT):** Fresh read-only re-review verified `F1`–`F4` fixed and cleared with **0 Bar findings** (1 refactor nit `R2-N1` logged in `docs/nits/refactor.md`). Final verified gates: `pytest` (214 passed), `stewardkit sync --check` (4/4 PASS), `stewardkit check-tests` (175/175 PASS, `doc_readers=0`), `stewardkit doctor --allow-missing-specialists` (PASS).

| ID | Triage | Bar | Status | Summary |
| --- | --- | --- | --- | --- |
| `F1` | Keep | Bar #1 (Bug) | Verified Fixed (Round 2) | `src/stewardkit/test_parsers/rego.py:117-143`: OPA v1.9+ template strings escape `{` with `\{` in both `$"..."` and raw `` $`...` `` and do not use `{{`/`}}` escaping (`{{...}}` is an interpolated set/object literal); fixed in `_scan_rego_template_string` and pinned. |
| `F2` | Keep | Bar #1 (Bug) | Verified Fixed (Round 2) | `src/stewardkit/test_parsers/rego.py:11-28,198-202,245-255`: `==` was tokenized as two `=` tokens and `at_line_start` omitted continuation keywords/operators (`if`, `else`, `with`, etc.), falsely matching `test_flag == true` in multiline `if` bodies; fixed by tokenizing `:=`/`==`/`!=`/`<=`/`>=` as `OP` and expanding `at_line_start` exclusions and pinned. |
| `F3` | Keep | Bar #1 (Bug) | Verified Fixed (Round 2) | `src/stewardkit/test_parsers/helm.py:275-280`: Mid-token apostrophes/quotes in plain scalars inside YAML flow collections (`{ note: Bob's service }`) toggled `in_quote` and swallowed subsequent tests; fixed by requiring a token-start boundary before entering `in_quote` and pinned. |
| `F4` | Keep | Bar #1 (Bug) | Verified Fixed (Round 2) | `src/stewardkit/test_parsers/helm.py:504-515,546-557,595,617`: Next-line quoted scalars/flow collections after mapping keys and nested sequence items fell through to `idx += 1`; fixed by routing through `_skip_value_multiline_or_block` and pinned. |
| `NA1` | Drop | Out of Bar (Refactor) | Dropped | `src/stewardkit/test_parsers/helm.py:58`: Unused `n = len(text)` variable — internal refactor cleanup logged in `docs/nits/refactor.md`. |
| `NA2` | Drop | Out of Bar (Coverage) | Dropped | `src/stewardkit/test_parsers/helm.py:52`: Edge-case `---#foo` doc-marker check — optional coverage nit logged in `docs/nits/coverage.md`. |
| `NA3` | Drop | Out of Bar (Coverage) | Dropped | `src/stewardkit/test_parsers/helm.py:156-161`: `_consume_double_quoted_scalar` escaped-newline `_is_doc_marker` guard — optional coverage nit logged in `docs/nits/coverage.md`. |
| `NA4` | Drop | Out of Bar (Refactor) | Dropped | `src/stewardkit/test_parsers/helm.py:364-365`: `_parse_yaml_scalar` next-line fallback iterative loop and `_is_seq_item` reuse — optional structural cleanup logged in `docs/nits/refactor.md`. |
| `NA5` | Drop | Out of Bar (Coverage) | Dropped | `src/stewardkit/test_parsers/helm.py:488-498`: Flow-style `tests: [{it: "..."}]` items — optional coverage edge case logged in `docs/nits/coverage.md`. |
| `NA6` | Drop | Out of Bar (Coverage) | Dropped | `src/stewardkit/test_parsers/terraform.py:289-290`: Top-level non-object JSON in `.tftest.json` — optional coverage edge case logged in `docs/nits/coverage.md`. |
| `NB1` | Drop | Out of Bar (Coverage) | Dropped | `tests/test_iac_policy_parsers.py:442-446`: Optional assertion `bad_report.unsupported_test_files == []` and Erlang/Julia/Groovy fixtures — test coverage polish logged in `docs/nits/coverage.md`. |
| `NB2` | Drop | Out of Bar (DX) | Dropped | `src/stewardkit/cli.py:431-436`: Pre-existing tabular `tests_parity` summary line omits `parse_errors=...` — ergonomic enhancement logged in `docs/nits/dx.md`. |
| `NB3` | Drop | Out of Bar (Wording) | Dropped | `docs/how-it-works.md:242`: Pre-existing `doctor` table row wording ("non-UTF-8 parse errors" vs. broader "parse errors") — wording polish logged in `docs/nits/wording.md`. |
| `R2-N1` | Drop | Out of Bar (Refactor) | Dropped | `src/stewardkit/test_parsers/helm.py:502-617`: Repeated `_is_seq_item` + `_split_yaml_mapping` + `_skip_value_multiline_or_block` skip pattern could be factored into a small helper — refactor cleanup logged in `docs/nits/refactor.md`. |

## Completed Branches

| Branch | Started (CT) | Merged (CT) | Merge Commit | Summary |
| --- | --- | --- | --- | --- |
| `feat/test-parity-enterprise-data-languages` | Dec 5, 2026, 8:52 PM CT | Dec 5, 2026, 9:24 PM CT | `cff558f` | Added VB.NET, SQL (pgTAP/tSQLt), and COBOL (cobolcheck) static test-parity parsers (PR #17); cleared 3 review rounds (`F1`–`F7` and `R2-F1` verified, 0 findings on Round 3). |
| `feat/test-parity-scripting-languages` | Dec 5, 2026, 6:38 PM CT | Dec 5, 2026, 8:44 PM CT | `e815d41` | Added Ruby, Lua, Perl, Bats, PowerShell, and R static test-parity parsers (PR #16); cleared 3 review rounds (all kept findings verified, 0 findings on Round 3). |
| `feat/test-parity-niche-systems-languages` | Dec 5, 2026, 5:54 PM CT | Dec 5, 2026, 6:37 PM CT | `371bdd9` | Added Zig, C/C++, Dart/Flutter, Gleam, Elixir, and Scala test-parity parsers plus dynamic `check-tests --help` language listing; cleared 2 review rounds (`F1`–`F10` resolved, 0 findings on Round 2). |
| `feat/test-parity-c-family-languages` | Dec 5, 2026, 5:11 PM CT | Dec 5, 2026, 5:52 PM CT | `433da8d` | Added modular `src/stewardkit/test_parsers/` package and static test-parity support for Go, Rust, Java, Kotlin, C#, Swift, and PHP; cleared 2 review rounds (`F1`–`F6` resolved, 0 findings on Round 2). |
| `release/v0.4.0` | Dec 5, 2026, 4:29 PM CT | Dec 5, 2026, 4:46 PM CT | `5baaf4d` | Prepared and released v0.4.0 to PyPI, GitHub Releases, and Homebrew tap. |
| `refactor/condense-rules-template` | Dec 5, 2026, 4:11 PM CT | Dec 5, 2026, 4:28 PM CT | `8cdd445` | Losslessly condensed `_RULES_BLOCK_TEMPLATE` to `< 3.5 KB` (`3,471` B wrapped) while preserving every rule and all 29 generic `.stewardkit.toml` pointers; cleared 2 review rounds (`F1` resolved, 0 findings on Round 2). |
| `feat/reviewer-diff-handoff-guardrail` | Dec 5, 2026, 3:21 PM CT | Dec 5, 2026, 3:59 PM CT | `1a7cf2c` | Strengthened the read-only reviewer diff-handoff guardrail across `rules/AGENTS.md`, managed shims, `steward-sweep`, and `steward-orchestrate`; cleared 2 review rounds (`F1` resolved, 0 findings on Round 2). |
| `docs/readme-upgrade-prompts` | Dec 5, 2026, 3:28 AM CT | Dec 5, 2026, 3:40 AM CT | `df78c94` | Added four version-agnostic copy-paste install/onboard/upgrade AI prompts to `README.md`. |
| `release/v0.3.0` | Dec 5, 2026, 2:58 AM CT | Dec 5, 2026, 3:09 AM CT | `0824b15` | Prepared and released v0.3.0 to PyPI, GitHub Releases, and Homebrew tap. |
| `feat/enforce-specialist-skill-loading` | Dec 5, 2026, 1:45 AM CT | Dec 5, 2026, 2:56 AM CT | `5ff6028` | Added `require_specialist_skills`, `doctor` `FAIL` + `--allow-missing-specialists`, domain-agnostic specialist `SKILL.md` enforcement with missing-domain warnings, PR CI-checks guard, and non-blocking `config`/pre-flight sync drift warnings. |
| `release/v0.2.0` | Dec 5, 2026, 1:23 AM CT | Dec 5, 2026, 1:37 AM CT | `1baae88` | Prepared and released v0.2.0 to PyPI, GitHub Releases, and Homebrew tap. |
| `feat/blocked-staged-globs-negation` | Dec 5, 2026, 12:43 AM CT | Dec 5, 2026, 1:20 AM CT | `d811ab1` | Added segment-aware gitignore-style `!` negation allowlist support in `git.blocked_staged_globs` and default `"!.env.example"`; cleared 3 review rounds (`F1`–`F5` resolved, 0 findings on Round 3). |

## Follow-Ups

| ID | Status | Started (CT) | Completed (CT) | Summary |
| --- | --- | --- | --- | --- |
| — | — | — | — | None |

## Upcoming Stages

| Stage | Status | Summary |
| --- | --- | --- |
| — | — | None |
