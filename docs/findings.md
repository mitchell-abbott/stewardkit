# Findings & Sweep Log

Tracks active branch progress, review rounds, kept findings, and follow-ups for `stewardkit`. Exempt from reviewer findings (`bar.exempt_review_files`). Never delete dropped findings or follow-ups—mark them `Dropped` with the reason. All timestamps are in US Central Time (`CT`, 12-hour clock).

## Current Branch Overview

| Branch | Started (CT) | Status | Next Gate |
| --- | --- | --- | --- |
| `feat/test-parity-enterprise-data-languages` | Dec 5, 2026, 8:52 PM CT | Clean (0 kept findings across Round 3 fresh re-review) — opening PR 4 | Open PR 4 for owner merge |

## Active Branch Steps & Kept Findings

- **Round 1 Frozen Review (Dec 5, 2026, 9:09 PM CT):** Frozen diff-scoped read-only reviews (`agency-code-reviewer`) + independent triage (`agency-reality-checker`) confirmed **7 kept `Bar #1` bugs** (`F1`–`F7`, fixed and pinned in `tests/test_enterprise_data_parsers.py`) and **6 dropped out-of-bar items** (`NA1`–`NA4`, `NB1`–`NB2`, logged in `docs/nits/coverage.md` and `docs/nits/refactor.md`).
- **Round 2 Fresh Re-Review (Dec 5, 2026, 9:16 PM CT):** Fresh read-only re-review (`agency-code-reviewer`) + independent triage (`agency-reality-checker`) verified `F1`, `F2`, `F4`, `F5`, `F6`, `F7` fixed, surfaced **1 follow-up `Bar #1` bug** (`R2-F1`, fixed and pinned in `tests/test_enterprise_data_parsers.py`), and logged **2 dropped out-of-bar nits** (`R2-N1`, `R2-N2` in `docs/nits/wording.md` and `docs/nits/refactor.md`).
- **Round 3 Fresh Re-Review (`d526bffa`, Dec 5, 2026, 9:19 PM CT):** Fresh read-only re-review (`agency-code-reviewer`) verified `F3` and `R2-F1` resolved and cleared with **0 Bar findings**. Final verified gates: `pytest` (210 passed), `stewardkit sync --check` (4/4 PASS), `stewardkit check-tests` (171/171 PASS, `doc_readers=0`), `stewardkit doctor --allow-missing-specialists` (PASS).

| ID | Triage | Bar | Status | Summary |
| --- | --- | --- | --- | --- |
| `F1` | Keep | Bar #1 (Bug) | Verified Fixed (Round 2) | `src/stewardkit/test_parsers/vbnet.py:94-173`: VB.NET interpolated string format specifiers containing `'` or `#` (`yyyy-MM-dd'T'HH:mm:ss`, `{n:#0} #ok`) desynchronized lexing to EOF; fixed via `paren_depth` + `in_format_spec` state in `_scan_vb_interp_expr` and pinned. |
| `F2` | Keep | Bar #1 (Bug) | Verified Fixed (Round 2) | `src/stewardkit/test_parsers/vbnet.py:360-465`: VB.NET multiline attribute blocks with newline before `>`, comment/blank line after `<`/`,`, or newline after `.`/`:` were dropped; fixed in `_skip_vb_attr_block` & `_vb_attr_block_has_test_attr` and pinned. |
| `F3` | Keep | Bar #1 (Bug) | Verified Fixed (Round 3) | `src/stewardkit/test_parsers/sql.py:92-113,193-209`: SQL `[...]` bracketed-ident lexing broke PostgreSQL nested arrays (`ARRAY[ARRAY[1, 2]]`, `arr[idx[1]]`) and string subscripts (`ARRAY[']']`, `doc['a]b']`); fixed via single-line guarded `_try_scan_sql_bracket_ident` with `PUNCT("[")` fallback and pinned (extended by `R2-F1`). |
| `F4` | Keep | Bar #1 (Bug) | Verified Fixed (Round 2) | `src/stewardkit/test_parsers/sql.py:219-226`: Unquoted SQL identifiers containing `$` (`col$foo$bar`) falsely triggered `_try_pg_dollar_quote`; fixed by allowing `$` in identifier continuation chars and pinned. |
| `F5` | Keep | Bar #1 (Bug) | Verified Fixed (Round 2) | `src/stewardkit/test_parsers/cobol.py:60-69`: COBOL space-padded fixed-format sequence areas (`  0100     TESTCASE ...`) were not stripped; fixed to match space-padded ASCII numeric cols 1–6 and pinned. |
| `F6` | Keep | Bar #1 (Bug) | Verified Fixed (Round 2) | `src/stewardkit/test_parsers/cobol.py:97-108`: COBOL `NUMBER` scanning greedily consumed trailing sentence-ending `.` (`800.`, `100-CALC.`), dropping same-line `TESTCASE`; fixed to consume `.` only before digits and pinned. |
| `F7` | Keep | Bar #1 (Bug) | Verified Fixed (Round 2) | `src/stewardkit/test_parsers/cobol.py:137-157`: COBOL multiline `TESTSUITE` / `TESTCASE` string literals on the next line were dropped; fixed to allow next-line `STRING` while keeping non-string dynamic check same-line and pinned. |
| `R2-F1` | Keep | Bar #1 (Bug) | Verified Fixed (Round 3) | `src/stewardkit/test_parsers/sql.py:120,200-210,242-247`: PostgreSQL multidimensional `ARRAY[[...]]` with `]` inside string literals (`ARRAY[[']']]`, multiline `ARRAY[\n  ['a]b']\n]`) fell through `_try_scan_sql_bracket_ident`; fixed via `pg_bracket_depth` tracking with `;` statement-boundary reset and non-incrementing unclosed-`[` fallback and pinned. |
| `NA1` | Drop | Out-of-bar (Coverage) | Dropped | `src/stewardkit/test_parsers/vbnet.py:609-616`: Symbolic `Operator +` does not increment `method_depth` (`End Operator` safely clamps to `0`); non-blocking coverage edge logged in `docs/nits/coverage.md`. |
| `NA2` | Drop | Out-of-bar (Coverage) | Dropped | `src/stewardkit/test_parsers/sql.py:274`: pgTAP `runtests()` default matches `^test` vs. intentional documented `test_*` prefix heuristic; logged in `docs/nits/coverage.md`. |
| `NA3` | Drop | Out-of-bar (Coverage) | Dropped | `src/stewardkit/test_parsers/cobol.py:50`: Fixed-format col-7 `D`/`d` debug lines not skipped as comments; speculative coverage edge logged in `docs/nits/coverage.md`. |
| `NA4` | Drop | Out-of-bar (Coverage) | Dropped | `tests/test_enterprise_data_parsers.py`: `GRANT`/`REVOKE` guard in `sql.py` not explicitly exercised alongside `DROP`/`ALTER`; coverage edge logged in `docs/nits/coverage.md`. |
| `NB1` | Drop | Out-of-bar (Refactor) | Dropped | `src/stewardkit/test_parsers/vbnet.py`: `:` statement-separator branch comment mentions attributes not spanning statements while only clearing `pending_modifiers`; optional cleanup logged in `docs/nits/refactor.md`. |
| `NB2` | Drop | Out-of-bar (Refactor) | Dropped | `tests/test_enterprise_data_parsers.py`: Exact 24-element `SUPPORTED_LANGUAGE_NAMES`/`SUPPORTED_LANGUAGE_SUMMARY` equality assertion (optional relaxation for PR 5 churn); logged in `docs/nits/refactor.md`. |
| `R2-N1` | Drop | Out-of-bar (Wording) | Dropped | `docs/how-it-works.md:217`: Tighten `"6-digit sequence areas"` for COBOL to `"6-column numeric sequence areas"` to reflect space-padded numeric sequence areas; logged in `docs/nits/wording.md`. |
| `R2-N2` | Drop | Out-of-bar (Refactor) | Dropped | `src/stewardkit/test_parsers/vbnet.py:370-378`: `_skip_vb_attr_block` rescans contiguous `NEWLINE` runs per newline token; optional jump directly to `p_fwd` logged in `docs/nits/refactor.md`. |

## Completed Branches

| Branch | Started (CT) | Merged (CT) | Merge Commit | Summary |
| --- | --- | --- | --- | --- |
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
