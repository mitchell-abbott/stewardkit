# Findings & Sweep Log

Tracks active branch progress, review rounds, kept findings, and follow-ups for `stewardkit`. Exempt from reviewer findings (`bar.exempt_review_files`). Never delete dropped findings or follow-ups—mark them `Dropped` with the reason. All timestamps are in US Central Time (`CT`, 12-hour clock).

## Current Branch Overview

| Branch | Started (CT) | Status | Next Gate |
| --- | --- | --- | --- |
| `chore/sweep-open-nits` | Dec 6, 2026, 10:18 AM CT | Clean (0 kept findings across Round 3 fresh re-review; Bucket 4 nits resolved & Bucket 1 closed by design) — PR #19 updated for owner merge | Owner merge of PR #19 |

## Active Branch Steps & Kept Findings

- **Round 1 Frozen Review & Fixes (Dec 6, 2026, 10:30 AM CT):** Frozen read-only review + independent triage kept 2 `Bar #1` bugs (`F1`, `F2`) and dropped 6 out-of-bar items (`NA1`, `NA2`, `NB1`–`NB3` logged in `docs/nits/`; `NB4` informational only). Both kept finding classes were fixed and pinned with regression tests; ready for Round 2 fresh re-review.
- **Round 2 Fresh Re-Review (`f9ebc3eb`, Dec 6, 2026, 10:33 AM CT):** Fresh read-only re-review verified `F1` and `F2` fixed and cleared with **0 Bar findings**. Final verified gates: `pytest` (214 passed), `stewardkit sync --check` (4/4 PASS / `CLAUDE.md` 3,496 B), `stewardkit check-tests` (175/175 PASS, `doc_readers=0`, `parse_errors=0`), `stewardkit doctor --allow-missing-specialists` (PASS).
- **Round 3 Fresh Re-Review (`c45dc122`, Dec 6, 2026, 12:02 PM CT):** Fresh read-only re-review cleared with **0 Bar findings** after resolving all 5 Bucket 4 nits (`NA1`, `NA2`, `NB1`–`NB3`) and closing 3 Bucket 1 intentional design choices by owner approval (`docs/nits/` totals: 53 `Resolved`, 3 `Closed (by design)`, 10 deferred `Open`).

| ID | Triage | Bar | Status | Summary |
| --- | --- | --- | --- | --- |
| `F1` | Keep | Bar #1 (Bug) | Verified Fixed (Round 2) | `src/stewardkit/test_parsers/bats.py:221-224`: `$$` inside double quotes advanced `j += 1`, causing `"$$("`/`"$${"` to re-scan the second `$` as an unclosed `$(`/`${` group; fixed via `j += 2` and pinned. |
| `F2` | Keep | Bar #1 (Bug) | Verified Fixed (Round 2) | `src/stewardkit/test_parsers/cobol.py:47-65`: Column-7 `D`/`d` debug check discarded 6-space-indented free-format statements starting with `D`/`d`; fixed by requiring cols 1–6 digits or col-8 whitespace/EOL and pinned. |
| `NA1` | Drop | Out of Bar (Coverage) | Dropped | `src/stewardkit/test_parsers/_c_family.py:991`: Optional edge-case handling/coverage for C# `#error`/`#warning` directives — logged in `docs/nits/coverage.md`. |
| `NA2` | Drop | Out of Bar (Refactor) | Dropped | `src/stewardkit/test_parsers/perl.py:668`: Redundant `value not in {"sub", "subtest", "package"}` guard — optional cleanup logged in `docs/nits/refactor.md`. |
| `NB1` | Drop | Out of Bar (Coverage) | Dropped | `tests/test_harnesses.py:796-813`: Optional assertion for the 8th `loaded` profile-governed attribute — logged in `docs/nits/coverage.md`. |
| `NB2` | Drop | Out of Bar (Coverage) | Dropped | `tests/test_enterprise_data_parsers.py`: Optional fixture exercising `:` `has_test_attr` reset — logged in `docs/nits/coverage.md`. |
| `NB3` | Drop | Out of Bar (Wording) | Dropped | `docs/tests.md:28`: Optional wording tweak `"running git"` -> `"running git/grep"` — logged in `docs/nits/wording.md`. |
| `NB4` | Drop | Out of Bar (Informational) | Dropped | Informational observation only (no action needed). |

## Completed Branches

| Branch | Started (CT) | Merged (CT) | Merge Commit | Summary |
| --- | --- | --- | --- | --- |
| `feat/test-parity-iac-policy-languages` | Dec 5, 2026, 9:34 PM CT | Dec 6, 2026, 10:08 AM CT | `3c36f3c` | Added Terraform/OpenTofu, OPA/Rego, and Helm (`helm-unittest`) static test-parity parsers plus `.terraform/` skip (PR #18); cleared 2 review rounds (`F1`–`F4` verified, 0 findings on Round 2). |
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
