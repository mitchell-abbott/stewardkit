# Findings & Sweep Log

Tracks active branch progress, review rounds, kept findings, and follow-ups for `stewardkit`. Exempt from reviewer findings (`bar.exempt_review_files`). Never delete dropped findings or follow-ups—mark them `Dropped` with the reason. All timestamps are in US Central Time (`CT`, 12-hour clock).

## Current Branch Overview

| Branch | Started (CT) | Status | Next Gate |
| --- | --- | --- | --- |
| `feat/test-parity-scripting-languages` | Dec 5, 2026, 6:38 PM CT | Sweep Clean | Push & PR (squash merge to main) |

## Active Branch Steps & Kept Findings

- **Round 1 Frozen Review (`6b85f10`, Dec 5, 2026, 7:03 PM CT):** Two parallel frozen diff-scoped read-only reviews (`agency-code-reviewer`) + independent triage (`agency-reality-checker`) confirmed **23 kept `Bar #1` bugs** (`B1`–`B5`, `PS1`–`PS4`, `RL1`, `R1`–`R7`, `P1`–`P6`; `lua.py`, `registry.py`, and docs had 0 findings) and **8 out-of-bar nits** (logged in `docs/nits/refactor.md` and `docs/nits/coverage.md`).
- **Round 2 Fresh Re-Review (`2803291`, Dec 5, 2026, 7:19 PM CT):** Two parallel fresh read-only re-reviews (`agency-code-reviewer`) + independent triage (`agency-reality-checker`) verified `B1`, `B3`, `B4`, `PS3`, `PS4`, `RL1`, `R2`–`R5`, `R7`, `P2`, `P3`, `P6` resolved and surfaced 5 follow-up `Bar #1` bugs (`R2-1`, `R2-2`, `R2-3`, `N1`, `N2`) + 2 regression-pin tightenings (`R2-4`, `N3`) and 4 out-of-bar nits (logged in `docs/nits/coverage.md` and `docs/nits/refactor.md`).
- **Round 3 Fresh Re-Review (`3557407`, Dec 5, 2026, 7:26 PM CT):** Fresh read-only re-review (`agency-code-reviewer`) verified `R2-1`–`R2-4` and `N1`–`N3` resolved and cleared with **0 findings** (1 non-blocking coverage nit logged in `docs/nits/coverage.md`).

| ID | Triage | Bar | Status | Summary |
| --- | --- | --- | --- | --- |
| `B1`–`B5` | Keep | Bar #1 (Bug) | Verified (Round 3) | `src/stewardkit/test_parsers/bats.py`: 5 kept Bats parser bug classes (`B1`, `B2`, `B3`, `B4`, `B5`) fixed and pinned in `tests/test_scripting_parsers.py` (`B1`, `B3`, `B4` verified Round 2). |
| `PS1`–`PS4` | Keep | Bar #1 (Bug) | Verified (Round 3) | `src/stewardkit/test_parsers/powershell.py`: 4 kept PowerShell Pester parser bug classes (`PS1`, `PS2`, `PS3`, `PS4`) fixed and pinned in `tests/test_scripting_parsers.py` (`PS3`, `PS4` verified Round 2). |
| `RL1` | Keep | Bar #1 (Bug) | Verified (Round 2) | `src/stewardkit/test_parsers/r_lang.py`: 1 kept R `testthat` parser bug class (`RL1`) fixed and pinned in `tests/test_scripting_parsers.py`. |
| `R1`–`R7` | Keep | Bar #1 (Bug) | Verified (Round 3) | `src/stewardkit/test_parsers/ruby.py`: 7 kept Ruby parser bug classes (`R1`, `R2`, `R3`, `R4`, `R5`, `R6`, `R7`) fixed and pinned in `tests/test_scripting_parsers.py` (`R2`–`R5`, `R7` verified Round 2). |
| `P1`–`P6` | Keep | Bar #1 (Bug) | Verified (Round 3) | `src/stewardkit/test_parsers/perl.py`: 6 kept Perl parser bug classes (`P1`, `P2`, `P3`, `P4`, `P5`, `P6`) fixed and pinned in `tests/test_scripting_parsers.py` (`P2`, `P3`, `P6` verified Round 2). |
| `R2-1` | Keep | Bar #1 (Bug) | Verified (Round 3) | Follow-up parser bug class surfaced in Round 2 re-review (`2803291`); fixed and pinned in `tests/test_scripting_parsers.py`. |
| `R2-2` | Keep | Bar #1 (Bug) | Verified (Round 3) | Follow-up parser bug class surfaced in Round 2 re-review (`2803291`); fixed and pinned in `tests/test_scripting_parsers.py`. |
| `R2-3` | Keep | Bar #1 (Bug) | Verified (Round 3) | Follow-up parser bug class surfaced in Round 2 re-review (`2803291`); fixed and pinned in `tests/test_scripting_parsers.py`. |
| `R2-4` | Keep | Test pin | Verified (Round 3) | Regression-pin tightening surfaced in Round 2 re-review (`2803291`); strengthened in `tests/test_scripting_parsers.py`. |
| `N1` | Keep | Bar #1 (Bug) | Verified (Round 3) | New parser bug class surfaced in Round 2 re-review (`2803291`); fixed and pinned in `tests/test_scripting_parsers.py`. |
| `N2` | Keep | Bar #1 (Bug) | Verified (Round 3) | New parser bug class surfaced in Round 2 re-review (`2803291`); fixed and pinned in `tests/test_scripting_parsers.py`. |
| `N3` | Keep | Test pin | Verified (Round 3) | Regression-pin tightening surfaced in Round 2 re-review (`2803291`); strengthened in `tests/test_scripting_parsers.py`. |

## Completed Branches

| Branch | Started (CT) | Merged (CT) | Merge Commit | Summary |
| --- | --- | --- | --- | --- |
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
