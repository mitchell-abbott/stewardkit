# Findings & Sweep Log

Tracks active branch progress, review rounds, kept findings, and follow-ups for `stewardkit`. Exempt from reviewer findings (`bar.exempt_review_files`). Never delete dropped findings or follow-ups—mark them `Dropped` with the reason. All timestamps are in US Central Time (`CT`, 12-hour clock).

## Current Branch Overview

| Branch | Started (CT) | Status | Next Gate |
| --- | --- | --- | --- |
| `feat/test-parity-c-family-languages` | Dec 5, 2026, 5:11 PM CT | Sweep Clean | Push & PR (squash merge to main) |

## Active Branch Steps & Kept Findings

- **Round 1 Frozen Review (`d322d0f`, Dec 5, 2026, 5:38 PM CT):** Two parallel frozen diff-scoped read-only reviews (`agency-code-reviewer`) + independent triage (`agency-reality-checker`) confirmed **6 kept findings** (`F1`–`F6`, all `Bar #1` bugs) and out-of-bar nits (logged in `docs/nits/refactor.md`, `docs/nits/coverage.md`, and `docs/nits/wording.md`).
- **Round 2 Fresh Re-Review (`fafe8d8`, Dec 5, 2026, 5:47 PM CT):** Fresh read-only re-review (`agency-code-reviewer`) verified `F1`–`F6` resolved and cleared with **0 findings**.

| ID | Triage | Bar | Status | Summary |
| --- | --- | --- | --- | --- |
| `F1` | Keep | Bar #1 (Bug) | Verified (Round 2) | `src/stewardkit/test_parsers/csharp.py`: stacked attributes with a non-test attribute before `[Fact]`/`[Theory]`/`[Test]`/`[TestMethod]` dropped because `prev_is_indexing` included `"]"`. |
| `F2` | Keep | Bar #1 (Bug) | Verified (Round 2) | `src/stewardkit/test_parsers/_c_family.py`: interpolated strings with nested quotes and braces (`C#`, `Kotlin`, `Swift`, `PHP`) corrupted brace depth or leaked tokens. |
| `F3` | Keep | Bar #1 (Bug) | Verified (Round 2) | `src/stewardkit/test_parsers/_c_family.py`: Kotlin `"""..."""` raw strings ending in extra quotes (`""""hello""""`) left a stray `"` swallowing the rest of the file. |
| `F4` | Keep | Bar #1 (Bug) | Verified (Round 2) | `src/stewardkit/test_parsers/_c_family.py`: `skip_angle_brackets` ignored `=>` but not `->`, dropping Rust/Kotlin/Swift generic tests with function/closure bounds. |
| `F5` | Keep | Bar #1 (Bug) | Verified (Round 2) | `src/stewardkit/test_parsers/swift.py`: `class <modifier> func test*()` (`class override/final/private func`) misparsed as nested class declarations, causing false-positive XCTest discovery. |
| `F6` | Keep | Bar #1 (Bug) | Verified (Round 2) | `src/stewardkit/test_parsers/php.py`: PHP 8 `new readonly class extends` / `new #[Attr] class extends` pushed `"extends"` onto `class_stack`, emitting false-positive tests. |

## Completed Branches

| Branch | Started (CT) | Merged (CT) | Merge Commit | Summary |
| --- | --- | --- | --- | --- |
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
