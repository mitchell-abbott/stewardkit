# Findings & Sweep Log

Tracks active branch progress, review rounds, kept findings, and follow-ups for `stewardkit`. Exempt from reviewer findings (`bar.exempt_review_files`). Never delete dropped findings or follow-ups—mark them `Dropped` with the reason. All timestamps are in US Central Time (`CT`, 12-hour clock).

## Current Branch Overview

| Branch | Started (CT) | Status | Next Gate |
| --- | --- | --- | --- |
| `feat/test-parity-niche-systems-languages` | Dec 5, 2026, 5:54 PM CT | Sweep Clean | Push & PR (squash merge to main) |

## Active Branch Steps & Kept Findings

- **Round 1 Frozen Review (`7f2cb38`, Dec 5, 2026, 6:15 PM CT):** Two parallel frozen diff-scoped read-only reviews (`agency-code-reviewer`) + independent triage (`agency-reality-checker`) confirmed **10 kept findings** (`F1` `Bar #4`, `F2`–`F10` `Bar #1` bugs) and **6 out-of-bar nits** (logged in `docs/nits/wording.md` and `docs/nits/coverage.md`).
- **Round 2 Fresh Re-Review (`82d2d09`, Dec 5, 2026, 6:23 PM CT):** Fresh read-only re-review (`agency-code-reviewer`) verified `F1`–`F10` resolved and cleared with **0 findings**.

| ID | Triage | Bar | Status | Summary |
| --- | --- | --- | --- | --- |
| `F1` | Keep | Bar #4 (Wrong docs) | Verified (Round 2) | `skills/steward-{init,intent-bar}/SKILL.md` pointed to relative `docs/configuration.md`; switched to `stewardkit check-tests --help` with dynamic `SUPPORTED_LANGUAGE_SUMMARY`. |
| `F2` | Keep | Bar #1 (Bug) | Verified (Round 2) | `src/stewardkit/test_parsers/zig.py`: `_ZIG_TEST_DECL_RE` missed escaped quotes (`\"`) in co-located Zig test names. |
| `F3` | Keep | Bar #1 (Bug) | Verified (Round 2) | `src/stewardkit/test_parsers/elixir.py`: `_scan_elixir_interp_expr` lacked preceding-char guard on `?`, swallowing `}` in `"ready=#{ready?}"`. |
| `F4` | Keep | Bar #1 (Bug) | Verified (Round 2) | `src/stewardkit/test_parsers/elixir.py`: dot-accessed `.end`/`.do`/`.fn` corrupted `block_stack` and `describe` scoping. |
| `F5` | Keep | Bar #1 (Bug) | Verified (Round 2) | `src/stewardkit/test_parsers/elixir.py`: unanchored `test`/`describe` matched inline expressions (`if test and ok do`, `assert test(...)`). |
| `F6` | Keep | Bar #1 (Bug) | Verified (Round 2) | `src/stewardkit/test_parsers/elixir.py`: uppercase sigil delimiter escapes (`~R/...\/.../`) and inline `"""` in heredocs desynchronized the lexer. |
| `F7` | Keep | Bar #1 (Bug) | Verified (Round 2) | `src/stewardkit/test_parsers/scala.py`: lacked `backtick_identifiers=True` and `BACKTICK_IDENT` handling for JUnit ``@Test def `...` ``. |
| `F8` | Keep | Bar #1 (Bug) | Verified (Round 2) | `src/stewardkit/test_parsers/scala.py`: unconstrained `test`/`it`/`property`/`ignore` matched Scala `apply()` calls (`it("k")`, `it(0)`). |
| `F9` | Keep | Bar #1 (Bug) | Verified (Round 2) | `src/stewardkit/test_parsers/_c_family.py`: Scala custom interpolators (`sql"..."`, `json"..."`, `uri"..."`) with nested quotes swallowed subsequent tests. |
| `F10` | Keep | Bar #1 (Bug) | Verified (Round 2) | `src/stewardkit/test_parsers/dart.py`: lacked `nested_block_comments=True`, exposing tests inside nested Dart block comments. |

## Completed Branches

| Branch | Started (CT) | Merged (CT) | Merge Commit | Summary |
| --- | --- | --- | --- | --- |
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
