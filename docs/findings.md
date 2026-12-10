# Findings & Sweep Log

Tracks active branch progress, review rounds, kept findings, and follow-ups for `stewardkit`. Exempt from reviewer findings (`bar.exempt_review_files`). Never delete dropped findings or follow-ups—mark them `Dropped` with the reason. All timestamps are in US Central Time (`CT`, 12-hour clock).

## Current Branch Overview

| Branch | Started (CT) | Status | Next Gate |
| --- | --- | --- | --- |
| `feat/expanded-harness-support` | Dec 9, 2026, 5:26 PM CT | Clean (0 kept findings across Round 4 frozen re-review) — updating PR #101 | Owner merge of PR #101 after CI passes |

## Active Branch Steps & Kept Findings

- **Round 1 Frozen Review (`25d290a`, Dec 9, 2026, 5:39 PM CT):** Fresh read-only frozen review of the 8 new harnesses cleared with **0 Bar findings** (2 non-Bar nits logged in `docs/nits/wording.md` and `docs/nits/coverage.md`).
- **Round 2 Frozen Review (`43ba4f2`, Dec 9, 2026, 5:56 PM CT):** Fresh read-only frozen review of `harnesses = "all"` and `stewardkit sync --backfill-harnesses` surfaced 2 Bar findings (`F1`, `F2`, both kept in independent triage) + 4 non-Bar nits.
- **Round 3 Fresh Re-Review (`efa78bf`, Dec 9, 2026, 6:01 PM CT):** Verified `F1` and `F2` fixed (`0` code/test Bar findings) and flagged 1 stale doc sentence (`R3-F1` in `docs/how-it-works.md:102`) + 2 non-Bar nits.
- **Round 4 Fresh Re-Review (`017a27e`, Dec 9, 2026, 6:03 PM CT):** Verified `R3-F1` resolved with **0 Bar findings**.
- **Round 5 Fresh Re-Review (`145e0b5`, Dec 9, 2026, 6:37 PM CT):** Fixed Windows CI CRLF double-translation in `tests/test_cli_init_sync.py:1739-1745` (`write_bytes`/`read_bytes`), cleared with **0 Bar findings**. Final verified gates: `pytest` (241 passed), `stewardkit sync --check` (5/5 PASS including `GEMINI.md`), `stewardkit check-tests` (185/185 PASS, `doc_readers=0`, `parse_errors=0`), `stewardkit doctor` (PASS), `stewardkit config --json` (`warnings: []`).

| ID | Triage | Bar | Status | Summary |
| --- | --- | --- | --- | --- |
| `F1` | Keep | Bug / Safety / Wrong docs | Verified (`efa78bf`) | `sync_repo(..., backfill_harnesses=True)` now rejects explicit `cfg`, plans via `_plan_harnesses_backfill` with zero disk writes, pre-validates all expanded managed target paths first, and only writes `.stewardkit.toml` after pre-validation passes. |
| `F2` | Keep | Bug / Noisy alert / Wrong docs | Verified (`efa78bf`) | `WorkflowConfig.__post_init__` canonicalizes full-set permutations of `VALID_HARNESSES` and `dump_config` uses order-insensitive `frozenset` equality to emit `harnesses = "all"`, eliminating spurious `stewardkit config` legacy-list warnings. |
| `R3-F1` | Keep | Wrong docs | Verified (`017a27e`) | Updated `docs/how-it-works.md:102` so `sync_repo(..., backfill_harnesses=True)` accurately documents `--check`/`cfg` mutual exclusion, `_plan_harnesses_backfill`, and post-pre-validation `.stewardkit.toml` persistence. |

## Completed Branches

| Branch | Started (CT) | Merged (CT) | Merge Commit | Summary |
| --- | --- | --- | --- | --- |
| `docs/usage-and-runtime-tradeoffs` | Dec 9, 2026, 5:14 PM CT | Dec 9, 2026, 5:23 PM CT | `f9c3f9c` | Documented workflow token usage & runtime trade-offs and tuning dials (`profile = "light"`, `orchestration_mode = "single-agent"`) in `README.md` and `docs/configuration.md` (PR #100); cleared Round 1 frozen review with 0 findings. |
| `feat/hermes-harness-support` | Dec 9, 2026, 11:29 AM CT | Dec 9, 2026, 5:10 PM CT | `547954b` | Added Hermes Agent (`hermes`) as a first-class harness (`$HERMES_HOME`, `SOUL.md`, `AGENTS.md`, 2-level category specialist skill discovery) and adopted count-agnostic harness phrasing across docs, CLI, and tests (PR #97); cleared 2 review rounds (0 findings on Round 2). |
| `feat/nits-archive-and-github-sync` | Dec 6, 2026, 3:18 PM CT | Dec 6, 2026, 4:37 PM CT | `b56749c` | Added `stewardkit nits archive`, `stewardkit nits sync-github`, `doctor` `nits_hygiene`, and `.github/workflows/sync-nits.yml`, backfilled 74 GitHub issues (`#21`–`#94`), and archived 56 resolved/closed nits (PR #95); cleared 2 review rounds (`F1`–`F7`, `B1`–`B4`, `NB3` verified, 0 findings on Round 2). |
| `release/v0.5.0` | Dec 6, 2026, 12:10 PM CT | Dec 6, 2026, 12:58 PM CT | `4e233b9` | Prepared and released v0.5.0 (PR #20) to PyPI, GitHub Releases, and Homebrew tap; cleared Round 1 frozen review with 0 findings. |
| `chore/sweep-open-nits` | Dec 6, 2026, 10:18 AM CT | Dec 6, 2026, 12:07 PM CT | `3bc0ba0` | Swept 53 open nits across code, tests, templates, and docs and closed 3 intentional design choices by owner approval (PR #19); cleared 3 review rounds (`F1`, `F2` verified, 0 findings on Round 3). |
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
