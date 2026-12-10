# Findings & Sweep Log

Tracks active branch progress, review rounds, kept findings, and follow-ups for `stewardkit`. Exempt from reviewer findings (`bar.exempt_review_files`). Never delete dropped findings or follow-ups—mark them `Dropped` with the reason. All timestamps are in US Central Time (`CT`, 12-hour clock).

## Current Branch Overview

| Branch | Started (CT) | Status | Next Gate |
| --- | --- | --- | --- |
| `feat/baseline-sweeps` | Dec 9, 2026, 7:00 PM CT | Clean (0 kept findings across Round 3 frozen re-review) — opening PR | Owner merge after CI passes |

## Active Branch Steps & Kept Findings

- **Round 1 Frozen Review (`352498c`, Dec 9, 2026, 7:07 PM CT):** Fresh read-only frozen review surfaced 4 Bar findings (`F1`–`F4`, all kept in independent triage) + 3 non-Bar wording nits (`N1`–`N3`).
- **Round 2 Fresh Re-Review (`8cb7866`, Dec 9, 2026, 7:15 PM CT):** Verified all 4 Round 1 fixes (`F1`–`F4`) and flagged 1 Bar finding (`R2-F1`, 4-layer precedence accuracy in the newly added personal `hygiene.min_free_disk_gb` guidance) + 1 non-Bar wording nit.
- **Round 3 Fresh Re-Review (`43bcc38`, Dec 9, 2026, 7:17 PM CT):** Verified `R2-F1` resolved cleanly with **0 Bar findings**.
- **Round 4 Fresh Re-Review (`dcd61a4`, Dec 9, 2026, 7:25 PM CT):** Generalized Baseline Sweep docs/skills from "one-time" to **on-demand / runnable anytime** (after onboarding, before releases, after major refactors, periodically, or scoped by subsystem); cleared with **0 Bar findings**. Final verified gates: `pytest` (243 passed), `stewardkit sync --check` (5/5 PASS; `CLAUDE.md` `3,495 B < 3,500 B`), `stewardkit check-tests` (187/187 PASS, `doc_readers=0`, `parse_errors=0`), `stewardkit doctor` (PASS), `skills/*/SKILL.md` (`31,962 B <= 32,000 B`).

| ID | Triage | Bar | Status | Summary |
| --- | --- | --- | --- | --- |
| `F1` | Keep | Wrong docs | Verified (`8cb7866`) | Updated `docs/how-it-works.md:40` combined skill budget note from `<= 31 KB` to `<= 32 KB` to match actual combined size (`31,983 B <= 32,000 B`). |
| `F2` | Keep | Safety / Wrong docs | Verified (`8cb7866`) | Routed immediate Baseline Sweep code/test fixes in `README.md` and `skills/steward-sweep/SKILL.md` through Steps 4–6 (fresh diff-scoped re-review until clean + CI merge guard), with 0-code/test defer-only runs exiting via Step 5's zero-change rule. |
| `F3` | Keep | Wrong docs | Verified (`8cb7866`) | Replaced hardcoded `docs/nits/<category>.md` with `<nits_dir>/<category>.md` (when enabled / non-`light`) and qualified `Open Follow-Up` on `docs.findings` enabled / non-`light` vs. GitHub Issues. |
| `F4` | Keep | Wrong docs | Verified (`8cb7866`) | Qualified `src/stewardkit/templates.py:65` (`; whole-repo = opt-in baseline.`), resynced all 5 managed shims (`CLAUDE.md` `3,495 B < 3,500 B`), and pinned in `tests/test_harnesses.py`. |
| `R2-F1` | Keep | Wrong docs | Verified (`43bcc38`) | Aligned personal `hygiene.min_free_disk_gb` guidance across `README.md`, `docs/configuration.md`, `skills/steward-init/SKILL.md`, and `CHANGELOG.md` with 4-layer config precedence (`.stewardkit.local.toml` overrides explicit shared `5.0`; omitting from `.stewardkit.toml` inherits `~/.config/stewardkit/config.toml` while CI falls back to `5.0`). |

## Completed Branches

| Branch | Started (CT) | Merged (CT) | Merge Commit | Summary |
| --- | --- | --- | --- | --- |
| `feat/team-doc-conflict-mitigations` | Dec 9, 2026, 6:43 PM CT | Dec 9, 2026, 7:02 PM CT | `5cb0e3b` | Added `stewardkit init --team`, `--update-gitattributes` (`gitattributes(5)` C-quoting, `/` anchoring, `!merge` detection), `--docs-*` CLI flags, per-branch `docs.findings` directory scaffolding (`render_findings_dir_readme`), updated skills, and team recipe docs (PR #109); cleared 2 review rounds (0 findings on Round 2). |
| `feat/expanded-harness-support` | Dec 9, 2026, 5:26 PM CT | Dec 9, 2026, 6:40 PM CT | `91e4bd7` | Added 8 first-class harnesses (`cursor`, `windsurf`, `gemini`, `cline`, `roo`, `amp`, `kiro`, `factory`), `~/.gemini` auto-detection disambiguation, `GEMINI.md` deduplication, generic dual-root `global_alt_dir` support, `harnesses = "all"` default, and `stewardkit sync --backfill-harnesses` (PR #101); cleared 5 review rounds (0 findings on Round 5). |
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
