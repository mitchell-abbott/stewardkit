# Findings & Sweep Log

Tracks active branch progress, review rounds, kept findings, and follow-ups for `stewardkit`. Exempt from reviewer findings (`bar.exempt_review_files`). Never delete dropped findings or follow-ups—mark them `Dropped` with the reason. All timestamps are in US Central Time (`CT`, 12-hour clock).

## Current Branch Overview

| Branch | Started (CT) | Status | Next Gate |
| --- | --- | --- | --- |
| `refactor/condense-rules-template` | Dec 5, 2026, 4:11 PM CT | Sweep Clean | Push & PR (squash merge to main) |

## Active Branch Steps & Kept Findings

- **Round 1 Frozen Review (`1ce90cb`, Dec 5, 2026, 4:19 PM CT):** Frozen diff-scoped read-only review (`agency-code-reviewer`) + independent triage (`agency-reality-checker`) confirmed **1 kept finding** (`F1`) and **1 out-of-bar wording nit** (logged in `docs/nits/wording.md`).
- **Round 2 Fresh Re-Review (`5ad514f`, Dec 5, 2026, 4:22 PM CT):** Fresh read-only re-review (`agency-code-reviewer`) verified `F1` resolved and cleared with **0 findings**.

| ID | Triage | Bar | Status | Summary |
| --- | --- | --- | --- | --- |
| `F1` | Keep | Bar #4 (Wrong docs) | Verified (Round 2) | `src/stewardkit/templates.py:64` (and synced shims): `when matched, else switch hats per phase + isolated clean-diff review.` bound `else` to unmatched domains instead of no-subagents / single-agent fallback (`docs/intent.md` `1.11` & `1.14`); fixed to `; without subagents,`, re-synced shims, pinned regression test in `tests/test_harnesses.py`, and generalized `CHANGELOG.md` size wording (`< 3.5 KB`, down from ~4 KB wrapped). |

## Completed Branches

| Branch | Started (CT) | Merged (CT) | Merge Commit | Summary |
| --- | --- | --- | --- | --- |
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
