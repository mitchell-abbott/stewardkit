# Findings & Sweep Log

Tracks active branch progress, review rounds, kept findings, and follow-ups for `stewardkit`. Exempt from reviewer findings (`bar.exempt_review_files`). Never delete dropped findings or follow-ups—mark them `Dropped` with the reason. All timestamps are in US Central Time (`CT`, 12-hour clock).

## Current Branch Overview

| Branch | Started (CT) | Status | Next Gate |
| --- | --- | --- | --- |
| `feat/nits-archive-and-github-sync` | Dec 6, 2026, 3:18 PM CT | Clean (0 kept findings across Round 2 fresh re-review; 74 GitHub issues #21–#94 backfilled and 56 resolved/closed nits archived) — opening PR | Open PR for owner merge |

## Active Branch Steps & Kept Findings

- **Round 1 Frozen Review & Fixes (Dec 6, 2026, 3:35 PM CT):** Frozen read-only review + independent triage kept 12 findings (`F1`–`F7`, `B1`–`B4`, `NB3`) and dropped 8 out-of-bar items (`NA1`–`NA4`, `NA5`/`NB4`, `NA6`, `NB1`, `NB2`, logged in `docs/nits/`). All 12 kept finding classes were fixed and pinned with regression tests; ready for Round 2 fresh re-review.
- **Round 2 Fresh Re-Review & Live Dogfooding (`580a7a32`, Dec 6, 2026, 4:12 PM CT):** Fresh read-only re-review verified `F1`–`F7`, `B1`–`B4`, and `NB3` fixed and cleared with **0 Bar findings**. Live dogfooding: `stewardkit nits sync-github --backfill-closed` created 74 GitHub Issues (`#21`–`#94`: 18 Open, 53 Resolved closed as `completed`, 3 Closed by design closed as `not planned`) and linked `#NN` in `docs/nits/*.md`; `stewardkit nits archive` moved all 56 resolved/closed rows into `docs/nits/archive/<category>.md` (re-run verified `archived=0`). Final verified gates: `pytest` (218 passed), `stewardkit sync --check` (4/4 PASS), `stewardkit check-tests` (179/179 PASS, `doc_readers=0`, `parse_errors=0`), `stewardkit doctor` (PASS including `nits_hygiene: 18 open, 0 resolved/closed`), `skills/*/SKILL.md` (`30,940` B `<= 31,000` B).

| ID | Triage | Bar | Status | Summary |
| --- | --- | --- | --- | --- |
| `F1` | Keep | Bar #1 (Bug) | Verified Fixed (Round 2) | `src/stewardkit/nits.py:646-647`: `_default_runner` omitted `encoding="utf-8", errors="replace"` in `subprocess.run` (Windows `cp1252` `UnicodeDecodeError`/mojibake); fixed and pinned. |
| `F2` | Keep | Bar #1/2 (Bug / Alert) | Verified Fixed (Round 2) | `.github/workflows/sync-nits.yml:31`: `pull_request: [closed]` receives a read-only `GITHUB_TOKEN` on merged fork PRs; guarded to same-repo PRs (`head.repo.full_name == github.repository`, fork PRs via `workflow_dispatch`) honoring owner's Option 1 choice and mirrored in `docs/configuration.md` and `docs/how-it-works.md`. |
| `F3` | Keep | Bar #1 (Bug) | Verified Fixed (Round 2) | `src/stewardkit/nits.py:40-43,150-205`: `compute_nit_fingerprint` missed `fixed`/`completed`/`dropped`, broke on nested parens, and lacked boundary checks (`(closed-loop)`/`(fixed-width)`); replaced with balanced-paren stripper, full verb set, and boundary checks, and pinned. |
| `F4` | Keep | Bar #1 (Bug) | Verified Fixed (Round 2) | `src/stewardkit/nits.py:559-606`: `archive_nits` used disjoint single-key dedup tuples; replaced with dual `existing_issues` + `existing_by_fp` dedup + `#NN` backfill and pinned. |
| `F5` | Keep | Bar #1 (Bug) | Verified Fixed (Round 2) | `src/stewardkit/nits.py:39,119-131`: `classify_nit_status` rejected `Resolved:`/`Done:`/`Wontfix:`/`Closed:` punctuation delimiters and curly apostrophe `Won’t fix`; fixed and pinned. |
| `F6` | Keep | Bar #1/2 (Bug / Alert) | Verified Fixed (Round 2) | `src/stewardkit/nits.py:24,773,806-824`: `gh issue list --limit 1000` silently truncated `>= 1,000` issues risking duplicate creation; added fail-closed `_GH_ISSUE_LIST_LIMIT` guard and pinned. |
| `F7` | Keep | Bar #1/3 (Bug / Safety) | Verified Fixed (Round 2) | `src/stewardkit/nits.py:25-33,395-397,611-634,679,845-846`, `src/stewardkit/cli.py:487,532`: tightened `_is_valid_github_repo` against `-`/`.`/`..`, validated `isinstance(labels_list, list)`, moved `expanduser()` inside `try:`, broadened CLI `except` to `(ConfigError, NitsError, ValueError, OSError, RuntimeError)`, and pinned. |
| `B1` | Keep | Bar #4 (Docs) | Verified Fixed (Round 2) | `skills/steward-init/SKILL.md:40`: updated stale `"All 8 CLI subcommands"` to `9` and added `nits` alongside `init` for exact-directory targeting. |
| `B2` | Keep | Bar #4 (Docs) | Verified Fixed (Round 2) | `skills/steward-sweep/SKILL.md:63,85`, `skills/steward-intent-bar/SKILL.md:73`: qualified `sync-nits.yml` as optional for consumer repos and updated Verification lines to `<nits_dir>/[archive/]<category>.md`. |
| `B3` | Keep | Bar #6 (Parity) | Verified Fixed (Round 2) | `tests/test_nits.py:303-332`: added unlinked fingerprint-only and bidirectional cross-key dedup assertions matching `docs/tests.md:230`. |
| `B4` | Keep | Bar #4 (Docs) | Verified Fixed (Round 2) | `docs/configuration.md:228`: added `stewardkit nits` to the CI-isolation (`include_local=False`, `include_user=False`) command list. |
| `NB3` | Keep | Bar #4 (Docs) | Verified Fixed (Round 2) | `docs/configuration.md:41-43`: updated Operating Mode Matrix from `"Runs all 10 checks"` to `"Runs all 11 checks"` (including `nits_hygiene`). |
| `NA1` | Drop | Out of Bar (Coverage) | Dropped | `src/stewardkit/nits.py:219-236`: `parse_nits_text` does not skip fenced code blocks before the main Markdown table — logged in `docs/nits/coverage.md`. |
| `NA2` | Drop | Out of Bar (Coverage) | Dropped | `src/stewardkit/nits.py:920,976`: `gh issue create` output parsing checks `#(\d+)` before `/issues/(\d+)` — logged in `docs/nits/coverage.md`. |
| `NA3` | Drop | Out of Bar (Coverage) | Dropped | `src/stewardkit/nits.py:869-900`: `--dry-run` does not mutate in-memory issue cache for duplicate unlinked rows in the same run — logged in `docs/nits/coverage.md`. |
| `NA4` | Drop | Out of Bar (Coverage) | Dropped | `src/stewardkit/doctor.py:901-909`: `_check_nits_hygiene` checks `docs/nits` and active `*.md` symlinks but not `docs/nits/archive` symlink proactively (enforced fail-closed by `archive_nits`) — logged in `docs/nits/coverage.md`. |
| `NA5/NB4` | Drop | Out of Bar (Coverage) | Dropped | `tests/test_nits.py:264`: internal test comment mentions symlinked archive dir while testing symlinked category file & escaping `--nits-dir` — logged in `docs/nits/coverage.md`. |
| `NA6` | Drop | Out of Bar (DX) | Dropped | `src/stewardkit/nits.py:647`: `_build_issue_body` copies table-escaped `\|` verbatim into GitHub issue bodies instead of unescaping outside tables — logged in `docs/nits/dx.md`. |
| `NB1` | Drop | Out of Bar (Wording) | Dropped | `docs/configuration.md:357`: Section 5 (`docs.nits_dir`) could cross-link Section 6.8 (`stewardkit nits archive`/`sync-github` and optional `Issue` column) — logged in `docs/nits/wording.md`. |
| `NB2` | Drop | Out of Bar (Wording) | Dropped | `docs/how-it-works.md:146`: `assert_contained_path` caller summary list could also name `nits` alongside `load_config`–`doctor` (already documented at line 187 and `SECURITY.md:20`) — logged in `docs/nits/wording.md`. |

## Completed Branches

| Branch | Started (CT) | Merged (CT) | Merge Commit | Summary |
| --- | --- | --- | --- | --- |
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
