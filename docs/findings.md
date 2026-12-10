# Findings & Sweep Log

Tracks active branch progress, review rounds, kept findings, and follow-ups for `stewardkit`. Exempt from reviewer findings (`bar.exempt_review_files`). Never delete dropped findings or follow-ups—mark them `Dropped` with the reason. All timestamps are in US Central Time (`CT`, 12-hour clock).

## Current Branch Overview

| Branch | Started (CT) | Status | Next Gate |
| --- | --- | --- | --- |
| `chore/security-hardening-workflows` | Dec 9, 2026, 9:43 PM CT | Clean (Round 1 `S1`–`S6` + Round 2 `R2-1` resolved & verified across Round 3 frozen re-review; 0 kept findings) — opening PR targeting `main` (`allow-main`) | Owner merge, then delete old repo-level secret duplicates once env secrets are verified |

## Active Branch Steps & Kept Findings

- **Round 1 Frozen Review (`bfa02ac`, Dec 9, 2026, 10:00 PM CT):** Two fresh read-only reviewers + independent `agency-reality-checker` triage kept **6 Bar findings** (`S1`–`S6`, 0 dropped). All 6 resolved by class in `ed78d01` with failing-first regression assertions.
- **Round 2 Frozen Re-Review (`ed78d01`, Dec 9, 2026, 10:13 PM CT):** Fresh read-only reviewer verified `S1`–`S6` resolved by class and flagged 1 Bar #4 doc mismatch (`R2-1` in `CHANGELOG.md`), resolved in `469492e`.
- **Round 3 Frozen Re-Review (`469492e`, Dec 9, 2026, 10:14 PM CT):** Fresh read-only reviewer verified `R2-1` resolved and cleared with **0 Bar findings, 0 nits**. Final verified gates: `uv sync --frozen --dev --group build --offline` + `uv run --no-sync pytest` (270 passed), `stewardkit check-tests` (214/214 PASS, `doc_readers=0`, `parse_errors=0`), `stewardkit sync --check` (5/5 unchanged), `scripts/bump_version.py --check` (exit `0`), offline locked `uv build --no-build-isolation --python .venv` (sdist + wheel built cleanly).

| ID | Triage | Bar | Status | Summary |
| --- | --- | --- | --- | --- |
| `S1` | Kept | Bug / Safety bypass | Resolved (`ed78d01`) | Added `--no-sync` to all post-sync `uv run` calls across `ci.yml`, `sync-nits.yml`, and `release.yml` (plus stdlib `python3` for `BUMP_JSON`) so `uv run` never triggers unfrozen re-syncs. |
| `S2` | Kept | Safety bypass | Resolved (`ed78d01`) | Added per-segment Windows drive/root/colon rejection in `_assert_contained_repo_file` and moved `--repo` `resolve(strict=True)` inside `BumpError` guard in `scripts/bump_version.py`; pinned in `tests/test_bump_version.py`. |
| `S3` | Kept | Safety bypass | Resolved (`ed78d01`) | Switched `release.yml` `commit-bump` to check out immutable `github.sha` directly (removing untrusted `base_sha` output from secret-free `prepare-and-build`). |
| `S4` | Kept | Safety bypass / Bug | Resolved (`ed78d01`) | Added strict SemVer validation, `pyproject.toml [project].version == VERSION`, and monotonic SemVer increase check in `commit-bump`, plus version-bound dist filename and 64-hex SHA-256 assertions in `publish-pypi` and `promote-main-and-tag`. |
| `S5` | Kept | Bug / Safety bypass | Resolved (`ed78d01`) | Exported `commit_sha` from `update-homebrew` `update_formula`, waited for PR `.head.sha` convergence, and pinned REST check polling + both `gh pr merge --match-head-commit` calls to `commit_sha`. |
| `S6` | Kept | Bug | Resolved (`ed78d01`) | Placed `sync-release.yml` `ensure-preview-pr` in `environment: release` using `RELEASE_TOKEN || GITHUB_TOKEN` (no checkout) so hardened `can_approve_pull_request_reviews = false` remains intact. |
| `R2-1` | Kept | Wrong docs | Resolved (`469492e`) | Updated `CHANGELOG.md` `## [Unreleased]` to accurately reflect `ensure-preview-pr` running in `environment: release` with `RELEASE_TOKEN || GITHUB_TOKEN` and masked `GIT_CONFIG_COUNT=1` env-var `extraheader` pushes. |

## Completed Branches

| Branch | Started (CT) | Merged (CT) | Merge Commit | Summary |
| --- | --- | --- | --- | --- |
| `fix/homebrew-tap-pat-rest-checks` | Dec 9, 2026, 9:13 PM CT | Dec 9, 2026, 9:32 PM CT | `f8f56cd` | Switched `update-homebrew` check waiting and merge verification to pure GitHub REST APIs (`Actions: Read-only`, `Commit statuses: Read-only`) for fine-grained PAT compatibility and switched `pr-target-branch.yml` to `on: pull_request` with explicit `base.sha` checkout (PR #119); cleared 2 review rounds (0 findings on both). |
| `feat/rolling-release-workflow` | Dec 9, 2026, 8:14 PM CT | Dec 9, 2026, 8:51 PM CT | `5587dc7` | Implemented Rolling Release Branch workflow (`release/next`), `pr-target-branch.yml` + `scripts/check_pr_target.py`, `sync-release.yml`, 4-job `workflow_dispatch` `release.yml` + `scripts/bump_version.py`, 25 unit tests, docs, `Protect release/next` deletion ruleset, and `check-target-branch` on `Protect main` (PR #115); cleared 2 review rounds (`C1`–`C11` resolved, 0 findings on Round 2). |
| `release/v0.6.0` | Dec 9, 2026, 7:30 PM CT | Dec 9, 2026, 7:39 PM CT | `fdc4b9c` | Prepared and released `v0.6.0` (PR #114) to PyPI, GitHub Releases, and Homebrew tap (PR #6); cleared Round 1 frozen review with 0 findings. |
| `feat/baseline-sweeps` | Dec 9, 2026, 7:00 PM CT | Dec 9, 2026, 7:30 PM CT | `8dc3bfb` | Added opt-in on-demand **Baseline Sweeps** (`steward-init` Mode B suggestion, `steward-sweep` Section 7, standing contract qualification in `templates.py` + 5 shims, copy-paste prompt & docs) plus personal `hygiene.min_free_disk_gb` threshold guidance keeping the shared `5.0 GB` CI-safe default (PR #112); cleared 4 review rounds (0 findings on Round 4). |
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
