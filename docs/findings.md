# Findings & Sweep Log

Tracks active branch progress, review rounds, kept findings, and follow-ups for `stewardkit`. Exempt from reviewer findings (`bar.exempt_review_files`). Never delete dropped findings or follow-ups—mark them `Dropped` with the reason. All timestamps are in US Central Time (`CT`, 12-hour clock).

## Current Branch Overview

| Branch | Started (CT) | Status | Next Gate |
| --- | --- | --- | --- |
| `feat/sweep-prep` | Dec 10, 2026, 5:50 PM CT | Clean (0 Bar findings & `0 Critical / 0 High / 0 Medium / 0 Low` security findings on Round 3) — opening PR targeting `release/next` | Owner review & merge into `release/next` after CI checks pass |

## Active Branch Steps & Kept Findings

- **Round 1 Frozen Review + Security Audit (`794ed2c`, Dec 10, 2026, 6:14 PM CT):** Parallel read-only Code Reviewer (7 Bar findings + 4 nits) and AppSec Auditor (`0 Critical | 0 High | 3 Medium | 2 Low`), independently triaged into **11 Keep findings** (`F1`–`F9`, `N1`, `N4`) and **1 non-blocking Nit** (`N2`, logged in `docs/nits/dx.md`). All 11 Keep findings were fixed by class with 7 new pinning tests in `12daabb`.
- **Round 2 Fresh Re-Review + Security Re-Audit (`12daabb`, Dec 10, 2026, 6:32 PM CT):** Verified 10/11 Round 1 fixes (`F2`–`F9`, `N1`, `N4`) and 4/5 security findings cleanly; identified 2 residual Medium path-walker findings (`R2-M1` non-directory `..` / leaf-symlink traversal; `R2-M2`/`R2-1` macOS case-insensitive APFS, Windows `\\?\` extended prefix, and Windows 8.3 short paths). Both were fixed by class with regression tests in `a85a710`.
- **Round 3 Fresh Re-Review + Security Re-Audit (`a85a710`, Dec 10, 2026, 6:42 PM CT):** Fresh read-only Code Reviewer returned **0 Bar findings — CLEAN**; fresh read-only Security Re-Auditor returned **`0 Critical | 0 High | 0 Medium | 0 Low` — CLEAN**. Verified gates: `pytest` (288 passed), `stewardkit check-tests` (232/232 PASS, `doc_readers=0`), `stewardkit sync --check` (5/5 PASS, `CLAUDE.md` `3,495 B`), `skills/*/SKILL.md` (`31,714 B`), `scripts/bump_version.py --check` (`0.6.0`), `stewardkit doctor` (11/11 PASS), and live dogfooded `stewardkit sweep-prep --base release/next` (`6/6 PASS`).

| ID | Triage | Bar | Status | Summary |
| --- | --- | --- | --- | --- |
| `F1` | Keep (`M-1`) | #3, #1 | Resolved (`12daabb`, `a85a710`) | Replaced `_targets_inside_repo` + lexical `os.path.abspath` with component-by-component symlink/junction path walker in `_write_bundle_safely` (no lexical `..` collapse, `os.stat` directory traversal enforcement, `_find_repo_ancestor` `samefile` + `resolve(strict=True)` canonicalization, Windows `\\?\` stripping). |
| `F2` | Keep (`M-2`) | #3, #1 | Resolved (`12daabb`) | Preserved literal POSIX backslashes on git `-z` paths across `_to_repo_rel`, `_is_path_exempt`, and `_parse_diff_name_status_z`. |
| `F3` | Keep (`M-3`) | #1, #3 | Resolved (`12daabb`) | Wrapped monorepo `scope` in `:(literal)` across `git status` and all `git diff` calls. |
| `F4` | Keep | #1 | Resolved (`12daabb`) | Added `target_is_directory=True` to every directory symlink in `tests/test_sweep_prep.py` for Windows CI compatibility. |
| `F5` | Keep (`L-2`) | #3, #1 | Resolved (`12daabb`) | Added `--no-ext-diff --no-textconv --no-color` to all `git diff` invocations and strict hex OID checks (`_OID_HEX_RE`). |
| `F6` | Keep (`L-1`) | #3, #1 | Resolved (`12daabb`) | Hardened Markdown bundle rendering outside diff fences with `_sanitize_inline_control_chars`, CommonMark §6.1 `_render_inline_code`, and backslash-parity-aware `_escape_md_cell`. |
| `F7` | Keep | #1, #3 | Resolved (`12daabb`) | Enforced `_check_doc_readers` in Project Mode `sweep-prep` when `bar.require_tests_doc_parity = false` and aligned `docs/configuration.md` + `docs/how-it-works.md`. |
| `F8` | Keep | #1 | Resolved (`12daabb`) | Rejected empty/whitespace `--out` fail-closed in CLI and `_write_bundle_safely`. |
| `F9` | Keep | #4 | Resolved (`12daabb`) | Updated stale CLI subcommand count to 10 in `docs/configuration.md:3` and `skills/steward-init/SKILL.md:40`. |
| `N1` | Keep | #4 | Resolved (`12daabb`) | Listed all 6 skipped checks in `--skip-checks` CLI help text. |
| `N4` | Keep | #4 | Resolved (`12daabb`) | Clarified in `skills/steward-sweep/SKILL.md` and `docs/how-it-works.md` that `sweep-prep` produces the `(a)`/`(c)` bundle while the coordinator still supplies `(b)` greps/inventories. |
| `R2-M1` | Keep | #3, #1 | Resolved (`a85a710`) | Enforced `os.stat` directory semantics before `..`, child descent, and external non-leaf symlinks to block `ext_link/x/..` and dangling/file symlink bypasses. |
| `R2-M2` | Keep (`R2-1`) | #3, #1 | Resolved (`a85a710`) | Stripped Windows `\\?\` prefix upfront, canonicalized verified non-symlink existing components, and added `_find_repo_ancestor` (`samefile`) to close macOS APFS case-variant and Windows 8.3 short-path bypasses. |

## Completed Branches

| Branch | Started (CT) | Merged (CT) | Merge Commit | Summary |
| --- | --- | --- | --- | --- |
| `chore/github-app-release-auth` | Dec 10, 2026, 5:20 PM CT | Dec 10, 2026, 5:39 PM CT | `6bcdc9a` | Migrated `release.yml` and `sync-release.yml` from static PATs to short-lived per-job GitHub App tokens via `actions/create-github-app-token`, switched Homebrew tap merge to non-admin REST `PUT /pulls/{n}/merge`, tightened `sync-release.yml` permissions, and added strict single-line `uv.lock` diff verification (PR #125); cleared Round 1 frozen review with 0 findings. |
| `chore/security-reaudit-fixes` | Dec 9, 2026, 10:32 PM CT | Dec 9, 2026, 10:47 PM CT | `be107fb` | Closed all remaining Audit #2 findings (`M-1` local regeneration + dispatch-input/date binding in `commit-bump`, `L-1` owner-qualified REST PR lookups, `L-2` dropped `release-notes` artifact with tagged-commit extraction, `L-3` zero-bypass `Protect release tags` ruleset, `I-1`/`I-3` branch guards + `Formula/` containment; PR #124), achieving `0 Critical / 0 High / 0 Medium / 0 Low` on independent Audit #3; cleared 2 review rounds (0 findings on Round 2). |
| `chore/security-hardening-workflows` | Dec 9, 2026, 9:43 PM CT | Dec 9, 2026, 10:19 PM CT | `eddac96` | Implemented 7-job zero-trust `release.yml`, environment-scoped `release`/`homebrew-tap` secrets (0 repo secrets remaining), `release/next`-locked `pypi` environment, `Enforce PRs on release/next` & hardened `Protect main` (with native `code_scanning`), locked `hatchling` build backend, `uv.lock` drift & symlink containment guards, and Dependabot `uv` targeting `release/next` (PR #122); cleared 3 review rounds (`S1`–`S6`, `R2-1` resolved, 0 findings on Round 3). |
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
| PR 1 (`feat/sweep-prep` → `release/next`) | In Review | `stewardkit sweep-prep` frozen handoff CLI + integrated security auditing in `steward-sweep` + mandatory pre-release all-0s security audit gate. |
| PR 2 (`feat/skills-discovery` → `release/next`) | Planned | `stewardkit skills {list,match}` scanning user-level specialist `SKILL.md` frontmatter across enabled harnesses. |
| PR 3 (`feat/check-bar-universal-languages` → `release/next`) | Planned | Unified 27-language `ALL_LANGUAGE_ADAPTERS` registry + universal doc-reader scan + `stewardkit check-bar` (`protected_files`, doc-readers, `no_test_figures_in_docs`). |
| PR 4 (`feat/scaffold-ci` → `release/next`) | Planned | `stewardkit scaffold-ci` + `init --scaffold-ci` generating SHA-pinned, least-privilege GitHub Actions workflows. |
| PR 5 (Open Nits Sweep → `main` / `release/next`) | Planned | Pre-release sweep of accumulated open nits in `docs/nits/` + `stewardkit nits archive`. |
| Pre-Release Security Audit Gate (`v0.7.0`) | Planned | Fresh independent security audit returning `0 Critical / 0 High / 0 Medium / 0 Low` after the last fix before dispatching `.github/workflows/release.yml` on `release/next`. |
