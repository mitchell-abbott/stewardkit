# Changelog

All notable changes to `stewardkit` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Added the **Rolling Release Branch (`release/next`)** workflow and pure-stdlib release automation: `scripts/check_pr_target.py` + `.github/workflows/pr-target-branch.yml` (running on `pull_request` with explicit `base.sha` trusted base-branch checkout, `${RUNNER_TEMP}/pr-files.json`, and a backtick-sanitized summary fence to enforce `release/next` for releasable PRs and `main` for non-releasable maintenance PRs, with `allow-main`, `hotfix`, and `allow-release` override labels plus rename and fork-spoofing guards), `.github/workflows/sync-release.yml` (sharing the `release-next-mutation` concurrency lock with `release.yml`, restricting both jobs to `main`/`release/next` with least-privilege `GITHUB_TOKEN` `contents: read` permissions, running `rebase-release-next` in `environment: release` with short-lived single-repo `permission-contents: write` GitHub App tokens minted via `actions/create-github-app-token` for masked `GIT_CONFIG_COUNT=1` env-var `extraheader` pushes while keeping `GITHUB_TOKEN` strictly for `release-sync-conflict` issues, and maintaining the Draft `release/next` → `main` preview PR in `environment: release` via the GitHub compare API and owner-qualified REST PR lookup without a git checkout using a short-lived `permission-contents: read` / `permission-pull-requests: write` App token), and `scripts/bump_version.py` (strict SemVer bumping, consistency checking, repository symlink containment, `uv.lock` third-party drift blocking, atomic CRLF-preserving updates with full byte-snapshot rollback across all managed version files plus `uv.lock`, and `CHANGELOG.md` release-note extraction).

### Changed

- Replaced the tag-triggered 3-job `.github/workflows/release.yml` with a hardened 7-job zero-trust `workflow_dispatch` release pipeline on `release/next` (`check-release-env`, `check-homebrew-env`, secret-free `prepare-and-build`, `commit-bump`, `publish-pypi`, `update-homebrew`, `promote-main-and-tag`; supporting `patch`/`minor`/`major`, explicit `version`, and isolated `dry_run` previews, sharing `release-next-mutation` concurrency for real releases) using short-lived per-job GitHub App tokens minted via `actions/create-github-app-token` (`RELEASE_APP_ID`/`RELEASE_APP_PRIVATE_KEY` in `environment: release` and `HOMEBREW_TAP_APP_ID`/`HOMEBREW_TAP_APP_PRIVATE_KEY` in `environment: homebrew-tap`, smoke-minted read-only upfront), `release/next`-locked `pypi` OIDC Trusted Publishing, and an immutable `v*` tag ruleset; locked `hatchling` builds (`[dependency-groups].build` + `--no-build-isolation`) and wheel + sdist smoke checks; local regeneration of all 8 managed text files in `commit-bump` with byte-for-byte parity verification against `release-bump-files`, dual `tomllib` semantic and strict single-line `uv.lock` diff verification before minting the `permission-contents: write` App token, and cross-job 2-file distribution SHA-256 verification; masked `GIT_CONFIG_COUNT=1` env-var `extraheader` pushes (`persist-credentials: false`); retry-idempotent Homebrew tap PR creation with `Formula/stewardkit.rb` symlink check, owner-qualified REST PR lookup, pushed-SHA convergence, REST check polling, and non-admin REST `PUT /pulls/{number}/merge` (`sha` TOCTOU guard, `merge_method: squash`) plus `DELETE /git/refs/heads/<branch>` branch cleanup using a scoped `homebrew-tap` App token; and retry-idempotent `main` promotion with atomic annotated `v<version>` tagging and GitHub Release publishing using notes extracted directly from the verified promoted `main` checkout.
- Updated `.github/workflows/ci.yml` (`persist-credentials: false`, locked `--group build` + `--no-build-isolation`, `scripts/bump_version.py --check` in `linux-fast`, triggers on `main` and `release/next`), `.github/workflows/sync-nits.yml` (`persist-credentials: false`, triggers and `workflow_dispatch` restricted to `main` and `release/next`), and `.github/dependabot.yml` (weekly `github-actions` updates targeting `main`, monthly `uv` updates targeting `release/next`).

## [0.6.0] - 2026-12-09

### Added

- Documented workflow token usage and runtime trade-offs alongside `profile = "light"` and `orchestration_mode = "single-agent"` tuning dials in `README.md` and `docs/configuration.md`.
- Added opt-in on-demand **Baseline Sweeps** (runnable anytime on owner request—e.g., after onboarding an existing repo, before releases, after major refactors, or periodically): `steward-init` Mode B now suggests an initial baseline sweep on a dedicated follow-up branch after onboarding, `steward-sweep` defines the baseline sweep procedure (subsystem chunking, read-only handoffs, 7-item Bar + independent triage, fix-now vs. follow-up deferral, fresh diff-scoped re-review/delivery for implemented fixes, and return to diff-scoped PR sweeps), and `README.md`, `docs/how-it-works.md`, and `docs/configuration.md` document the workflow alongside a copy-paste baseline sweep prompt.
- Documented personal `hygiene.min_free_disk_gb` threshold guidance across `README.md`, `docs/configuration.md`, and `skills/steward-init/SKILL.md`, keeping the shared default CI-safe at `5.0 GB` while recommending a higher personal floor (`20–50 GB`) in gitignored `.stewardkit.local.toml` (or user-level `~/.config/stewardkit/config.toml` in Global Mode and repos omitting `min_free_disk_gb` from `.stewardkit.toml`).
- Added multi-developer team doc-conflict mitigations: `stewardkit init --team` (directory docs `docs/decisions`, `docs/architecture`, `docs/tests`; `docs.findings = ""`; `pull-request` delivery), `--update-gitattributes` (idempotently adding `<nits_dir>/*.md merge=union` while preserving custom `merge` drivers, `CRLF`, and POSIX modes), `--docs-{intent,how-it-works,tests,findings}` CLI flags, per-branch `docs.findings` directory scaffolding (`render_findings_dir_readme`), updated `steward-init` and `steward-sweep` guidance, and a multi-developer team recipe in `README.md` and `docs/configuration.md`.
- Added `harnesses = "all"` shorthand and default serialization in `.stewardkit.toml` (resolving automatically to all supported harnesses while preserving explicit subsets as arrays), `stewardkit sync --backfill-harnesses` (surgically migrating historical or full default harness lists to `"all"` while preserving comments, `CRLF`, and custom subsets), a non-blocking `stewardkit config` advisory warning for legacy default harness lists, and updated `README.md` global and repository upgrade prompts.
- Expanded first-class harness support with **Cursor (`cursor`), Windsurf (`windsurf`), Gemini CLI (`gemini`), Cline (`cline`), Roo Code (`roo`), Amp (`amp`), Kiro (`kiro`), and Factory Droid (`factory`)**—including `antigravity` vs. `gemini` `~/.gemini` auto-detection disambiguation, `GEMINI.md` deduplication under Antigravity's `24,000`-byte cap when `antigravity_file = "GEMINI.md"`, generic dual-root alt-dir handling (`codex`, `windsurf`), `$XDG_CONFIG_HOME`/`%APPDATA%` support for `amp`, and dynamically generated CLI `--harnesses` help text.
- Added **Hermes Agent (`hermes`)** as a first-class harness (`$HERMES_HOME` / `~/.hermes/skills`, managed-block upsert into `SOUL.md`, repo `AGENTS.md` deduplication, auto-detection, `--home` env confinement, and 2-level nested category skill discovery in `doctor`).
- Added categorized nits archiving (`stewardkit nits archive` moving resolved/closed rows into `<nits_dir>/archive/<category>.md` with deduplication and symlink containment), idempotent one-way GitHub Issues synchronization (`stewardkit nits sync-github` with stable SHA-256 fingerprint markers, automatic 3-column to 4-column `Issue` link write-back, `--include-archive`, `--backfill-closed`, `--no-write`, and `--dry-run`), a non-blocking `doctor` `nits_hygiene` advisory check (`NITS_ARCHIVE_WARN_THRESHOLD = 10`), and `.github/workflows/sync-nits.yml` to sync merged PRs touching `docs/nits/**` to GitHub Issues.

## [0.5.0] - 2026-12-06

### Added

- Added the modular pure-stdlib `stewardkit.test_parsers` package and expanded static test-parity discovery (`stewardkit check-tests`) to **27 supported languages** alongside Python and JS/TS/TSX: **Go, Rust, Java, Kotlin, C#, Swift, PHP, Zig, C/C++ (GoogleTest & Catch2/doctest), Dart/Flutter, Gleam (Gleeunit), Elixir (ExUnit), Scala (MUnit/ScalaTest/ZIO Test/JUnit), Ruby (RSpec/Minitest/Rails/InSpec), Lua (busted/LuaUnit), Perl (Test::More/Test2 `subtest` & Test::Class), Bats (Bash), PowerShell (Pester), R (`testthat`), VB.NET (xUnit/NUnit/MSTest), SQL (pgTAP/tSQLt), COBOL (cobolcheck), Terraform/OpenTofu (HCL2/JSON `run` blocks), OPA/Rego (v0/v1 `test_*` rules), and Helm (`helm-unittest` multi-doc `tests:`/`it:`)**, along with expanded co-located test skip directories (including `.terraform/`), per-file `parse_error` surfacing (e.g., invalid `.tftest.json`), and dynamic supported-language advisory warnings in `stewardkit check-tests` and `stewardkit doctor`.

### Changed

- Hardened static test parsers and CLI/documentation ergonomics across the codebase: surfaced `parse_errors=` in the tabular `stewardkit check-tests` summary, clarified `--require-specialist-skills` CLI help text, added C/C++/C# `#error`/`#warning` directive skipping, Ruby/Perl `__END__`/`__DATA__` section and Perl v-string `package` handling, Bats ANSI-C `$'...'` escape decoding and `$$`/`$-` title handling, guarded COBOL fixed-format column-7 `D`/`d` debug-line skipping, Helm YAML scalar/doc-marker hardening, and synced rule wording polish.

## [0.4.0] - 2026-12-05

### Added

- Added four version-agnostic copy-paste AI prompts (global install, repository onboarding, global upgrade, and project repository sync) under `AI Prompts (Install & Upgrade)` in `README.md`.

### Changed

- Updated `steward-sweep` `pull-request` delivery to use `--body-file <scratchpad>` instead of `$(...)` command substitution so CLI prefix auto-approvals match reliably.
- Losslessly condensed the managed workflow contract template synced by `stewardkit sync` to `< 3.5 KB` (down from ~4 KB wrapped) while preserving every rule and all 29 generic `.stewardkit.toml` pointers to reclaim headroom under Antigravity's `24 KB` per-file rule cap.
- Strengthened the read-only reviewer diff-handoff guardrail across `rules/AGENTS.md`, managed repository shims, `steward-sweep`, and `steward-orchestrate`: coordinators launching shell-less read-only subagents must pass `(a)` frozen `git diff --stat` + full `git diff <default_branch>..HEAD` (inline or scratchpad path), `(b)` any needed repo-wide grep/file-list outputs, and `(c)` the explicit `"Do not attempt to read .git/; the complete frozen diff is provided below."` instruction upfront, and must never ask shell-less subagents to run git/grep commands or inspect `.git/`.

## [0.3.0] - 2026-12-05

### Added

- Added profile-governed `[stewardkit].require_specialist_skills` (`false` in `light`/`standard`, `true` in `strict`; locked to shared `.stewardkit.toml` in Project Mode, configurable in user `config.toml` for Global Mode) with `--require-specialist-skills` / `--no-require-specialist-skills` CLI flags on `stewardkit init` and `stewardkit user-config init`.
- Added `--allow-missing-specialists` to `stewardkit doctor` to downgrade the `specialists` `FAIL` check to an advisory `WARN` on headless CI runners.
- Added non-blocking Project Mode managed-instruction drift warnings (`sync_drift` in `--json` + actionable `stewardkit sync` `warnings`, always exiting `0`, skipped in Global/Excluded modes) to `stewardkit config`, along with automatic Project Mode `stewardkit sync --check` pre-flight checks in `steward-orchestrate` and `steward-sweep`.

### Changed

- Updated `stewardkit doctor`'s `specialists` check to return `FAIL` when `require_specialist_skills = true` and zero user-level specialist skills are installed (even when `recommended_specialist_catalog = ""`), skip cleanly (`PASS`) in Excluded mode, and downgrade to `WARN` under `--allow-missing-specialists`.
- Enforced domain-agnostic binding of every delegated task/subagent (any domain) to a matching user-installed specialist `SKILL.md` for that domain with mandatory load-on-entry and `Loaded skill: <name> (<path>)` citation, forbidding unrelated-skill stretching or silent fallbacks and always warning the owner when no installed specialist matches a task's domain (pausing for owner approval when `require_specialist_skills = true`, or warning explicitly before any fallback when `false`).
- Required passing `git diff <default_branch>..HEAD` directly in the reviewer brief or a scratchpad file during frozen sweeps so read-only reviewers without shell tools never need to inspect `.git/` metadata.
- Added a hard delivery guard forbidding merging a pull request (or bypassing checks) before all required CI/status checks pass.

## [0.2.0] - 2026-12-05

### Added

- Added segment-aware gitignore-style `!` negation allowlist support to `git.blocked_staged_globs` (evaluated in order with last-match-wins semantics, preserving duplicate order for re-blocking; `*`/`?`/`[...]` match within a single path segment without crossing `/`, `**` crosses directory segments, leading `/` or `./` anchors to the repo root, trailing `/` matches directory contents, and empty or anchor/dot-only patterns are rejected with `ConfigError`).
- Documented `pip install stewardkit` and Homebrew tap (`brew install mitchell-abbott/tap/stewardkit`) installation options in `README.md`.

### Changed

- Updated `DEFAULT_BLOCKED_STAGED_GLOBS` to include `"!.env.example"` immediately after `".env.*"` (replacing the previous hardcoded `.env.example`/`.env.sample`/`.env.template` exemption in `doctor` `git_hygiene`) so `.env.example` templates can be staged by default while `.env` and secret `.env.*` variants remain blocked.

## [0.1.0] - 2026-12-02

### Added

- Dual-native Antigravity (`plugin.json`) and Claude Code (`.claude-plugin/plugin.json` and `.claude-plugin/marketplace.json`) plugin root with four portable bundled workflow skills (`steward-init`, `steward-orchestrate`, `steward-sweep`, `steward-intent-bar`) and slim bundled `rules/AGENTS.md`.
- Global installer (`stewardkit install-global`) supporting ten first-class harnesses (`antigravity`, `claude`, `codex`, `copilot`, `junie`, `opencode`, `pi`, `qwen`, `deepseek`, `goose`) plus companion compatibility for `t3code` and `Odysseus`, with harness auto-detection (installing only into harnesses whose root config directory already exists on disk), `--all` (mutually exclusive with `--harnesses`), atomic swap/rollback, strict Antigravity asset allowlist, overlapping-checkout path guard across `copy`/`auto`/`symlink`, `$XDG_CONFIG_HOME` / `%APPDATA%` resolution, and clean `--uninstall`.
- Automatic zero-footprint **Global Mode (Project-less)** and cross-OS user-level config (`~/.config/stewardkit/config.toml`, honoring `$XDG_CONFIG_HOME` / `%APPDATA%`) via `stewardkit user-config {init,path,show}` with unified 4-layer config precedence (`profile -> user -> shared -> local`), automatic `project` / `global` / `excluded` detection in `stewardkit config [--home <dir>] [--json]`, git context inference (`origin/HEAD` -> `main`/`master`), and `[stewardkit.projectless]` (`state_mode = "chat" | "external"` with deterministic `$XDG_STATE_HOME` / `%LOCALAPPDATA%` per-repo state dir, plus `exclude_paths`).
- Repository onboarding, synchronization, and removal (`stewardkit init`, `stewardkit sync`, `stewardkit uninstall-repo`, `stewardkit config`) supporting workflow profiles (`light`, `standard`, `strict`), adaptive `orchestration_mode`, `git.delivery_mode`, explicit `schema_version = 1` in `.stewardkit.toml` (locked out of `.stewardkit.local.toml`) with forward-compatibility warnings, two-tier `.stewardkit.local.toml` overrides, `init --update-gitignore`, upward `.stewardkit.toml` discovery stopping at `.git` boundaries (directories and worktree/submodule `.git` files), categorized out-of-bar nits (`docs.nits_dir`), directory-or-file doc paths (`docs.intent`, `docs.how_it_works`, `docs.tests`, `docs.findings`, including `docs.findings = ""` opt-out and `<dir>/README.md` scaffolding under `--scaffold-docs`), CRLF-preserving managed-block markers, and clean repository uninstallation (including kit-only and frontmatter-only Copilot instruction files while preserving unmanaged content, EOLs, and POSIX permissions).
- Single `stewardkit` console entry point (`stewardkit.cli:main`) built with `hatchling>=1.27` and wheel asset bundling (`stewardkit/_kit_data`), enabling zero-install PyPI execution (`uvx stewardkit`, `pipx run stewardkit`), and structured `--json` output across all eight CLI subcommands (`install-global`, `init`, `sync`, `uninstall-repo`, `config`, `user-config`, `check-tests`, `doctor`) with consistent `{"ok": false, "error": "..."}` error payloads.
- Pure-stdlib static test-parity and doc-reader checker (`stewardkit check-tests`) supporting Python and JS/TS/TSX suites (including TypeScript generic parameterized modifiers and `describe`-scoped disambiguation), multi-file `docs/tests/` parity scanning with cross-file duplicate detection (skipping `README.md` and symlinks), `--doc-readers-only` for Global Mode without requiring `.stewardkit.toml` or `docs/tests.md`, and non-Python/JS advisory warnings.
- Diagnostics command (`stewardkit doctor`) covering environment, manifests, global install, specialists, `user_config` (ordered immediately before `local_config`), local config, repo sync, git hygiene, and test parity, with trusted user-config `hygiene.disk_check_path`, automatic global/excluded mode skips for `repo_sync`, `git_hygiene`, and `tests_parity`, and `include_user=False` isolation across `sync`, `uninstall-repo`, and `check-tests`.
- Standalone configuration reference (`docs/configuration.md`), pre-commit hooks (`.pre-commit-hooks.yaml`), hardened two-stage SHA-pinned GitHub Actions CI workflow (`.github/workflows/ci.yml` with a fast Linux Python `3.11` check ahead of the remaining 3-OS × 3-Python matrix, `contents: read` permissions, PR concurrency cancellation, job timeouts, and non-editable wheel venv smoke checks for `stewardkit`), tag-triggered 3-job PyPI & GitHub Release workflow (`.github/workflows/release.yml` using OIDC Trusted Publishing and `gh release create`), MIT license, and standard OSS files (`CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `.gitattributes`).
- Low-noise Dependabot configuration (`.github/dependabot.yml`) scheduling monthly grouped updates for `github-actions` and `uv` with `open-pull-requests-limit: 1` per ecosystem.

### Changed

- Defaulted `stewardkit install-global --mode auto` to `copy` when installing from bundled wheel `_kit_data` assets (such as ephemeral `uvx` or `pipx run` environments) so global installs never leave dangling symlinks.
- Streamlined `README.md` with PyPI-first installation flows, absolute GitHub documentation URLs for PyPI rendering, verified harness global and repository path tables, and links to the standalone configuration reference.

### Fixed

- Fixed cyclic symlink detection across Python `3.13` and Windows (`resolve_path_strict_cycles`), including paths with trailing segments or `..` components traversing symlink loops, so `OSError(ELOOP)` is raised consistently instead of silently stopping resolution.
- Added a Windows foreign-drive containment guard (`assert_contained_path`) so paths referencing a different drive letter than the repository root are always rejected as escaping the repository.
