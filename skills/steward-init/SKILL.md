---
name: steward-init
description: >-
  Onboards a new or existing repo onto StewardKit: selects a profile,
  configures .stewardkit.toml and optional gitignored .stewardkit.local.toml,
  runs stewardkit init around existing rules, pre-populates docs, and verifies
  stewardkit doctor. Use when setting up workflow config, rules, or docs.
---

# Workflow Onboarding & Initialization

## When to use

Onboard a **new repo (Mode A)** (no established code/tests/docs) or an **existing repo (Mode B)** (existing code, tests, docs, rules, or git history — always work on a feature branch such as `chore/init-stewardkit`, never `git.default_branch`).

Related skills: `steward-orchestrate` (orchestration, canonical repo rules, hygiene), `steward-intent-bar` (intent, The Bar, nits, `real_cases_only`, parity), `steward-sweep` (pre-delivery sweep).

## Procedure

### Profile Defaults (`--profile`)

Explicit CLI flags or `.stewardkit.toml` keys override profile defaults:

| Setting | `light` | `standard` (default) | `strict` |
| --- | --- | --- | --- |
| `orchestration_mode` | `auto` | `auto` | `subagents` |
| `require_specialist_skills` | `false` | `false` | `true` |
| `git.delivery_mode` | `direct-merge` | `pull-request` | `pull-request` |
| `bar.require_tests_doc_parity` | `false` | `false` | `true` |
| `bar.no_test_figures_in_docs` | `false` | `true` | `true` |
| `bar.real_cases_only` | `false` | `false` | `false` |
| `hygiene.max_followups_before_checkin` | `0` | `2` | `2` |
| `hygiene.allow_overnight_loops` | `false` | `false` | `false` |

- Solo owners on `strict` wanting direct merges pass `--delivery-mode direct-merge`; `hygiene.min_free_disk_gb` defaults to `5.0` (`0` disables; `disk_check_path = ""` checks repo root).
- `--scaffold-docs` creates `docs.intent` + `docs.how_it_works` under `light`; `standard`/`strict` add `docs.findings` and `<nits_dir>/README.md` (when non-empty); `docs.tests` only when `bar.require_tests_doc_parity = true`. Directory doc paths scaffold `<dir>/README.md`.

### `init` Flags, Lifecycle Commands, & Local Overrides

All 8 CLI subcommands support `--json`. Repo commands accept optional `[PATH]` (default `.`): `config`, `sync`, `uninstall-repo`, `check-tests`, and `doctor` walk upward to the nearest `.stewardkit.toml` (stopping at `.git` boundaries); `init` targets the exact directory. Install global workflow skills via `stewardkit install-global` (auto-detects harnesses; pass `--harnesses` or `--all`; never copy skills into repos).

- **`stewardkit init` flags:** `--profile`, `--orchestration-mode`, `--require-specialist-skills` / `--no-require-specialist-skills`, `--delivery-mode`, `--require-tests-doc-parity` / `--no-require-tests-doc-parity`, `--harnesses`, `--antigravity-file` (`AGENTS.md`|`GEMINI.md`), `--junie-legacy-guidelines`, `--copilot-apply-to`, `--default-branch`, `--merge-strategy` (`no-ff`|`squash`|`ff-only`), `--min-free-disk-gb`, `--disk-check-path`, `--timezone` (`local`|IANA), `--clock-format` (`12h`|`24h`), `--nits-dir`, `--test-roots`, `--real-cases-only`, `--recommended-specialist-catalog`, `--scaffold-docs`, `--update-gitignore`, `--full`, `--force`, `--dry-run`, `--json`.
- **Fail-closed, minimal TOML & `schema_version`:** existing `.stewardkit.toml` blocks `init` unless `--force` (prefer editing `.stewardkit.toml` + `stewardkit sync`). `init` writes `schema_version = 1` and omits profile-matching keys by default (`--full` writes all 8). Newer `schema_version` ignores unknown keys/tables with warnings in `config`/`doctor`.
- **Directory-or-file docs & findings opt-out:** `docs.intent`, `docs.how_it_works`, `docs.tests`, and `docs.findings` accept `.md` files or directories (`docs/tests` scans `.md` recursively, skipping `README.md`/symlinks). `docs.findings = ""` opts out for PR-only teams and omits it from default `bar.exempt_review_files`.
- **Inspect & uninstall:** `stewardkit config [--home <dir>] [--json]` detects `project`/`global`/`excluded` mode and prints `git_repo`, `inferred_default_branch`, `user_config`, `[stewardkit.projectless]` (`external_state_dir` when `global` + `external`), `resolved_timezone`, `user_overrides`, `local_overrides`, `warnings`, and per-key provenance. `stewardkit uninstall-repo [--remove-config] [--dry-run] [--json]` strips managed blocks preserving user rules, EOLs, and modes.
- **User-level config (`stewardkit user-config {init,path,show}`):** Cross-OS `~/.config/stewardkit/config.toml` (`$XDG_CONFIG_HOME`/`%APPDATA%`) configures personal/Global Mode defaults (including `--require-specialist-skills`/`--no-require-specialist-skills`) and `[stewardkit.projectless]` (`state_mode`, `exclude_paths`). 4-layer precedence (`profile -> user -> shared -> local`): in `project` mode user config fills only the 7 allowlisted keys; in `global` mode full user defaults apply with zero repo files; `exclude_paths` (without `.stewardkit.toml`) enters `excluded` mode.
- **`.stewardkit.local.toml` (gitignored via `--update-gitignore`, in default `blocked_staged_globs`):** allows **only 7 personal/machine keys**: `orchestration_mode`, `recommended_specialist_catalog`, `docs.{timezone,clock_format}`, `hygiene.{min_free_disk_gb,disk_check_path,allow_overnight_loops}`. Shared/user-only keys (`schema_version`, `profile`, `require_specialist_skills`, `[stewardkit.bar]`, `[stewardkit.git]`, `[stewardkit.tests]`, harness/sync keys, doc paths, `hygiene.max_followups_before_checkin`, `[stewardkit.projectless]`) are locked out and raise `ConfigError`.
- **`git.blocked_staged_globs` negations:** ordered gitignore-style `!` allowlists (last match wins; `"!.env.example"` follows `".env.*"` by default).

### Mode A — New Project

1. **Interview concisely** (one question at a time when ambiguous): goal, safety invariants, non-goals, profile, harnesses, delivery mode, test layout (ask `bar.real_cases_only` only for external-world/real-data domains).
2. **Run `stewardkit init ... --scaffold-docs --update-gitignore`**, tune any non-CLI keys (e.g., `tests.ignore_globs`, custom/directory `docs.*`, or `docs.findings = ""`), inspect `stewardkit config`, and run `stewardkit sync`.
3. **Draft starter docs** (via Technical Writer when delegating): `docs.intent` tagged `(Owner)`, `docs.how_it_works` tagged `(Owner, intent N.M)` / `(Default)`, plus `docs.tests` (only if parity enabled) and `docs.findings` / `<nits_dir>/README.md` (unless `light` or disabled).
4. **Verify** via `## Verification`. Suggest `recommended_specialist_catalog` optionally only if no user specialist skills exist locally.

### Mode B — Existing Project

Never overwrite existing docs unapproved; never leave blank placeholder stubs.

1. **Discover (read-only):** inspect `README.md`, existing rule files (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, Copilot/Junie), `.gitignore`, `git log`, test languages/roots (`check-tests` parses Python, JS/TS/TSX, Go, Rust, Java, Kotlin, C#, Swift, PHP), and chat context.
2. **Run `stewardkit init --update-gitignore` first** with detected flags (`--antigravity-file GEMINI.md` if `GEMINI.md` exists; keep parity off for unsupported test languages).
3. **Tune non-CLI keys & sync:** set `tests.ignore_globs` / `docs.*` (file, directory, or `docs.findings = ""`) / `bar.*` (align `bar.exempt_review_files` if manually changing `docs.nits_dir` or `docs.findings`), run `stewardkit config` and `stewardkit sync`, and check `git diff` confirms unmanaged rules stayed byte-identical.
4. **Pre-populate real drafts:** `docs.intent` with `(Owner)` vs `(Inferred — confirm)`, `docs.how_it_works`, `docs.tests` via `stewardkit check-tests` (if parity enabled, organized by behavioral category), and `docs.findings` / `<nits_dir>/README.md` (unless `light` or disabled).
5. **Confirm inferred intent** with the owner before locking `docs.intent`.

## Pitfalls

- **Using `init --force` after manual TOML edits:** overwrites custom settings; edit `.stewardkit.toml` and run `stewardkit sync` instead.
- **Locked keys in or git-tracking `.stewardkit.local.toml`:** fails `doctor` (`local_config` / `git_hygiene`); use `--update-gitignore` to ignore it safely.
- **Enabling parity on unsupported-language repos:** keep `bar.require_tests_doc_parity = false` unless supported by `check-tests`.
- **Confusing `init` with `install-global` or copying specialist skills into repos:** workflow and specialist skills stay global.
- **Onboarding directly on `git.default_branch` or leaving empty stubs:** branch first on existing repos and backfill from real code/history.

## Verification

```bash
stewardkit config
stewardkit sync --check
stewardkit check-tests   # when bar.require_tests_doc_parity = true
stewardkit doctor        # add --allow-missing-specialists in headless CI on strict repos
```

Confirm: (1) `git diff` keeps unmanaged rules outside markers byte-identical; (2) `.stewardkit.local.toml` is gitignored and untracked; (3) all `(Inferred — confirm)` intent items are surfaced to the owner; (4) existing-repo onboarding is on a feature branch ready for `steward-sweep`.
