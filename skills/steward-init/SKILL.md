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

Onboard a **new repo (Mode A)** or an **existing repo (Mode B)** (branch first, e.g. `chore/init-stewardkit`, never `git.default_branch`).

Related: `steward-orchestrate`, `steward-intent-bar`, `steward-sweep`.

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

- Solo owners on `strict` wanting direct merges pass `--delivery-mode direct-merge`; `hygiene.min_free_disk_gb` defaults to `5.0` (CI-safe; raise to `20–50 GB` in `.stewardkit.local.toml`, or omit in `.stewardkit.toml` to inherit user config; `0` disables; `disk_check_path = ""` = repo root).
- `--scaffold-docs` creates `docs.intent` + `docs.how_it_works` (`light`); `standard`/`strict` add non-empty `docs.findings` + `<nits_dir>/README.md`; `docs.tests` only if parity is `true`; dir paths scaffold `<dir>/README.md`.

### `init` Flags, Lifecycle Commands, & Local Overrides

All 16 CLI commands support `--json` and optional repo path (`.`): `config`/`sync`/`uninstall-repo`/`check-tests`/`check-bar`/`scaffold-ci`/`doctor`/`sweep-prep` (diff, `--baseline`, `--pre-commit`)/`skills` (`list [repo]`, `match --repo`)/`check-delivery`/`cleanup` walk up to `.stewardkit.toml` (stopping at `.git`); `init`/`nits` (`add`/`archive`/`sync-github`/`list`)/`findings` (`record`/`drop`/`complete`/`archive`/`list`) target exact dir. Run `stewardkit install-global` (`--harnesses`/`--all`; never copy skills into repos).

- **`stewardkit init` flags:** `--detect` (read-only Mode B discovery, mutually exclusive with mutating flags including `--no-security-audit` and `--no-performance-audit`; accepts `--home`), `--profile`, `--team`, `--orchestration-mode`, `--require-specialist-skills` / `--no-require-specialist-skills`, `--delivery-mode`, `--require-tests-doc-parity` / `--no-require-tests-doc-parity`, `--no-security-audit`, `--no-performance-audit`, `--harnesses`, `--antigravity-file` (`AGENTS.md`|`GEMINI.md`), `--junie-legacy-guidelines`, `--copilot-apply-to`, `--default-branch`, `--merge-strategy` (`no-ff`|`squash`|`ff-only`), `--min-free-disk-gb`, `--disk-check-path`, `--timezone` (`local`|IANA), `--clock-format` (`12h`|`24h`), `--docs-intent`, `--docs-how-it-works`, `--docs-tests`, `--docs-findings`, `--nits-dir`, `--test-roots`, `--real-cases-only`, `--recommended-specialist-catalog`, `--scaffold-docs`, `--scaffold-ci`, `--update-gitignore`, `--update-gitattributes`, `--full`, `--force`, `--dry-run`, `--json`.
- **Fail-closed, minimal TOML, audit toggles, & `schema_version`:** existing config blocks `init` unless `--force` (edit + `sync` instead). `init` writes `schema_version = 1` + minimal TOML (`--full` writes all 8 profile keys plus `bar.security_audit` and `bar.performance_audit`; both audit toggles default `true` across all profiles, omit when `true`, serialize `false` when disabled via `--no-security-audit` / `--no-performance-audit`, stay locked out of `.stewardkit.local.toml`, and apply from `~/.config/stewardkit/config.toml` in Global Mode only without weakening Project Mode); newer `schema_version` warns on unknown keys.
- **Team layout, `--update-gitattributes`, & directory docs:** `--team` sets directory docs (`docs/decisions`, `docs/architecture`, `docs/tests`), `docs.findings = ""`, and `pull-request` delivery; `--update-gitattributes` appends `<nits_dir>/*.md merge=union` (skipped when `nits_dir = ""`). `docs.*` accept files or dirs (`docs/tests` scans `.md` recursively, skipping `README.md`/symlinks; dir-mode `docs.findings` scaffolds a per-branch `<branch-slug>.md` README via `templates.RenderFindingsDirReadme`; `docs.findings = ""` omits it from default `bar.exempt_review_files`).
- **Inspect & uninstall:** `stewardkit config [--home <dir>] [--json]` prints `mode` (`project`/`global`/`excluded`), git context, `user_config`, `projectless` (`external_state_dir` if `global`+`external`), timezone, overrides, `warnings`, and provenance. `uninstall-repo [--remove-config] [--dry-run] [--json]` strips managed blocks preserving user rules/EOLs/modes.
- **User-level config (`stewardkit user-config {init,path,show,backfill}`):** Cross-OS `~/.config/stewardkit/config.toml` (`$XDG_CONFIG_HOME`/`%APPDATA%`) sets Global Mode defaults (`--require-specialist-skills`, `--tailor-missing`, `--recommended-specialist-catalog`) and `[stewardkit.projectless]` (`state_mode`, `exclude_paths`), and `backfill` surgically backfills missing Global Mode defaults. Precedence `profile -> user -> shared -> local`: `project` uses user config only for the 7 allowlisted keys; `global` applies all with 0 repo files; `exclude_paths` (no `.stewardkit.toml`) enters `excluded`.
- **`.stewardkit.local.toml` (gitignored via `--update-gitignore`, in default `blocked_staged_globs`):** **7 allowlisted keys only**: `orchestration_mode`, `recommended_specialist_catalog`, `docs.{timezone,clock_format}`, `hygiene.{min_free_disk_gb,disk_check_path,allow_overnight_loops}`; all other shared/user-only keys/tables raise `ConfigError`.
- **`git.blocked_staged_globs` negations:** ordered gitignore-style `!` allowlists (last match wins; `"!.env.example"` follows `".env.*"` by default).

### Mode A — New Project

1. **Interview concisely** (1 question at a time if ambiguous): goal, safety invariants, non-goals, profile, **solo/small vs. active team** (`--team --update-gitattributes`, or `--docs-findings docs/findings` for per-branch logs cleaned up post-merge), harnesses, delivery mode, test layout (ask `bar.real_cases_only` only for real-data domains).
2. **Run `stewardkit init ... --scaffold-docs --update-gitignore`** (add `--team --update-gitattributes` for multi-person teams), tune any non-CLI keys (e.g., `tests.ignore_globs`), inspect `stewardkit config`, and run `stewardkit sync`.
3. **Draft starter docs** (via Technical Writer when delegating): `docs.intent` tagged `(Owner)`, `docs.how_it_works` tagged `(Owner, intent N.M)` / `(Default)`, plus `docs.tests` (only if parity enabled) and `docs.findings` / `<nits_dir>/README.md` (unless `light` or disabled).
4. **Verify** via `## Verification`. Suggest `recommended_specialist_catalog` optionally only if no user specialist skills exist locally.

### Mode B — Existing Project

Never overwrite existing docs unapproved; never leave blank placeholder stubs.

1. **Discover (read-only, single call first):** Run **`stewardkit init --detect --json`** first to inspect git context (default branch, commits, authors, `CODEOWNERS`, workflows, `.gitattributes`), existing rule files (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, Copilot, Junie) and managed markers, `README.md`/existing docs, `.gitignore`, installed harnesses & specialist count, universal 27-language test roots/languages, and `detected_companion_formats` (UI, game engine, shader, mobile/desktop layout, notebook, bundler, and container/serverless formats)—yielding `recommended_flags` and `recommended_command` with zero repo writes. *(Fallback if CLI unavailable: manually inspect `README.md`, existing rule files, `.gitignore`, `git log`, and tests.)* Read key project docs/code/chat and confirm **solo/small vs. active team** (`--team --update-gitattributes`, or `--docs-findings docs/findings` for per-branch logs cleaned up post-merge).
2. **Run `stewardkit init` first** using the confirmed `recommended_flags` (e.g., `--update-gitignore`, `--team --update-gitattributes` for active teams, `--antigravity-file GEMINI.md` if `GEMINI.md` exists, `--default-branch`, `--test-roots`; keep parity off for unsupported test languages).
3. **Tune & sync:** adjust `tests.ignore_globs`/`bar.*` (align `bar.exempt_review_files` if editing `docs.nits_dir`/`docs.findings`), run `stewardkit config` + `sync`, and confirm `git diff` kept unmanaged rules byte-identical.
4. **Pre-populate drafts:** `docs.intent` (`(Owner)` vs `(Inferred — confirm)`), `docs.how_it_works`, categorized `docs.tests` via `check-tests` (if parity on), and `docs.findings`/`<nits_dir>/README.md` (if enabled).
5. **Confirm inferred intent** with the owner before locking `docs.intent`.
6. **Suggest optional Baseline Sweep:** after checks pass and inferred intent is confirmed, ask whether to run an initial **Baseline Sweep** (`steward-sweep`, runnable anytime later too) on a separate branch (e.g., `chore/baseline-sweep`)—noting higher token/time cost than diff-scoped sweeps and offering subsystem scoping or deferral.

## Pitfalls

- **`init --force` after manual edits:** overwrites custom settings; edit `.stewardkit.toml` + `stewardkit sync` instead.
- **Locked keys or git-tracked `.stewardkit.local.toml`:** fails `doctor` (`local_config`/`git_hygiene`); ignore via `--update-gitignore`.
- **Parity on unsupported languages:** keep `bar.require_tests_doc_parity = false` unless supported by `check-tests`.
- **Confusing `init` vs. `install-global` or copying skills into repos:** workflow/specialist skills stay global.
- **Onboarding on `git.default_branch` or leaving stubs:** branch first on existing repos; backfill from real code/history.

## Verification

```bash
stewardkit config
stewardkit sync --check
stewardkit check-tests   # when bar.require_tests_doc_parity = true
stewardkit doctor        # add --allow-missing-specialists in headless CI on strict repos
```

Confirm: (1) `git diff` keeps unmanaged rules outside markers byte-identical; (2) `.stewardkit.local.toml` is gitignored and untracked; (3) all `(Inferred — confirm)` intent items are surfaced to the owner; (4) existing-repo onboarding is on a feature branch ready for `steward-sweep`.
