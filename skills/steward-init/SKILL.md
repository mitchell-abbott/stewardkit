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

Related: `steward-orchestrate`, `steward-intent-bar`, `steward-sweep`, `steward-simplify`.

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
| `bar.verifier_audit_mode` | `off` | `auto` | `auto` |
| `bar.release_audit_mode` | `off` | `auto` | `auto` |
| `hygiene.max_followups_before_checkin` | `0` | `2` | `2` |
| `hygiene.allow_overnight_loops` | `false` | `false` | `false` |
| `simplify.auto_sweep` | `false` | `true` | `true` |
| `simplify.dedup_prescreen` | `false` | `true` | `true` |

- Solo owners on `strict` wanting direct merges pass `--delivery-mode direct-merge`; `hygiene.min_free_disk_gb` defaults to `5.0` (CI-safe; raise to `20–50 GB` in `.stewardkit.local.toml`, or omit in `.stewardkit.toml` to inherit user config; `0` disables; `disk_check_path = ""` = repo root).
- `--scaffold-docs` creates `docs.intent` + `docs.how_it_works` (`light`); `standard`/`strict` add non-empty `docs.findings` + `<nits_dir>/README.md`; `docs.tests` only if parity is `true`; dir paths scaffold `<dir>/README.md`.

### `init` Flags, Lifecycle Commands, & Local Overrides

All 17 CLI commands support `--json` and optional repo path (`.`): `config`/`sync` (`--strict-canonical`, `--backfill-config`, `--backfill-harnesses`)/`uninstall-repo`/`check-tests` (`--scaffold --write [--prune-extra] [--dry-run]`)/`check-bar`/`scaffold-ci` (`--check`, `--pin-version`)/`doctor`/`sweep-prep` (diff, `--freeze`/`--unfreeze`, `--baseline`, `--pre-commit`, `--simplify`, `--force-security-audit`/`--force-performance-audit`/`--force-verifier-audit`/`--force-release-audit`, `--harness`)/`sweep-stamp` (`--model-tier`, `--effort`)/`sweep-verify` (`--head`)/`hooks` (`install`, `uninstall`, `status`, `run`, `guard`, `compact-reminder --harness`, `harness install|check|list`, `allow-once`)/`skills` (`list [repo]`, `blueprints [--kind|--presets]`, `match --repo [--from-diff|--preset|--domain|--harness]`, `tailor-brief`, `validate` [`--all-repo`/`--all-cache`], `promote --to global|repo`, `cache {list,prune,clear}`, `sync-metadata`) walk up to `.stewardkit.toml` (stopping at `.git`); `init`/`nits` (`add`/`resolve`/`lint`/`archive`/`list`)/`findings` (`record`/`drop`/`complete`/`archive`/`list`) target exact dir. Run `stewardkit install-global` (`--harnesses`/`--all`, installs user-level harness lifecycle hooks by default for detected/selected hook-capable harnesses skipping `not_applicable` and repo-only `copilot`, pass `--no-hooks` to opt out; never copy third-party skills into repos).

- **`stewardkit init` flags:** `--detect` (read-only Mode B discovery, mutually exclusive with mutating flags including `--no-security-audit`, `--no-performance-audit`, `--no-verifier-audit`, `--no-release-audit`, and `--no-hooks`; accepts `--home`), `--profile`, `--team`, `--orchestration-mode`, `--require-specialist-skills` / `--no-require-specialist-skills`, `--delivery-mode`, `--require-tests-doc-parity` / `--no-require-tests-doc-parity`, `--no-security-audit`, `--no-performance-audit`, `--no-verifier-audit`, `--no-release-audit`, `--no-hooks` (skip default native Git hooks and repo-level harness lifecycle hooks; `init` installs them by default while preserving custom Git hooks with a warning, validating existing harness hook configs/scripts fail-closed under `--dry-run`, and reporting `hook_actions` and `warnings` in JSON), `--harnesses`, `--antigravity-file` (`AGENTS.md`|`GEMINI.md`), `--junie-legacy-guidelines`, `--copilot-apply-to`, `--default-branch`, `--merge-strategy` (`no-ff`|`squash`|`ff-only`), `--push-policy` (`on-delivery`|`every-commit`), `--min-free-disk-gb`, `--disk-check-path`, `--timezone` (`local`|IANA), `--clock-format` (`12h`|`24h`), `--docs-intent`, `--docs-how-it-works`, `--docs-tests`, `--docs-findings`, `--nits-dir`, `--test-roots`, `--real-cases-only`, `--recommended-specialist-catalog`, `--scaffold-docs`, `--scaffold-ci`, `--update-gitignore`, `--update-gitattributes`, `--full`, `--force`, `--dry-run`, `--json`.
- **Fail-closed, minimal TOML, audit toggles, & `schema_version`:** existing config blocks `init` unless `--force` (edit + `sync` instead). `init` writes `schema_version = 1` + minimal TOML (`--full` writes all omitted profile keys plus `git.push_policy`, `bar.security_audit`, `bar.performance_audit`, `bar.verifier_audit_mode`, and `bar.release_audit_mode`, while `[stewardkit.simplify]` is always emitted with profile-aware `auto_sweep` and `dedup_prescreen`; `git.push_policy` omits when `"on-delivery"` and serializes when `"every-commit"` or under `--full`; security/performance audit toggles default `true` across all profiles, verifier/release audit modes default `"auto"` in `standard`/`strict` and `"off"` in `light`, serialize `"off"`/`false` when disabled via `--no-*-audit`, stay locked out of `.stewardkit.local.toml`, and apply from `~/.config/stewardkit/config.toml` in Global Mode only without weakening Project Mode); newer `schema_version` warns on unknown keys.
- **Team layout, `--update-gitattributes`, & directory docs:** `--team` sets directory docs (`docs/decisions`, `docs/architecture`, `docs/tests`), `docs.findings = ""`, and `pull-request` delivery; `--update-gitattributes` appends `<nits_dir>/*.md merge=union` (skipped when `nits_dir = ""`). `docs.*` accept files or dirs (`docs/tests` scans `.md` recursively, skipping `README.md`/symlinks; dir-mode `docs.findings` scaffolds a per-branch `<branch-slug>.md` README via `templates.RenderFindingsDirReadme`; `docs.findings = ""` omits it from default `bar.exempt_review_files`).
- **Inspect & uninstall:** `stewardkit config [--home <dir>] [--json]` prints `mode` (`project`/`global`/`excluded`), git context, `user_config`, `projectless` (`external_state_dir` if `global`+`external`), timezone, overrides, `warnings`, and provenance. `uninstall-repo [--remove-config] [--dry-run] [--json]` strips managed blocks preserving user rules/EOLs/modes.
- **`[stewardkit.bar]` audit controls, `[stewardkit.specialists]`, `[stewardkit.simplify]`, & backfill:** `[stewardkit.bar]` audit controls default to `security_audit_mode = "auto"`, `security_audit_paths = []`, `performance_audit_mode = "auto"`, `performance_audit_paths = []`, plus profile-aware `verifier_audit_mode` (`"auto"` in `standard`/`strict`, `"off"` in `light`), `verifier_audit_paths = []`, `release_audit_mode` (`"auto"` in `standard`/`strict`, `"off"` in `light`), and `release_audit_paths = []` (`"auto" | "always" | "off"` plus contained repo-relative trigger globs; locked out of `.stewardkit.local.toml`, Global-only in user config). `[stewardkit.specialists]` shared defaults across all profiles: `tailor_missing = "auto"` (`"auto" | "prompt" | "off"`), `storage = "cache"` (`"cache" | "repo"`), `repo_dir = ".stewardkit/specialists"`, `min_match_score = 5.0`, `ttl_days = 30`, `installed_stale_days = 90`, `model_routing = "recommended"` (`"recommended" | "inherit"`), `coordinator_model_routing = "advisory"` (`"advisory" | "auto" | "off"`); personal/local-only `specialists.tier_map` (`[stewardkit.specialists.tier_map.<harness>]` + optional `.domains.<domain>`) is strictly forbidden in shared `.stewardkit.toml` (`ConfigError`); `recommended_specialist_catalog` defaults to `""`. `[stewardkit.simplify]` defaults: profile-aware `auto_sweep` (`false` in `light`, `true` in `standard`/`strict`) and `dedup_prescreen` (`false` in `light`, `true` in `standard`/`strict`), `min_lines = 8`, `test_min_lines = 15`, `min_tokens = 50`, `ignore_globs = []` (Global-only in user config, never overriding Project Mode; locked out of `.stewardkit.local.toml`). For existing repos/machines, run idempotent, comment-preserving **`stewardkit sync --backfill-config`** (backfills `[stewardkit.bar]` audit controls incl. verifier/release, `[stewardkit.specialists]` shared defaults, and `[stewardkit.simplify]`, while intentionally omitting `git.push_policy`, `specialists.model_routing`, and `specialists.coordinator_model_routing` so personal user config isn't shadowed; composes with `--backfill-harnesses`) and **`stewardkit user-config backfill`**. Manage tailored specialists via **`stewardkit skills {blueprints,tailor-brief,validate,promote,cache,sync-metadata}`** (`sync-metadata` backfills missing `recommended_model_tier`/`recommended_effort` and refreshes metadata while preserving `generated_at` and Markdown bodies verbatim).
- **User-level config (`stewardkit user-config {init,path,show,backfill,set-tier}`):** Cross-OS `~/.config/stewardkit/config.toml` (`$XDG_CONFIG_HOME`/`%APPDATA%`) sets Global Mode defaults (`--require-specialist-skills`, `--tailor-missing`, `--recommended-specialist-catalog`, `--push-policy`, `--model-routing`, `--coordinator-model-routing`) and `[stewardkit.projectless]` (`state_mode`, `exclude_paths`); `backfill` surgically backfills missing `[stewardkit.git].push_policy`, `[stewardkit.bar]` audit controls (incl. verifier/release), `[stewardkit.specialists]` (incl. `model_routing`/`coordinator_model_routing`), and profile-aware `[stewardkit.simplify]` defaults; `set-tier` (`--harness <id> (--tier <t> | --domain <d>) (--model <m>... | --remove) [--dry-run] [--json]`) deterministically updates personal multi-vendor `[stewardkit.specialists.tier_map.<harness>]` failover lists atomically. Precedence `profile -> user -> shared -> local`: `project` uses user config only for the 11 allowlisted keys; `global` applies all 39 user-level keys with 0 repo files; `exclude_paths` (no `.stewardkit.toml`) enters `excluded`.
- **`.stewardkit.local.toml` (gitignored via `--update-gitignore`, in default `blocked_staged_globs`):** **11 allowlisted keys only**: `orchestration_mode`, `recommended_specialist_catalog`, `git.push_policy`, `docs.{timezone,clock_format}`, `hygiene.{min_free_disk_gb,disk_check_path,allow_overnight_loops}`, and `specialists.{model_routing,coordinator_model_routing,tier_map}`; all other `git.*` keys, locked `specialists.*` keys (`tailor_missing`, `storage`, `repo_dir`, `min_match_score`, `ttl_days`, `installed_stale_days`), and shared/user-only tables (`bar`, `tests`, `simplify`, `projectless`) raise `ConfigError`.
- **`git.blocked_staged_globs` negations:** ordered gitignore-style `!` allowlists (last match wins; `"!.env.example"` follows `".env.*"` by default).

### Mode A — New Project

1. **Interview concisely** (1 question at a time if ambiguous): goal, safety invariants, non-goals, profile, **solo/small vs. active team** (`--team --update-gitattributes`, or `--docs-findings docs/findings` for per-branch logs cleaned up post-merge), harnesses, delivery mode, test layout (ask `bar.real_cases_only` only for real-data domains).
2. **Run `stewardkit init ... --scaffold-docs --update-gitignore`** (add `--team --update-gitattributes` for multi-person teams), tune any non-CLI keys (e.g., `tests.ignore_globs`), inspect `stewardkit config`, and run `stewardkit sync`.
3. **Draft starter docs** (via Technical Writer when delegating): `docs.intent` tagged `(Owner)`, `docs.how_it_works` tagged `(Owner, intent N.M)` / `(Default)`, plus `docs.tests` (only if parity enabled) and `docs.findings` / `<nits_dir>/README.md` (unless `light` or disabled).
4. **Optional guided model-routing & `coordinator` setup:** Ask if the owner wants personal per-harness model tier mappings configured (`specialists.tier_map` in `~/.config/stewardkit/config.toml`, never written to shared `.stewardkit.toml`): ask active harness(es), available vendors/models, and reasoning budget, preview proposed tier (`lightweight`/`standard`/`flagship`/`frontier`) and optional `.domains` assignments, run `stewardkit user-config init` if absent, and persist deterministically via **`stewardkit user-config set-tier --harness <id> (--tier <t> | --domain <d>) --model <m>...`** (never hand-edit `config.toml`). Note that `coordinator` is a first-class tailored lead skill when delegating (`profile != "light"`), and can be tailored up front via `stewardkit skills tailor-brief --domain coordinator` (`storage = "repo"` or `"cache"`).
5. **Verify** via `## Verification`. On-demand hand-tailored specialists are active by default (`tailor_missing = "auto"`); suggest `recommended_specialist_catalog` only if configured or `tailor_missing = "off"`.

### Mode B — Existing Project

Never overwrite existing docs unapproved; never leave blank placeholder stubs.

1. **Discover (`how` / `why`, read-only, single call first):** Run **`stewardkit init --detect --json`** first to inspect git context (default branch, commits, authors, `CODEOWNERS`, workflows, `.gitattributes`), existing rule files (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, Copilot, Junie) and managed markers, `README.md`/existing docs, `.gitignore`, installed harnesses & specialist count, universal 27-language test roots/languages, and `detected_companion_formats` (UI, game engine, shader, mobile/desktop layout, notebook, bundler, and container/serverless formats)—yielding `recommended_flags` and `recommended_command` with zero repo writes. *(Fallback if CLI unavailable: manually inspect `README.md`, existing rule files, `.gitignore`, `git log`, and tests.)* Trace **`how`** the system executes end-to-end (entry points, data flow, invariants) and **`why`** key constraints/non-goals exist from real code, docs, and history before drafting starter docs; confirm **solo/small vs. active team** (`--team --update-gitattributes`, or `--docs-findings docs/findings` for per-branch logs cleaned up post-merge).
2. **Run `stewardkit init` first** using the confirmed `recommended_flags` (e.g., `--update-gitignore`, `--team --update-gitattributes` for active teams, `--antigravity-file GEMINI.md` if `GEMINI.md` exists, `--default-branch`, `--test-roots`; keep parity off for unsupported test languages).
3. **Tune & sync:** adjust `tests.ignore_globs`/`bar.*` (align `bar.exempt_review_files` if editing `docs.nits_dir`/`docs.findings`), run `stewardkit config` + `sync`, and confirm `git diff` kept unmanaged rules byte-identical. Optionally offer the guided **`tier_map`** interview (persisting to `~/.config/stewardkit/config.toml` via `stewardkit user-config set-tier`, never `.stewardkit.toml`) and `coordinator` specialist setup (`stewardkit skills tailor-brief --domain coordinator`).
4. **Pre-populate drafts:** `docs.intent` (`(Owner)` vs `(Inferred — confirm)`), `docs.how_it_works`, categorized `docs.tests` via `check-tests` (if parity on), and `docs.findings`/`<nits_dir>/README.md` (if enabled).
5. **Confirm inferred intent** with the owner before locking `docs.intent`.
6. **Suggest optional Baseline Sweep:** after checks pass and inferred intent is confirmed, ask whether to run an initial **Baseline Sweep** (`steward-sweep`, runnable anytime later too) on a separate branch (e.g., `chore/baseline-sweep`)—noting higher token/time cost than diff-scoped sweeps and offering subsystem scoping or deferral.

## Pitfalls

- **`init --force` after manual edits:** overwrites custom settings; edit `.stewardkit.toml` + `stewardkit sync` instead.
- **Locked keys, vendor lock-in, or git-tracked `.stewardkit.local.toml`:** fails `doctor` (`local_config`/`git_hygiene`); all `git.*` keys except `git.push_policy`, locked `specialists.*` keys (`tailor_missing`, `storage`, `repo_dir`, `min_match_score`, `ttl_days`, `installed_stale_days`), and `[stewardkit.bar]`/`[stewardkit.tests]`/`[stewardkit.simplify]` are locked out of `.stewardkit.local.toml`, and concrete model strings (`specialists.tier_map`) MUST NEVER be committed to shared `.stewardkit.toml` (`ConfigError`); ignore `.stewardkit.local.toml` via `--update-gitignore`.
- **Parity on unsupported languages:** keep `bar.require_tests_doc_parity = false` unless supported by `check-tests`.
- **Confusing `init` vs. `install-global` or copying third-party skills into repos:** third-party workflow/specialist skills stay global (`skills_mode = "global"`); only opt-in `skills validate`-verified team specialists live in `repo_dir` under `storage = "repo"`.
- **Onboarding on `git.default_branch` or leaving stubs:** branch first on existing repos; backfill from real code/history.

## Verification

```bash
stewardkit config
stewardkit sync --check
stewardkit check-tests   # when bar.require_tests_doc_parity = true
stewardkit doctor        # Check #5 (specialists) PASSES with 0 installed skills when tailor_missing != "off"
```

- **`doctor` Check #5 (`specialists`) & `config_backfill`:** Check #5 PASSES with `0` user-installed skills whenever `tailor_missing != "off"`, reports installed/repo/cache/stale/invalid counts, warns when installed global skills exceed `installed_stale_days`, and fails only under `tailor_missing = "off"` + `require_specialist_skills = true` with zero installed/repo specialists (pass `--allow-missing-specialists` in headless CI if needed). `doctor` also emits an advisory `config_backfill` `WARN` when `.stewardkit.toml` or user config is missing `[stewardkit.bar]` audit controls, `[stewardkit.specialists]`, and/or `[stewardkit.simplify]` defaults, when user config is missing `[stewardkit.git].push_policy`, or when either still pins the legacy `recommended_specialist_catalog` default (resolve via `stewardkit sync --backfill-config` / `stewardkit user-config backfill`).

Confirm: (1) `git diff` keeps unmanaged rules outside markers byte-identical; (2) `.stewardkit.local.toml` is gitignored and untracked; (3) all `(Inferred — confirm)` intent items are surfaced to the owner; (4) existing-repo onboarding is on a feature branch ready for `steward-sweep`.
