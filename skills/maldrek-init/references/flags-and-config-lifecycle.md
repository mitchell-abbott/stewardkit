# `maldrek init` Flags, TOML Schemas, & Config Lifecycle

Deep reference for [`skills/maldrek-init/SKILL.md`](../SKILL.md). Read when choosing `maldrek init` flags, inspecting minimal-vs-`--full` TOML rules, managing `user-config` / backfill / uninstall, or troubleshooting `doctor` checks.

## `maldrek init` Flag Catalog

- **Discovery (read-only):** `--detect` (Mode B discovery; mutually exclusive with mutating flags including `--no-security-audit`, `--no-performance-audit`, `--no-verifier-audit`, `--no-release-audit`, `--no-architect-handoff`, and `--no-hooks`; accepts `--home`).
- **Profile & orchestration:** `--profile <light|standard|strict>`, `--team`, `--orchestration-mode <auto|subagents|single-agent>`, `--require-specialist-skills` / `--no-require-specialist-skills`.
- **Delivery & git:** `--delivery-mode <pull-request|direct-merge>`, `--default-branch <name>`, `--merge-strategy <squash|no-ff|ff-only>` (default `squash`), `--push-policy <on-delivery|every-commit>`.
- **Bar & audits:** `--require-tests-doc-parity` / `--no-require-tests-doc-parity`, `--real-cases-only`, `--no-security-audit`, `--no-performance-audit`, `--no-verifier-audit`, `--no-release-audit`, `--no-architect-handoff` (writes `[maldrek.specialists].architect_handoff = "off"`).
- **Hooks & harnesses:** `--no-hooks` (skip default native Git hooks and repo-level harness lifecycle hooks; `init` installs them by default while preserving custom Git hooks with a warning, validating existing harness hook configs/scripts fail-closed under `--dry-run`, and reporting `hook_actions` and `warnings` in JSON), `--harnesses`, `--junie-legacy-guidelines`, `--copilot-apply-to`.
- **Hygiene & time:** `--min-free-disk-gb` (default `5.0`, CI-safe; raise to `20–50 GB` in `.maldrek.local.toml`, or omit in `.maldrek.toml` to inherit user config; `0` disables), `--disk-check-path` (`""` = repo root), `--timezone` (`local` or IANA), `--clock-format` (`12h`|`24h`).
- **Docs, tests, & scaffolding:** `--docs-intent`, `--docs-how-it-works`, `--docs-tests`, `--docs-findings`, `--nits-dir`, `--test-roots`, `--scaffold-docs`, `--scaffold-ci`, `--update-gitignore`, `--update-gitattributes`.
- **Output & safety:** `--full`, `--force`, `--dry-run`, `--json`.

## Minimal vs. `--full` TOML, JSON Schemas, & Auto-Migration

- **Fail-closed on existing config:** an existing `.maldrek.toml` blocks `init` unless `--force` is passed (edit + `maldrek sync` instead; under `hygiene.config_anti_tamper = "enforce"`, re-running `init` on an existing `.maldrek.toml` is owner-terminal-only).
- **JSON Schema headers:** `init` emits line-1 `#:schema https://maldrek.dev/schemas/v3/maldrek.schema.json`. Versioned Draft 2020-12 schemas live at `maldrek.dev/schemas/v3/{maldrek,maldrek-local,user-config}.schema.json` (plus unversioned latest aliases); `.maldrek.local.toml` uses `maldrek-local.schema.json` and `~/.config/maldrek/config.toml` uses `user-config.schema.json`.
- **Minimal TOML dump:** always emits `bar.{security,performance,verifier,release,docs_clarity}_audit_{mode,paths}`, `specialists.architect_handoff`, and `[maldrek.simplify]` (with profile-aware `verifier_audit_mode`, `release_audit_mode`, `docs_clarity_audit_mode`, `architect_handoff`, `auto_sweep`, and `dedup_prescreen`). Omits the **25** minimal-dump profile-governed keys matching `config.ProfileDefaults[profile]` (7 core + `bar.protected_files_mode` + `hygiene.config_anti_tamper` + 11 workflow + 5 specialists; `workflow.context_window_tokens = 0` also omitted when `0`) plus default `git.push_policy` (`"on-delivery"`), empty `bar.blocked_new_globs`, `specialists.model_routing` (`"recommended"`), and `specialists.coordinator_model_routing` (`"advisory"`).
- **`--full` dump:** materializes all 25 omitted profile keys plus `git.push_policy`, `bar.blocked_new_globs`, `specialists.model_routing`, and `specialists.coordinator_model_routing`. Personal/local `specialists.tier_map` and `hygiene.allow_agent_allow_once` are never emitted in `.maldrek.toml` (rejected as configuration errors if added there).
- **Retired keys & upgrade migration:** retired config keys load silently with zero warnings; personal/local configs auto-migrate on upgrade (`install-global`, `install.sh`/`install.ps1`, first-run self-heal), and tracked `.maldrek.toml` migrates during plain `maldrek sync` (which cleans retired keys and adds `#:schema` to `.maldrek.toml` and `.maldrek.local.toml`).

## Team Layout, Directory Docs, Inspect, & Uninstall

- **`--team` & `--update-gitattributes`:** `--team` sets directory docs (`docs/decisions`, `docs/architecture`, `docs/tests`), `docs.findings = ""`, and `pull-request` delivery. `--update-gitattributes` appends `<nits_dir>/*.md merge=union` (skipped when `nits_dir = ""`).
- **Directory docs:** `docs.*` accept files or directories (`docs/tests` scans `.md` recursively, skipping `README.md` and symlinks; dir-mode `docs.findings` scaffolds a per-branch `<branch-slug>.md` README; `docs.findings = ""` omits it from default `bar.exempt_review_files`).
- **`--scaffold-docs`:** creates `docs.intent` + `docs.how_it_works`; adds non-empty `docs.findings` + `<nits_dir>/README.md` when `workflow.findings_hygiene_mode != "off"` (`"off"` default in `light`, `"advisory"` in `standard`, `"enforce"` in `strict`); creates `docs.tests` only when `bar.require_tests_doc_parity = true`; directory paths scaffold `<dir>/README.md`.
- **`git.blocked_staged_globs` negations:** ordered gitignore-style `!` allowlists (last match wins; `"!.env.example"` follows `".env.*"` by default).
- **Inspect & uninstall:**
  - `maldrek config [--home <dir>] [--json]` prints `mode` (`project`/`global`/`excluded`), git context, `user_config`, `projectless` (`external_state_dir` if `global`+`external`), timezone, overrides, `warnings`, and provenance.
  - `maldrek uninstall-repo [--remove-config] [--dry-run] [--json]` strips managed blocks preserving user rules/EOLs/modes (non-`--dry-run` `--remove-config` is governed by repo-locked `hygiene.config_anti_tamper`: owner-terminal-only before `allow-once` in `strict`, passing `advisory` in `standard`, `off` in `light`).

## Audit Controls, Specialists, Simplify, Backfill, & `user-config`

### Default Values

- **`[maldrek.bar]` audit & protected-file controls:** `security_audit_mode = "auto"`, `security_audit_paths = []`, `performance_audit_mode = "auto"`, `performance_audit_paths = []`; profile-aware `verifier_audit_mode`, `release_audit_mode`, `docs_clarity_audit_mode` (`"auto"` in `standard`/`strict`, `"off"` in `light`) with `*_audit_paths = []`; `protected_files_mode` (`"off"` in `light`, `"advisory"` in `standard`, `"enforce"` in `strict`). `--no-*-audit` serializes `"off"`. The 5 audit modes + `protected_files_mode` are locally overridable; `*_audit_paths` stay repo-locked.
- **`[maldrek.specialists]` shared defaults:** `tailor_missing = "auto"` (`"auto" | "prompt" | "off"`), `storage = "cache"` (`"cache" | "repo"`), `repo_dir = ".maldrek/specialists"`, `min_match_score = 5.0`, `ttl_days = 30`, `installed_stale_days = 90`, `architect_handoff` (`"off"` in `light`, `"auto"` in `standard`/`strict`), `model_routing = "recommended"` (`"recommended" | "inherit"`), `coordinator_model_routing = "advisory"` (`"advisory" | "auto" | "off"`).
- **`[maldrek.simplify]` defaults:** profile-aware `auto_sweep` and `dedup_prescreen` (`false` in `light`, `true` in `standard`/`strict`), `min_lines = 8`, `test_min_lines = 15`, `min_tokens = 50`, `ignore_globs = []`.

### Backfill & Specialist Metadata Refresh

- **`maldrek sync --backfill-config`:** idempotent, comment-preserving backfill of missing `[maldrek.bar]` audit controls (incl. verifier/release/docs-clarity), `[maldrek.hygiene]` (`auto_clean_on_delivery`, `receipt_ttl_days`, `update_check`, `update_check_ttl_hours`), `[maldrek.specialists]` shared defaults, and `[maldrek.simplify]` — intentionally omitting `git.push_policy`, `specialists.model_routing`, and `specialists.coordinator_model_routing` so personal user config is not shadowed (composes with `--backfill-harnesses`).
- **`maldrek user-config backfill`:** surgically backfills missing user-level defaults (`[maldrek.hygiene]` `auto_clean_on_delivery`, `receipt_ttl_days`, `update_check`, `update_check_ttl_hours`, `git.push_policy`, and non-profile-varying defaults).
- **`maldrek skills sync-metadata`:** backfills missing `recommended_model_tier`/`recommended_effort`, safely auto-bumps valid below-floor tier/effort fields up to the domain minimum floor, and refreshes metadata while preserving `generated_at` and Markdown bodies verbatim.

### User-Level Config & 3-Tier Precedence

- **Path & commands:** `~/.config/maldrek/config.toml` (`$XDG_CONFIG_HOME` / Windows `%APPDATA%`), managed via `maldrek user-config {init,path,show,backfill,set-tier}`. Sets Global Mode defaults (`--require-specialist-skills`, `--tailor-missing`, `--architect-handoff <auto|always|off>`, `--push-policy`, `--model-routing`, `--coordinator-model-routing`) and `[maldrek.projectless]` (`state_mode`, `exclude_paths`). `set-tier` (`--harness <id> (--tier <t> | --domain <d>) (--model <m>... | --remove) [--dry-run] [--json]`) deterministically updates personal multi-vendor `[maldrek.specialists.tier_map.<harness>]` failover lists.
- **Anti-tamper (`hygiene.config_anti_tamper`, repo-locked):** non-`--dry-run` `user-config {init,backfill,set-tier}`, `workflow reset`, `uninstall-repo --remove-config`, `init` when `.maldrek.toml` already exists, `hooks uninstall`, `install-global --uninstall`, and raw writes to `.maldrek.toml`/`.maldrek.local.toml`/`config.toml` are governed by `hygiene.config_anti_tamper` (`enforce` = owner-terminal-only before `allow-once` in `strict`; passing non-halting `advisory` warning in `standard`; `off` in `light`). First-time `init`, additive `sync --backfill-config`, and read-only `--detect`/`--dry-run`/`--check`/`show`/`path` stay agent-allowed.
- **Precedence (`profile -> user -> shared -> local`, zero 4th config tier):** Project Mode applies user config only for the exact **50-key** allowlist; Global Mode applies all **61** user-level keys (**83** total schema keys, **79** shared) with zero repo files; `exclude_paths` (without `.maldrek.toml`) enters `excluded`.

## `maldrek doctor` Diagnostics (`specialists` & `config_backfill`)

- **Check #5 (`specialists`):** PASSES with `0` user-installed skills whenever `tailor_missing != "off"`, reports installed/repo/cache/stale/invalid counts, warns when installed global skills exceed `installed_stale_days`, and fails only under `tailor_missing = "off"` + `require_specialist_skills = true` with zero installed/repo specialists (pass `--allow-missing-specialists` in headless CI if needed).
- **`config_backfill` advisory `WARN`:** emitted when `.maldrek.toml` or user config is missing `[maldrek.bar]` audit controls, `[maldrek.hygiene]` (`auto_clean_on_delivery`, `receipt_ttl_days`, `update_check`, `update_check_ttl_hours`), `[maldrek.specialists]`, and/or `[maldrek.simplify]` defaults, or when user config is missing `[maldrek.git].push_policy`. Resolve via `maldrek sync --backfill-config` or `maldrek user-config backfill`.
