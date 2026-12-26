# Configuration & CLI Reference

Complete reference for `stewardkit` configuration files (`.stewardkit.toml`, `.stewardkit.local.toml`, and user-level `config.toml`), 4-layer precedence across Project, Global, and Excluded modes, opt-in gates, and all CLI subcommands (including built-in Cobra shell completions).

For a quick introduction and install guide, see [README.md](../README.md). For implementation internals, see [docs/how-it-works.md](how-it-works.md).

## Contents

- [1. Configuration Architecture & 4-Layer Precedence](#1-configuration-architecture--4-layer-precedence)
- [2. Shared Repo Config (`.stewardkit.toml`)](#2-shared-repo-config-stewardkittoml)
- [3. Local Repo Overrides (`.stewardkit.local.toml`)](#3-local-repo-overrides-stewardkitlocaltoml)
- [4. User-Level Config & Automatic Global Mode](#4-user-level-config--automatic-global-mode)
- [5. Opt-In Gates Deep Dive](#5-opt-in-gates-deep-dive)
- [6. Complete CLI Reference](#6-complete-cli-reference)

---

## 1. Configuration Architecture & 4-Layer Precedence

`stewardkit` resolves effective configuration through a deterministic 4-layer precedence chain (`profile -> user -> shared -> local`), inspecting each key's origin (`"default"`, `"profile"`, `"user"`, `"shared"`, or `"local"`) via `stewardkit config`:

```text
Layer 1: Profile & Schema Defaults        (config.ProfileDefaults[profile] + schema defaults)
    │
    ▼
Layer 2: User-Level Config                (~/.config/stewardkit/config.toml)
    │    • Project Mode: fills ONLY omitted keys from the 12-key personal/machine allowlist
    │    • Global Mode:  applies all 41 user-level keys (profile, git, hygiene, bar audit controls [10 Global Mode keys], docs, specialists [8 Global Mode/personal keys incl. architect_handoff & tier_map], simplify [6 Global Mode keys], projectless)
    ▼
Layer 3: Shared Repo Config               (.stewardkit.toml — committed, Project Mode only)
    │    • Team/CI source of truth; wins over Layer 1 and Layer 2 (62 shared keys; rejects personal/local-only specialists.tier_map and hygiene.allow_agent_allow_once)
    ▼
Layer 4: Local Repo Override              (.stewardkit.local.toml — gitignored, 12-key allowlist)
         • Highest precedence for personal/machine preferences only; never weakens team gates
```

### Operating Mode Matrix

| Mode (`stewardkit config`) | When It Activates | Active Layers | Repo Footprint | `external_state_dir` | `stewardkit doctor` Behavior |
| --- | --- | --- | --- | --- | --- |
| **`project`** | `.stewardkit.toml` exists in the repo root (always wins, even if the repo sits under `projectless.exclude_paths`) | Layer 1 -> Layer 2 (12 keys) -> Layer 3 -> Layer 4 (12 keys) | Committed `.stewardkit.toml` + managed harness shims | `null` | Runs all 13 base diagnostics (including `repo_sync`, `canonical_rules`, `git_hygiene`, `tests_parity` when enabled, `nits_hygiene` when `docs.nits_dir` is enabled, and `findings_hygiene`, plus conditional `schema_version`, `config_backfill`, and `non_convergence`) |
| **`global`** | Existing directory with no `.stewardkit.toml` and not matched by `projectless.exclude_paths` | Layer 1 -> Layer 2 (full 41 keys + inferred git default branch) -> Layer 4 (12 keys, if present) | **Zero** — never creates kit files in the repo | Computed when `state_mode = "external"`, else `null` | Skips `repo_sync`, `canonical_rules`, `tests_parity`, & `nits_hygiene`; checks `findings_hygiene` in `external` mode and passes `git_hygiene` on non-git scratch folders |
| **`excluded`** | No `.stewardkit.toml` and resolved path matches `projectless.exclude_paths` | Layer 1 -> Layer 2 -> Layer 4 (workflow automation silenced) | **Zero** | `null` | Skips `specialists`, `repo_sync`, `canonical_rules`, `git_hygiene`, `tests_parity`, `nits_hygiene`, & `findings_hygiene` |

> **Inspect effective values anytime:** Run `stewardkit config` (or `stewardkit config --json`) from anywhere inside a repo to see the active `mode`, `git_repo`, `inferred_default_branch`, `resolved_timezone`, `user_overrides`, `local_overrides`, `sync_drift` (`--json`), `warnings`, effective values, and per-key provenance.

---

## 2. Shared Repo Config (`.stewardkit.toml`)

`.stewardkit.toml` is the committed source of truth for team and CI workflow policy. All settings live under `[stewardkit]` and its seven sub-tables (`git`, `hygiene`, `bar`, `docs`, `tests`, `specialists`, `simplify`).

### Workflow Profiles, Minimal vs. `--full` Generation, & Usage Trade-offs

`config.ProfileDefaults[profile]` governs **14 profile defaults** (8 core keys plus `hygiene.allow_agent_allow_once`, `bar.verifier_audit_mode`, `bar.release_audit_mode`, `specialists.architect_handoff`, `simplify.auto_sweep`, and `simplify.dedup_prescreen`). By default, `stewardkit init` writes a **minimal** `.stewardkit.toml` (`config.DumpConfig(cfg, false)`) that always emits `bar.{security,performance,verifier,release}_audit_{mode,paths}`, `specialists.architect_handoff`, and `[stewardkit.simplify]` explicitly with the profile's `verifier_audit_mode`, `release_audit_mode`, `architect_handoff`, `auto_sweep`, and `dedup_prescreen` defaults, while omitting any of the 8 core profile-governed keys matching `config.ProfileDefaults[profile]` plus default `git.push_policy` (`"on-delivery"`), `bar.security_audit` (`true`), `bar.performance_audit` (`true`), empty `bar.blocked_new_globs` / `bar.ratchet_no_growth_globs`, `specialists.model_routing` (`"recommended"`), and `specialists.coordinator_model_routing` (`"advisory"`). If `specialists.architect_handoff`, `simplify.auto_sweep`, `simplify.dedup_prescreen`, `bar.verifier_audit_mode`, or `bar.release_audit_mode` is omitted from a manually edited `.stewardkit.toml`, it still inherits from `profile` with provenance `"profile"`:

| Setting | `light` | `standard` (default) | `strict` |
| --- | --- | --- | --- |
| `orchestration_mode` | `"auto"` | `"auto"` | `"subagents"` |
| `require_specialist_skills` | `false` | `false` | `true` |
| `git.delivery_mode` | `"direct-merge"` | `"pull-request"` | `"pull-request"` |
| `git.push_policy` | `"on-delivery"` | `"on-delivery"` | `"on-delivery"` |
| `bar.require_tests_doc_parity` | `false` | `false` | `true` |
| `bar.no_test_figures_in_docs` | `false` | `true` | `true` |
| `bar.real_cases_only` | `false` | `false` | `false` |
| `bar.verifier_audit_mode` | `"off"` | `"auto"` | `"auto"` |
| `bar.release_audit_mode` | `"off"` | `"auto"` | `"auto"` |
| `hygiene.max_followups_before_checkin` | `0` | `2` | `2` |
| `hygiene.allow_overnight_loops` | `false` | `false` | `false` |
| `hygiene.allow_agent_allow_once` | `true` | `false` | `false` |
| `specialists.architect_handoff` | `"off"` | `"auto"` | `"auto"` |
| `simplify.auto_sweep` | `false` | `true` | `true` |
| `simplify.dedup_prescreen` | `false` | `true` | `true` |
| **Relative usage & latency** | Lowest (single-pass) | Moderate (frozen sweep) | Highest (subagents + strict parity) |

Because omitted profile-governed keys inherit dynamically, changing `profile = "standard"` to `profile = "strict"` (or `"light"`) automatically switches all omitted profile defaults on the next command. Any key you write explicitly in `.stewardkit.toml` stays pinned even if you switch `profile` later. `git.push_policy` defaults to `"on-delivery"` across all three profiles (omitted in minimal output unless set to `"every-commit"` or `--full`), and `specialists.model_routing` (`"recommended"`) / `specialists.coordinator_model_routing` (`"advisory"`) likewise omit in minimal output when at default so shared configs never shadow personal user preferences. Pass `--full` to `stewardkit init` if you prefer to materialize all 8 omitted core profile keys plus `git.push_policy`, `bar.security_audit`, `bar.performance_audit`, `bar.blocked_new_globs`, `bar.ratchet_no_growth_globs`, `specialists.model_routing`, and `specialists.coordinator_model_routing` explicitly up front (personal/local `specialists.tier_map` is never emitted in shared `.stewardkit.toml`).

> **Usage & runtime trade-offs:** `standard` and `strict` profiles trade higher token usage and wall-clock latency (typically ~2–5× a one-shot edit on non-trivial PRs due to fresh subagent contexts and multi-round frozen review sweeps) for catching real bugs before merge. To reduce usage and turnaround time, choose `profile = "light"` for prototypes or tight token budgets, or set `orchestration_mode = "single-agent"` (personally in gitignored `.stewardkit.local.toml` or `~/.config/stewardkit/config.toml`) to stay in a single context window via phased hat-switching. On-demand opt-in **Baseline Sweeps** (runnable after onboarding or anytime on owner request) consume more tokens and time than diff-scoped PR sweeps, and can be chunked by subsystem or tuned via `orchestration_mode = "single-agent"`.

### When Do I Need to Run `stewardkit sync`?

Synced managed blocks (`<!-- stewardkit:start --> ... <!-- stewardkit:end -->`) point generically to `.stewardkit.toml` keys instead of baking concrete values into Markdown files. The sole exception is GitHub Copilot's YAML `applyTo:` frontmatter in `.github/instructions/stewardkit.instructions.md`, which Copilot reads natively from frontmatter.

| Change You Made | Run `stewardkit sync`? | Why |
| --- | --- | --- |
| Changed `harnesses`, `antigravity_file`, `junie_legacy_guidelines`, or `copilot_apply_to` | **Yes** | Adds/updates managed harness files or syncs Copilot's `applyTo:` frontmatter. |
| Upgraded `stewardkit` to a newer version | **Yes** | Refreshes managed block wording if the template changed. |
| Changed `profile`, `orchestration_mode`, `require_specialist_skills`, `recommended_specialist_catalog`, `git.*`, `hygiene.*`, `bar.*`, `docs.*`, `tests.*`, `specialists.*`, or `simplify.*` | **No** | Managed blocks reference these keys generically; changes take effect immediately. |
| Edited `.stewardkit.local.toml` or `~/.config/stewardkit/config.toml` | **No** | `sync` reads shared `.stewardkit.toml` only (ignoring local and user config layers). |

In Project Mode, `stewardkit config` also runs a read-only, non-blocking drift check—reporting any drifted or missing managed instruction files in `sync_drift` (`--json`) and emitting an actionable `stewardkit sync` warning in `warnings` (always exiting `0`, skipped in Global/Excluded modes). `steward-orchestrate` and `steward-sweep` likewise check `stewardkit sync --check` during Project Mode pre-flight so stale shims are caught before delivery.

### Complete Annotated `.stewardkit.toml` Example

```toml
[stewardkit]
schema_version = 1                     # Config schema version (>= 1)
profile = "standard"                   # "light" | "standard" | "strict"
# orchestration_mode = "auto"          # Omitted in minimal output when matching profile
# require_specialist_skills = false    # Omitted in minimal output when matching profile
harnesses = "all"                      # "all" or an explicit list, e.g. ["claude", "codex"]
antigravity_file = "AGENTS.md"         # "AGENTS.md" | "GEMINI.md"
junie_legacy_guidelines = false        # Set true to also manage .junie/guidelines.md
copilot_apply_to = "**"                # Synced into Copilot scoped instructions frontmatter
skills_mode = "global"                 # Always "global" (never copies skills into repos)
recommended_specialist_catalog = ""    # Optional catalog URL ("" disables; legacy URL cleared by --backfill-config)

[stewardkit.git]
default_branch = "main"                # Protected default branch
# delivery_mode = "pull-request"       # Omitted in minimal output when matching profile
merge_strategy = "no-ff"               # "no-ff" | "squash" | "ff-only"
# push_policy = "on-delivery"          # "on-delivery" (default; push once at delivery) | "every-commit"
blocked_staged_globs = [
  ".env", ".env.*", "!.env.example", ".stewardkit.local.toml",
  "*.db", "*.sqlite", "*.sqlite3", "*.pem", "*.key",
]                                      # Ordered gitignore-style rules (`!` allowlists; last match wins)

[stewardkit.hygiene]
min_free_disk_gb = 5.0                 # Finite float >= 0 (0 disables disk check)
disk_check_path = ""                   # "" checks repo root; external paths go in local/user config
# max_followups_before_checkin = 2     # Omitted in minimal output when matching profile
# allow_overnight_loops = false        # Omitted in minimal output when matching profile

[stewardkit.bar]
# real_cases_only = false              # Omitted in minimal output when matching profile
# no_test_figures_in_docs = true       # Omitted in minimal output when matching profile
# require_tests_doc_parity = false     # Omitted in minimal output when matching profile
# security_audit = true                # Omitted in minimal output when true (serialized when false or --full)
security_audit_mode = "auto"           # "auto" | "always" | "off" (tri-state security audit policy)
security_audit_paths = []              # Contained repo-relative globs that always trigger security audit
# performance_audit = true             # Omitted in minimal output when true (serialized when false or --full)
performance_audit_mode = "auto"        # "auto" | "always" | "off" (tri-state performance audit policy)
performance_audit_paths = []           # Contained repo-relative globs that always trigger performance audit
verifier_audit_mode = "auto"           # Profile default: "off" in light, "auto" in standard/strict ("auto" | "always" | "off")
verifier_audit_paths = []              # Contained repo-relative globs that always trigger verifier pass
release_audit_mode = "auto"            # Profile default: "off" in light, "auto" in standard/strict ("auto" | "always" | "off")
release_audit_paths = []               # Contained repo-relative globs that always trigger release-manager pass
protected_files = ["docs/intent.md"]   # Defaults dynamically to [docs.intent]
exempt_review_files = ["docs/findings.md", "docs/nits"]  # Defaults to non-empty findings + nits_dir
# blocked_new_globs = []                 # Shared-only globs blocking newly created files (ordered `!` negations)
# ratchet_no_growth_globs = []           # Shared-only globs enforcing net-zero/negative line growth (ordered `!` negations)

[stewardkit.docs]
intent = "docs/intent.md"              # Single .md file or relative directory
how_it_works = "docs/how-it-works.md"  # Single .md file or relative directory
tests = "docs/tests.md"                # Single .md file or relative directory (multi-file parity)
findings = "docs/findings.md"          # File, directory, or "" to opt out (PR-only teams)
nits_dir = "docs/nits"                 # Categorized nits dir, or "" to disable
timezone = "local"                     # "local" (TZ / /etc/localtime, fallback UTC) or IANA name
clock_format = "12h"                   # "12h" | "24h"

[stewardkit.tests]
roots = ["tests"]                      # Non-empty relative paths ("." allowed for co-located tests)
check_doc_readers = true               # Flag tests across all 27 supported languages reading repo Markdown docs
ignore_globs = []                      # Globs excluded from discovery & doc-reader scans
# command = [".venv/bin/pytest", "-q"] # Opt-in argv array for `sweep-prep --run-tests` (default []; never auto-run)

[stewardkit.specialists]
tailor_missing = "auto"                # "auto" | "prompt" | "off" (on-demand hand-tailored specialists default)
storage = "cache"                      # "cache" | "repo" (Global Mode always forces "cache")
repo_dir = ".stewardkit/specialists"   # Relative subdirectory inside repo (cannot target .git)
min_match_score = 5.0                  # Finite float >= 0
ttl_days = 30                          # Integer >= 0
installed_stale_days = 90              # Integer >= 0
architect_handoff = "auto"             # "auto" | "always" | "off" (profile default: "off" in light, "auto" in standard/strict)
# model_routing = "recommended"        # "recommended" (default) | "inherit" (omitted by sync --backfill-config)
# coordinator_model_routing = "advisory"  # "advisory" (default) | "auto" | "off" (omitted by sync --backfill-config)
# NOTE: `tier_map` is strictly personal/local-only (user config.toml or .stewardkit.local.toml; rejected in .stewardkit.toml)

[stewardkit.simplify]
auto_sweep = true                      # Profile default: false in light, true in standard/strict
dedup_prescreen = true                 # Profile default: false in light, true in standard/strict
min_lines = 8                          # Integer 3..200 (minimum non-test duplicate block lines)
test_min_lines = 15                    # Integer 3..200 (minimum test duplicate block lines)
min_tokens = 50                        # Integer 10..2000 (minimum duplicate block tokens)
ignore_globs = []                      # Contained repo-relative globs excluded from dedup pre-screen
```

---

### Complete Key-by-Key Reference (All 62 Shared Keys)

*(62 shared `.stewardkit.toml` keys; `ConfigDict` exposes 64 JSON fields including personal/local-only `specialists.tier_map` and `hygiene.allow_agent_allow_once`, and 66 total schema keys including `[stewardkit.projectless]`.)*

#### `[stewardkit]` (10 keys)

| Key | Type | Default (`light` / `standard` / `strict`) | Validation Rules | Override Scope | Example |
| --- | --- | --- | --- | --- | --- |
| `schema_version` | `int` | `1` (all profiles) | Integer `>= 1` (booleans rejected). Values `> 1` enable forward-compatibility mode: known keys load normally while unknown keys/tables are ignored with advisory warnings in `config` and `doctor`. | Locked to shared (also valid in user config) | `schema_version = 1` |
| `profile` | `str` | `"standard"` (valid: `"light"`, `"standard"`, `"strict"`) | Must be one of `light`, `standard`, `strict`. Governs the 14 profile defaults when those keys are omitted. | Locked to shared (sets Global Mode preset in user config) | `profile = "strict"` |
| `orchestration_mode` | `str` | `auto` / `auto` / `subagents` | Must be `"auto"`, `"subagents"`, or `"single-agent"`. | **Local & User** | `orchestration_mode = "auto"` |
| `require_specialist_skills` | `bool` | `false` / `false` / `true` | Boolean. Every delegated task binds a matched specialist `SKILL.md` resolved via the 4-tier precedence (validated repo-stored, strong installed `>= min_match_score`, or validated cached tailored—loaded on entry and cited, without unrelated-skill stretching or silent generic fallback). When `true` and `orchestration_mode != "single-agent"`, skill-less fallbacks are banned: `tailor_missing = "auto"` tailors & validates on demand without pausing (pausing only on fail-closed `invalid_repo_skill`), `tailor_missing = "prompt"` pauses for owner approval, and `tailor_missing = "off"` pauses on unmatched domains and fails `doctor` `specialists` when zero user-installed or fresh repo specialists exist unless `--allow-missing-specialists` is passed (when `tailor_missing != "off"`, `doctor` `specialists` passes with zero user-installed skills; under `orchestration_mode = "single-agent"`, `doctor` `specialists` skips with `PASS` and `skills`/`sweep-prep` never require pauses). | Locked to shared (allowed in user config for Global Mode) | `require_specialist_skills = true` |
| `harnesses` | `str \| list[str]` | `"all"` (resolves to all supported IDs: `antigravity`, `claude`, `codex`, `copilot`, `junie`, `opencode`, `pi`, `qwen`, `deepseek`, `goose`, `hermes`, `cursor`, `windsurf`, `gemini`, `cline`, `roo`, `amp`, `kiro`, `factory`) | Accepts `"all"`, `["all"]`, or a non-empty list of valid harness IDs (case-insensitive, deduplicated; cannot mix `"all"` with explicit harness names). *(Hermes Agent reads repo `AGENTS.md` natively, and prioritizes `.hermes.md` / `HERMES.md` or `AGENTS.override.md` if present in a repository.)* | Locked to shared *(triggers `sync`)* | `harnesses = "all"` or `["claude", "codex"]` |
| `antigravity_file` | `str` | `"AGENTS.md"` (all profiles) | Must be `"AGENTS.md"` or `"GEMINI.md"`. Enforces Antigravity's `24,000`-byte cap on the target file (deduplicating with `gemini` under the cap when set to `"GEMINI.md"`). | Locked to shared *(triggers `sync`)* | `antigravity_file = "GEMINI.md"` |
| `junie_legacy_guidelines` | `bool` | `false` (all profiles) | Boolean. When `true` and `junie` is enabled, also manages `.junie/guidelines.md` alongside `AGENTS.md`. | Locked to shared *(triggers `sync`)* | `junie_legacy_guidelines = true` |
| `copilot_apply_to` | `str` | `"**"` (all profiles) | Non-empty trimmed string written into `.github/instructions/stewardkit.instructions.md` YAML frontmatter. | Locked to shared *(triggers `sync`)* | `copilot_apply_to = "src/**"` |
| `skills_mode` | `str` | `"global"` (all profiles) | Must be `"global"`; any other value raises `ConfigError` so user specialist skills are never copied into repos. | Locked to shared | `skills_mode = "global"` |
| `recommended_specialist_catalog` | `str` | `""` (all profiles) | String (trimmed). Defaults to `""` (still supported if explicitly configured; the legacy `v1.0.x` default catalog URL is cleared to `""` by `stewardkit sync --backfill-config` and `stewardkit user-config backfill`, while any other custom URL is preserved). When non-empty and `require_specialist_skills = false`, `doctor` emits an advisory `WARN` if zero specialists are installed (does not bypass `FAIL` when `require_specialist_skills = true`). | **Local & User** | `recommended_specialist_catalog = ""` |

#### `[stewardkit.git]` (5 keys — 4 locked to shared in Project Mode; `push_policy` allowlisted locally & in user config)

| Key | Type | Default (`light` / `standard` / `strict`) | Validation Rules | Override Scope | Example |
| --- | --- | --- | --- | --- | --- |
| `default_branch` | `str` | `"main"` (all profiles) | Non-empty string with no whitespace. | Locked to shared (inferred from git in Global Mode) | `default_branch = "develop"` |
| `delivery_mode` | `str` | `direct-merge` / `pull-request` / `pull-request` | Must be `"pull-request"` or `"direct-merge"`. | Locked to shared (allowed in user config for Global Mode) | `delivery_mode = "pull-request"` |
| `merge_strategy` | `str` | `"no-ff"` (all profiles) | Must be `"no-ff"`, `"squash"`, or `"ff-only"`. | Locked to shared | `merge_strategy = "squash"` |
| `push_policy` | `str` | `"on-delivery"` (all profiles) | Must be `"on-delivery"` (default: commit locally during sweeps and push once at Step 6 delivery) or `"every-commit"` (push `origin` on each checkpoint/fix commit when a remote exists). Omitted in minimal `.stewardkit.toml` output when `"on-delivery"` (serialized when `"every-commit"` or `--full`), and intentionally left omitted in shared `.stewardkit.toml` by `stewardkit sync --backfill-config` so personal `~/.config/stewardkit/config.toml` preferences are not shadowed under `profile -> user -> shared -> local` precedence. | **Local & User** (allowed in shared `.stewardkit.toml`, user `~/.config/stewardkit/config.toml` in both Project & Global Mode, and `.stewardkit.local.toml`; all other `git.*` keys stay locked) | `push_policy = "on-delivery"` |
| `blocked_staged_globs` | `list[str]` | `[".env", ".env.*", "!.env.example", ".stewardkit.local.toml", "*.db", "*.sqlite", "*.sqlite3", "*.pem", "*.key"]` | List of non-empty strings (may be empty `[]`); empty or anchor/dot-only patterns (`"!"`, `"!/"`, `"./"`, `"/"`, `"."`) raise `ConfigError`. Checked by `doctor` against staged `ACMR` files (allowing `git rm`). Supports segment-aware gitignore-style `!` negation allowlist entries evaluated in order (last matching rule wins, preserving duplicate order for re-blocking): `*`/`?`/`[...]` match within a single path segment (never crossing `/`), `**` matches across directory segments (`a/**` matches nested files inside `a/`), leading `/` or `./` anchors to the repo root, unanchored patterns without `/` match the filename (basename) at any depth, and trailing `/` matches files inside matching directories. | Locked to shared (allowed in user config for Global Mode) | `blocked_staged_globs = [".env", ".env.*", "!.env.example", "*.pem"]` |

#### `[stewardkit.hygiene]` (4 shared keys + 1 personal/local-only key)

| Key | Type | Default (`light` / `standard` / `strict`) | Validation Rules | Override Scope | Example |
| --- | --- | --- | --- | --- | --- |
| `min_free_disk_gb` | `float` | `5.0` (all profiles — CI-safe default) | Finite number `>= 0` (booleans, negative values, `NaN`, and `Inf` rejected). `0` disables the check. Kept at `5.0` in shared config so hosted CI runners with limited free disk never fail `doctor`; raise personally (e.g., `20–50 GB`) in `.stewardkit.local.toml` (overrides an explicit shared value), or omit `min_free_disk_gb` from `.stewardkit.toml` so workstations inherit user `config.toml` while CI falls back to `5.0`. | **Local & User** | `min_free_disk_gb = 50.0` *(in local/user config)* |
| `disk_check_path` | `str` | `""` (all profiles — checks repo root) | String (trimmed). Shared `.stewardkit.toml` allows contained repo-relative paths only; external host paths (`/`, `~`, Windows drives, or escapes) in shared config emit a `WARN` in `doctor` without probing—set external host paths in `.stewardkit.local.toml` or user `config.toml`. | **Local & User** | `disk_check_path = "/tmp"` *(in local/user config)* |
| `max_followups_before_checkin` | `int` | `0` / `2` / `2` | Integer `>= 0` (booleans rejected). `0` disables the follow-up check-in cap. | Locked to shared (allowed in user config for Global Mode) | `max_followups_before_checkin = 2` |
| `allow_overnight_loops` | `bool` | `false` / `false` / `false` | Boolean. When `false`, agents stop at a clean checkpoint rather than running unattended overnight. | **Local & User** | `allow_overnight_loops = false` |
| `allow_agent_allow_once` | `bool` | `true` / `false` / `false` | Strict boolean. Controls whether agents may invoke `stewardkit hooks allow-once` inside `PreToolUse` shell calls (`false` restricts `allow-once` to the owner's terminal via `agent_allow_once_blocked`). Strictly personal/local-only: rejected in shared `.stewardkit.toml` (`ConfigError`) to prevent team-wide guardrail bypasses. | **Personal / Local ONLY** (`.stewardkit.local.toml` or user `config.toml`; rejected in `.stewardkit.toml`) | `allow_agent_allow_once = true` *(in local/user config)* |

#### `[stewardkit.bar]` (17 keys — locked to shared in Project Mode)

| Key | Type | Default (`light` / `standard` / `strict`) | Validation Rules | Override Scope | Example |
| --- | --- | --- | --- | --- | --- |
| `real_cases_only` | `bool` | `false` / `false` / `false` | Boolean. Opt-in real-instance evidence gate for domain edge cases (never cuts safety/intent guards). | Locked to shared | `real_cases_only = true` |
| `no_test_figures_in_docs` | `bool` | `false` / `true` / `true` | Boolean. Keeps concrete test inputs, expected figures, and assertion outputs exclusively in unit tests. | Locked to shared | `no_test_figures_in_docs = true` |
| `require_tests_doc_parity` | `bool` | `false` / `false` / `true` | Boolean. Enables 1:1 `docs.tests` parity enforcement in rules, `--scaffold-docs`, and `doctor` (direct `stewardkit check-tests` always runs regardless). | Locked to shared | `require_tests_doc_parity = true` |
| `security_audit` | `bool` | `true` / `true` / `true` | Strict boolean (non-bools raise `ConfigError`). Omitted in minimal `config.DumpConfig` output when `true` (emitted when `false` or `--full`). Setting `false` (or `init --no-security-audit`) harmonizes omitted/`"auto"` `security_audit_mode` to `"off"` (raises `ConfigError` if combined with `security_audit_mode = "always"`), skipping `security_audit_required` surface triggers and `security-audit` routing in `sweep-prep` (diff & `--baseline`) and `skills match --from-diff`, while `secret_scan` remains active across `check-bar`, `sweep-prep`, and native `pre-commit`/`pre-push` Git hooks (unless `--no-prescreens` is passed to `check-bar` or `sweep-prep`; native Git hooks expose no CLI `--no-prescreens` bypass). | Locked to shared (allowed in user config for Global Mode only; never weakens Project Mode) | `security_audit = false` |
| `security_audit_mode` | `str` | `"auto"` (all profiles) | Strict tri-state enum: `"auto"` (trigger on detected security surfaces, deleted-line `removed_safety_guard` hits, or `security_audit_paths` matches), `"always"` (require security audit on every non-empty diff; raises `ConfigError` if combined with `security_audit = false`), or `"off"` (disable security-surface triggers while keeping `secret_scan` active; overridable per run via `sweep-prep --force-security-audit`). Surgically backfilled by `stewardkit sync --backfill-config` and `stewardkit user-config backfill` (preserving legacy `security_audit = false` as `"off"`). | Locked to shared (allowed in user config for Global Mode only; never weakens Project Mode) | `security_audit_mode = "always"` |
| `security_audit_paths` | `list[str]` | `[]` (all profiles) | List of trimmed, non-empty, NUL-free, contained repo-relative glob patterns (rejects absolute/anchored/UNC/Windows-drive paths, `..` traversal, and invalid glob syntax with `ConfigError`). Any non-exempt changed file matching a configured glob triggers `security_audit_required = true` (`category = "configured_audit_path"`). Surgically backfilled via `sync --backfill-config` and `user-config backfill`. | Locked to shared (allowed in user config for Global Mode only; never weakens Project Mode) | `security_audit_paths = ["internal/auth/**", "cmd/server.go"]` |
| `performance_audit` | `bool` | `true` / `true` / `true` | Strict boolean (non-bools raise `ConfigError`). Omitted in minimal `config.DumpConfig` output when `true` (emitted when `false` or `--full`). Setting `false` (or `init --no-performance-audit`) harmonizes omitted/`"auto"` `performance_audit_mode` to `"off"` (raises `ConfigError` if combined with `performance_audit_mode = "always"`), skipping `perf_prescreen` (`PASS` skipped across `check-bar` and `sweep-prep`; native `pre-commit`/`pre-push` Git hooks always skip advisory `WARN`-only pre-screens), `skills.DetectPerformanceSurfaces`, and `performance-audit` routing cleanly. | Locked to shared (allowed in user config for Global Mode only; never weakens Project Mode) | `performance_audit = false` |
| `performance_audit_mode` | `str` | `"auto"` (all profiles) | Strict tri-state enum: `"auto"` (trigger on detected performance surfaces, `perf_prescreen` advisory `WARN` escalation, or `performance_audit_paths` matches), `"always"` (require performance audit on every non-empty diff; raises `ConfigError` if combined with `performance_audit = false`), or `"off"` (disable performance triggers and `perf_prescreen`; overridable per run via `sweep-prep --force-performance-audit`). Surgically backfilled by `stewardkit sync --backfill-config` and `stewardkit user-config backfill` (preserving legacy `performance_audit = false` as `"off"`). | Locked to shared (allowed in user config for Global Mode only; never weakens Project Mode) | `performance_audit_mode = "always"` |
| `performance_audit_paths` | `list[str]` | `[]` (all profiles) | List of trimmed, non-empty, NUL-free, contained repo-relative glob patterns (same validation as `security_audit_paths`). Any non-exempt changed file matching a configured glob triggers `performance_audit_required = true` (`category = "configured_audit_path"`). Surgically backfilled via `sync --backfill-config` and `user-config backfill`. | Locked to shared (allowed in user config for Global Mode only; never weakens Project Mode) | `performance_audit_paths = ["internal/query/**", "internal/cache/**"]` |
| `verifier_audit_mode` | `str` | `"off"` / `"auto"` / `"auto"` | Profile-aware tri-state enum (`"auto" \| "always" \| "off"`): `"auto"` triggers the shell-allowed, repo-read-only `verifier` pass on CLI/UI/E2E surfaces (`cmd/`, `internal/cli/`, UI components/routes, E2E/smoke surfaces) or `verifier_audit_paths` matches; `"always"` requires `verifier` on every non-empty diff; `"off"` disables automatic verifier triggering (overridable per run via `sweep-prep --force-verifier-audit`, configurable via `init --no-verifier-audit`). Surgically backfilled by `sync --backfill-config` and `user-config backfill`. | Locked to shared (allowed in user config for Global Mode only; never weakens Project Mode) | `verifier_audit_mode = "auto"` |
| `verifier_audit_paths` | `list[str]` | `[]` (all profiles) | List of trimmed, non-empty, NUL-free, contained repo-relative glob patterns (same validation as `security_audit_paths`). Any non-exempt changed file matching a configured glob triggers `verifier_audit_required = true` (`category = "configured_audit_path"`). Surgically backfilled via `sync --backfill-config` and `user-config backfill`. | Locked to shared (allowed in user config for Global Mode only; never weakens Project Mode) | `verifier_audit_paths = ["cmd/**", "web/routes/**"]` |
| `release_audit_mode` | `str` | `"off"` / `"auto"` / `"auto"` | Profile-aware tri-state enum (`"auto" \| "always" \| "off"`): `"auto"` triggers the read-only `release-manager` pass on release/packaging diffs (`.github/workflows/release*.yml`, `CHANGELOG.md`, version files, `install.sh`/`install.ps1`, Homebrew/packaging manifests, `.pre-commit-hooks.yaml`) or `release_audit_paths` matches; `"always"` requires `release-manager` on every non-empty diff; `"off"` disables automatic release-audit triggering (overridable per run via `sweep-prep --force-release-audit`, configurable via `init --no-release-audit`). Surgically backfilled by `sync --backfill-config` and `user-config backfill`. | Locked to shared (allowed in user config for Global Mode only; never weakens Project Mode) | `release_audit_mode = "auto"` |
| `release_audit_paths` | `list[str]` | `[]` (all profiles) | List of trimmed, non-empty, NUL-free, contained repo-relative glob patterns (same validation as `security_audit_paths`). Any non-exempt changed file matching a configured glob triggers `release_audit_required = true` (`category = "configured_audit_path"`). Surgically backfilled via `sync --backfill-config` and `user-config backfill`. | Locked to shared (allowed in user config for Global Mode only; never weakens Project Mode) | `release_audit_paths = ["packaging/**", "Formula/**"]` |
| `protected_files` | `list[str]` | Dynamically defaults to `[docs.intent]` (`["docs/intent.md"]`) in Project Mode; `[]` in Global Mode | List of contained repo-relative paths (may be empty `[]`; rejects `..`, absolute/anchored/UNC paths, and dot-only `.` / `./`). Global Mode defaults to `[]` so third-party files are never flagged as protected. | Locked to shared | `protected_files = ["docs/intent.md", "AGENTS.md"]` |
| `exempt_review_files` | `list[str]` | Dynamically defaults to non-empty `[docs.findings, docs.nits_dir]` (`["docs/findings.md", "docs/nits"]`) in Project Mode; `[]` in Global Mode | List of contained repo-relative paths (same path rules as `protected_files`); rejects `.stewardkit.toml` and `.stewardkit.local.toml` (case-insensitively at any depth) so policy configs cannot self-exempt. Global Mode defaults to `[]` so third-party files matching Project Mode defaults (such as `docs/findings.md` or files under `docs/nits/`) are never hidden from sweeps or pre-screens. Auto-aligns via `init` or when omitted; update manually if already listed when editing `docs.findings` or `docs.nits_dir`. | Locked to shared | `exempt_review_files = ["docs/findings.md", "docs/nits"]` |
| `blocked_new_globs` | `list[str]` | `[]` (all profiles; skipped in Global Mode) | Shared-only list of contained repo-relative glob patterns evaluated in order with `!` negation allowlists (last match wins) via `doublestar/v4`; rejects control characters, empty or negation-only patterns, absolute/anchored/UNC/Windows-drive paths, `..` traversal, and invalid glob syntax with `ConfigError`. Omitted in minimal `DumpConfig` when empty (serialized when non-empty or `--full`). Enforced in Project Mode across `stewardkit hooks guard` (blocking both file-write tools and subagent-spawn prompts targeting new blocked paths before launch), `check-bar`, `sweep-prep`, and native `pre-commit`/`pre-push` Git hooks; skipped cleanly in Global Mode and fail-closed on `excluded`. Overridable only via explicit owner `--allow-protected`, `STEWARDKIT_ALLOW_PROTECTED=1`, or single-use `stewardkit hooks allow-once --action protected-file`. | Locked to shared *(repo-only; rejected in `.stewardkit.local.toml` and user `config.toml`)* | `blocked_new_globs = ["internal/*lexer*/**", "!internal/legacy/ok.go"]` |
| `ratchet_no_growth_globs` | `list[str]` | `[]` (all profiles; skipped in Global Mode) | Shared-only list of contained repo-relative glob patterns with the same validation and ordered `!` negation semantics (`doublestar/v4`, last match wins) as `blocked_new_globs`. Enforces net-zero or net-negative line growth (and blocks binary additions/modifications) deterministically via `git diff --numstat` on matched files in Project Mode across `check-bar`, `sweep-prep`, and native `pre-commit`/`pre-push` Git hooks (keeping `<10ms` zero-subprocess `PreToolUse` `hooks guard` free of git subprocesses); skipped cleanly in Global Mode and fail-closed on `excluded`. Overridable only via explicit owner `--allow-protected` or `STEWARDKIT_ALLOW_PROTECTED=1`. | Locked to shared *(repo-only; rejected in `.stewardkit.local.toml` and user `config.toml`)* | `ratchet_no_growth_globs = ["internal/legacy/**/*.go", "!internal/legacy/*_test.go"]` |

#### `[stewardkit.docs]` (7 keys)

| Key | Type | Default (`light` / `standard` / `strict`) | Validation Rules | Override Scope | Example |
| --- | --- | --- | --- | --- | --- |
| `intent` | `str` | `"docs/intent.md"` (all profiles) | Contained repo-relative file or directory path (rejects `..`, absolute/anchored/UNC, and `.` / `./`; normalizes `./` and trailing `/`). Directory paths scaffold `<dir>/README.md`. | Locked to shared | `intent = "docs/decisions"` |
| `how_it_works` | `str` | `"docs/how-it-works.md"` (all profiles) | Same relative file-or-directory validation as `docs.intent`. | Locked to shared | `how_it_works = "docs/architecture"` |
| `tests` | `str` | `"docs/tests.md"` (all profiles) | Same relative file-or-directory validation as `docs.intent`. Directory paths scan all contained `.md` files recursively (skipping `README.md` and symlinks). | Locked to shared | `tests = "docs/tests"` |
| `findings` | `str` | `"docs/findings.md"` (all profiles) | Same relative file-or-directory validation, **or `""`** to opt out for PR-only teams (omitted from default `bar.exempt_review_files` and skipped by `--scaffold-docs`). | Locked to shared | `findings = ""` |
| `nits_dir` | `str` | `"docs/nits"` (all profiles) | Contained repo-relative directory path, **or `""`** to disable categorized nits (omitted from default `bar.exempt_review_files` and skipped by `--scaffold-docs`). | Locked to shared | `nits_dir = "docs/nits"` |
| `timezone` | `str` | `"local"` (all profiles) | `"local"` (resolves via `TZ` or `/etc/localtime` zoneinfo, falling back to `"UTC"`) or any valid IANA timezone (resolved via Go `time.LoadLocation` with embedded `time/tzdata`). | **Local & User** | `timezone = "America/Chicago"` |
| `clock_format` | `str` | `"12h"` (all profiles) | Must be `"12h"` or `"24h"`. | **Local & User** | `clock_format = "24h"` |

#### `[stewardkit.tests]` (4 keys — locked to shared)

| Key | Type | Default (`light` / `standard` / `strict`) | Validation Rules | Override Scope | Example |
| --- | --- | --- | --- | --- | --- |
| `roots` | `list[str]` | `["tests"]` (all profiles) | **Non-empty** list of contained repo-relative paths. Unlike `docs.*`, **`"."` is explicitly allowed** so multi-language repositories with co-located test files (such as `src/**/*.test.ts`, `*_test.go`, `*.zig`, or `*.tftest.hcl`) can scan from the repo root (`.git`, `node_modules`, `.venv`, `dist`, `build`, `target`, `.terraform`, etc. are skipped automatically). | Locked to shared | `roots = ["."]` or `roots = ["tests", "frontend/src"]` |
| `check_doc_readers` | `bool` | `true` (all profiles) | Boolean. Enables universal 27-language static scanning (25 file-I/O language lexers including Python; declarative DSLs `OPA/Rego` and `Helm` declare `non_file_io_dsl`) for tests that read repository Markdown docs (`README.md`, `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `ACCESSIBILITY.md`, `docs/*.md`), skill/instruction files (`skills/*/SKILL.md`, `.github/copilot-instructions.md`, `.github/instructions/*.md`, `.junie/guidelines.md`, `.cursor/rules/*.mdc`), or sibling test files across all 27 canonical languages via `testparsers.MatchesTestPath` (excluding self-reads and synthetic `testdata`/`fixtures`/`__fixtures__` or temp-dir fixtures). | Locked to shared | `check_doc_readers = true` |
| `ignore_globs` | `list[str]` | `[]` (all profiles) | List of non-empty glob strings (Windows backslashes normalized to `/`). Excluded from both test discovery and doc-reader scanning. | Locked to shared | `ignore_globs = ["tests/fixtures/**"]` |
| `command` | `list[str]` | `[]` (all profiles — omitted from TOML when empty) | TOML array of non-empty, NUL-free argv strings (strings, non-lists, empty/whitespace entries, non-string items, and NUL bytes raise `ConfigError`; exact order and duplicate flags preserved). Strictly opt-in: **never auto-executed** unless `--run-tests` is passed explicitly to `stewardkit sweep-prep` (executed directly via shell-free `os/exec`; overridable per-run via `--test-cmd`). | Locked to shared | `command = [".venv/bin/pytest", "-q"]` |

#### `[stewardkit.specialists]` (9 shared keys + personal/local-only `tier_map`)

| Key | Type | Default (`light` / `standard` / `strict`) | Validation Rules | Override Scope | Example |
| --- | --- | --- | --- | --- | --- |
| `tailor_missing` | `str` | `"auto"` (all profiles) | Must be `"auto"`, `"prompt"`, or `"off"`. Controls how unmatched, weak-matched, stale, or invalid specialist domains are handled (`"auto"` tailors & validates without pausing except on fail-closed `invalid_repo_skill`; `"prompt"` pauses for owner approval; `"off"` restores legacy warn/pause behavior). | Locked to shared (allowed in user config for Global Mode only; never overrides Project Mode) | `tailor_missing = "prompt"` |
| `storage` | `str` | `"cache"` (all profiles; Global Mode always forces `"cache"`) | Must be `"cache"` or `"repo"`. Controls where tailored specialists are stored in Project Mode; Global Mode always forces `"cache"` to preserve zero repo footprint. | Locked to shared *(repo-only; rejected in user config and `.stewardkit.local.toml`)* | `storage = "cache"` |
| `repo_dir` | `str` | `".stewardkit/specialists"` (all profiles) | Non-empty relative subdirectory inside the repo: rejects control characters, absolute/anchored/UNC paths, `:` (Windows drives), `..` traversal segments, `.` / `./`, and targeting `.git` (case-insensitively). | Locked to shared *(repo-only; rejected in user config and `.stewardkit.local.toml`)* | `repo_dir = ".stewardkit/specialists"` |
| `min_match_score` | `float` | `5.0` (all profiles) | Finite number `>= 0` (booleans, negative values, `NaN`, and `Inf` rejected). Minimum keyword-match score threshold for installed specialist matches. | Locked to shared (allowed in user config for Global Mode only; never overrides Project Mode) | `min_match_score = 5.0` |
| `ttl_days` | `int` | `30` (all profiles) | Integer `>= 0` (booleans and negative values rejected). Cache/tailored specialist retention window in days (`0` disables expiry). | Locked to shared (allowed in user config for Global Mode only; never overrides Project Mode) | `ttl_days = 30` |
| `installed_stale_days` | `int` | `90` (all profiles) | Integer `>= 0` (booleans and negative values rejected). Staleness warning threshold in days for installed specialist skills (`0` disables staleness checks). | Locked to shared (allowed in user config for Global Mode only; never overrides Project Mode) | `installed_stale_days = 90` |
| `model_routing` | `str` | `"recommended"` (all profiles) | Must be `"recommended"` (default: authorizes coordinators to right-size subagents/swarm workers from specialist `recommended_model_tier`/`recommended_effort` and personal/local `tier_map` with graceful fallback and spawn-time `hooks guard` `model_inherit_blocked`/`model_below_floor` protection plus verified spawn-binding `additionalContext`; whenever invoking any subagent or `/swarm` worker, the Lead/coordinator explicitly reports the launched worker's specialist domain/role and model/effort/tier—or `inherit`/`fallback`—in chat to the user) or `"inherit"` (workers inherit coordinator's active model/effort). Intentionally omitted by `stewardkit sync --backfill-config` (`BackfillProjectConfigTOML`, mirroring `git.push_policy`) so shared backfill never shadows personal `~/.config/stewardkit/config.toml` preferences under `profile -> user -> shared -> local` precedence. | **Local & User** (also optional in shared `.stewardkit.toml`) | `model_routing = "recommended"` |
| `coordinator_model_routing` | `str` | `"advisory"` (all profiles) | Must be `"advisory"` (default: whenever `coordinator_model_routing == "advisory"` and the coordinator's active model/effort does not match the recommended tier/effort, pause and verify with the user—stating current vs. suggested tier/effort, configured `tier_map` models if set, and why—on both Turn 0 and phase escalation in `strict` profile, on phase escalation only in `standard` profile with a 1-line note on routine Turn 0, and as a non-blocking 1-line note in `light` profile; enforced via `coordinator_pause_required`), `"auto"` (opt-in lossless self-switching in harnesses supporting it natively, e.g., Antigravity `/swarm` `model`, degrading cleanly to `"advisory"` elsewhere), or `"off"` (suppresses coordinator self-recommendations). Intentionally omitted by `stewardkit sync --backfill-config` (`BackfillProjectConfigTOML`) so shared backfill never shadows personal user config. | **Local & User** (also optional in shared `.stewardkit.toml`) | `coordinator_model_routing = "advisory"` |
| `architect_handoff` | `str` | `"off"` / `"auto"` / `"auto"` | Must be `"auto"`, `"always"`, or `"off"`. Profile-aware default via `ProfileDefaults.SpecialistsArchitectHandoff` and `DefaultSpecialistsConfigForProfile(profile)` (`"off"` in `light`, `"auto"` in `standard`/`strict`). Always emitted inside `[stewardkit.specialists]` in minimal and `--full` `DumpConfig` output and surgically backfilled (profile-aware) by `stewardkit sync --backfill-config` and `stewardkit user-config backfill`. Under `"auto"`, triggers **Architect-First Spec Handoff** (`Researcher → Architect → Conditional Owner Sign-Off → Coders`) on new features / multi-file changes (`>= 2` non-doc code/config files), multi-subsystem changes (`>= 2` stack domains), new exported APIs/CLI subcommands/flags/config keys, hub/schema/config/API/auth/security/stateful files, or Pre-Write Gate / Hard-Blocker territory; skips on `"off"` (`light` default), trivial 1-file bug fixes with zero interface/schema/state/security boundary changes, pure doc/wording edits, or nit-clearing sweeps. | Locked to shared (allowed in user config for Global Mode only; never weakens Project Mode) | `architect_handoff = "auto"` |
| `tier_map` *(personal/local-only)* | `table` | `{}` (empty) | Nested per-harness multi-vendor map `[stewardkit.specialists.tier_map.<harness>]` keyed strictly by canonical harness IDs from `internal/harnesses`, mapping `{lightweight, standard, flagship, frontier}` and optional `.domains.<slug>` subtables (`<= 64` domains/harness) to `string \| []string` ordered failover lists (`1..8` unique single-line printable strings `<= 128` runes, zero control/BiDi/newline chars). **Strictly forbidden in shared `.stewardkit.toml` (`ConfigError`)** to prevent committed vendor model lock-in; write deterministically via `stewardkit user-config set-tier`. Resolution order per domain on `<harness>`: `.domains.<domain>` > `<recommended_tier>` > native mapping > `inherit` (local overrides user per-key). | **Local & User ONLY** *(rejected with `ConfigError` in shared `.stewardkit.toml`)* | See multi-vendor example below |

> **Canonical 38 embedded domain blueprints, 7 `/swarm` presets, & `generated_at` hard rule:** StewardKit ships **38** built-in canonical domain blueprints—**15** workflow roles (`coordinator`, `code-review`, `security-audit`, `performance-audit`, `triage`, `refactoring`, `verifier`, `release-manager`, `architect`, `specialist-author`, `debugger`, `researcher`, `documentation`, `git-workflow`, `auditor` [strictly on-demand read-only audit role, `frontier / high`, floor `flagship / high`, never auto-routed from code diffs or added to `required_review_passes`]), **15** stack/craft domains (`systems-cli`, `ai-ml`, `api-design`, `desktop`, `data-engineering`, `accessibility`, `observability`, `prompt-engineering`, `backend`, `frontend`, `database`, `mobile`, `game-dev`, `devops`, `testing`), and **8** strictly on-demand / `/swarm` / query-routed non-coding SDLC domains (`product-owner`, `business-analyst`, `compliance-privacy`, `ux-designer`, `project-manager`, `data-analyst`, `devrel-gtm`, `support-ops`, never auto-routed from code diffs or added to `required_review_passes`)—plus **7** named `/swarm` SDLC playbook presets (`discovery`, `design-to-build`, `launch-readiness`, `compliance-review`, `incident-response`, opt-in `arena` multi-approach/multi-model bakeoffs, and `full-sdlc`) and a custom-domain rubric for any valid custom slug. Every specialist carries uniform optional YAML frontmatter keys `recommended_model_tier` (`lightweight | standard | flagship | frontier`) and `recommended_effort` (`low | medium | high | xhigh`) with anti-weakening minimum floors enforced across Gate A, `skills promote`, `sweep-verify`, and `hooks guard`. For repo-stored specialists (`storage = "repo"`), YAML frontmatter `generated_at` strictly tracks **Markdown body updates** (use `stewardkit skills sync-metadata` for deterministic metadata-only syncs and missing tier/effort frontmatter backfill preserving `generated_at` and Markdown bodies verbatim), enforced deterministically by `specialist_generated_at` and `repo_specialists_fresh` (including Gate D `missing_hard_blocker` across all 13 core domains: `backend`, `systems-cli`, `coordinator`, `architect`, `auditor`, `verifier`, `specialist-author`, `debugger`, `code-review`, `security-audit`, `triage`, `refactoring`, `testing`).

#### `[stewardkit.simplify]` (6 keys — locked to shared in Project Mode)

| Key | Type | Default (`light` / `standard` / `strict`) | Validation Rules | Override Scope | Example |
| --- | --- | --- | --- | --- | --- |
| `auto_sweep` | `bool` | `false` / `true` / `true` | Strict boolean (non-bools raise `ConfigError`). Promotes diff-scoped lossless simplification to an automatic pass during `stewardkit sweep-prep` (profile-aware default when omitted or backfilled: `false` in `light`, `true` in `standard`/`strict`). When `true` and diff candidates are detected, `sweep-prep` sets `simplify_enabled = true` and `simplify_required = true`, populates redacted `simplify_triggers` and `simplify_report`, embeds `## Simplification Trigger`, `## Simplification & Deduplication Candidates`, and `## Lossless Simplification Guardrails`, and binds the 4-tier `refactoring` specialist (explicit `--simplify` always overrides `auto_sweep = false`). | Locked to shared (allowed in user config for Global Mode only; ignored in Project Mode) | `auto_sweep = true` |
| `dedup_prescreen` | `bool` | `false` / `true` / `true` | Strict boolean (non-bools raise `ConfigError`). Enables the advisory `dedup_prescreen` duplicate-code pre-screen; defaults to `false` in `light` and `true` in `standard`/`strict` (profile-aware default when omitted or backfilled). | Locked to shared (allowed in user config for Global Mode only; ignored in Project Mode) | `dedup_prescreen = true` |
| `min_lines` | `int` | `8` (all profiles) | Integer in `3..200` (booleans, floats, strings, and out-of-range values raise `ConfigError`). Minimum line threshold for non-test duplicate code blocks. | Locked to shared (allowed in user config for Global Mode only; ignored in Project Mode) | `min_lines = 8` |
| `test_min_lines` | `int` | `15` (all profiles) | Integer in `3..200` (booleans, floats, strings, and out-of-range values raise `ConfigError`). Minimum line threshold for test-file duplicate code blocks. | Locked to shared (allowed in user config for Global Mode only; ignored in Project Mode) | `test_min_lines = 15` |
| `min_tokens` | `int` | `50` (all profiles) | Integer in `10..2000` (booleans, floats, strings, and out-of-range values raise `ConfigError`). Minimum token threshold for duplicate code blocks. | Locked to shared (allowed in user config for Global Mode only; ignored in Project Mode) | `min_tokens = 50` |
| `ignore_globs` | `list[str]` | `[]` (all profiles) | List of trimmed, deduplicated non-empty repo-relative glob strings; rejects control characters (NUL, CR, LF, TAB, ESC, DEL), absolute/anchored/UNC/Windows-drive paths, and `..` traversal segments with `ConfigError`. | Locked to shared (allowed in user config for Global Mode only; ignored in Project Mode) | `ignore_globs = ["*.pb.go", "generated/**"]` |

> **Scope, lockout, backfill, & language parity for `[stewardkit.simplify]`:** `[stewardkit.simplify]` is a shared policy table—it is **locked out** of `.stewardkit.local.toml` (raises `ConfigError`), **allowed** in `~/.config/stewardkit/config.toml` for Global Mode (and ignored in Project Mode so team settings stay authoritative), and **fail-closed / silenced** in `excluded` mode (no local overrides loaded, mutating commands fail closed, and `doctor` omits `config_backfill`). Existing repos and user configs missing `[stewardkit.simplify]` or newly added keys such as `auto_sweep` are surfaced by `stewardkit doctor` (`config_backfill`) and migrated surgically via `stewardkit sync --backfill-config` and `stewardkit user-config backfill` with profile-aware `auto_sweep` and `dedup_prescreen` defaults. Diff-scoped simplification runs automatically inside `stewardkit sweep-prep` when `auto_sweep = true` (without requiring Owner Plan Check-In), while on-demand scoped/baseline sweeps pair `stewardkit sweep-prep --simplify [repeatable --scope <path> | --baseline]` (retaining mandatory Owner Plan Check-In on `--scope`/`--baseline`) with the 5th bundled workflow skill (`skills/steward-simplify/SKILL.md`) and 4-tier `refactoring` specialist routing (backed by the embedded `refactoring` blueprint and validated showcase `.stewardkit/specialists/refactoring/SKILL.md`). Both Tier 1 `dedup_prescreen` and Tier 2 `--simplify` / `auto_sweep` Detectors 1–4 maintain full 27-language (`testparsers.AllLanguageAdapters`) and 9-companion-format (`perfspecs.CompanionFormatNames`) parity—backed in Tier 2 by `SimplifyLanguageRegistry` and `SimplifyCompanionRegistry` (`internal/simplify/registry.go`, declaring explicit `not_applicable` rationales only for declarative/markup/data DSLs and locked in CI by `TestUniversalLanguageParityContract`).

---

## 3. Local Repo Overrides (`.stewardkit.local.toml`)

Place an optional, gitignored `.stewardkit.local.toml` beside `.stewardkit.toml` for personal or machine-specific preferences without touching shared team policy.

### The 12 Allowlisted Local Keys

| Table | Allowed Key | Why It Is Allowed Locally |
| --- | --- | --- |
| `[stewardkit]` | `orchestration_mode` | Lets a contributor on a single-agent harness (e.g., Copilot) override `subagents` locally without weakening team policy. |
| `[stewardkit]` | `recommended_specialist_catalog` | Personal preference for optional specialist catalog hints. |
| `[stewardkit.git]` | `push_policy` | Personal preference for `"on-delivery"` (default: commit locally during sweeps and push once at Step 6 delivery) vs. `"every-commit"` (push each checkpoint/fix commit), while keeping all other `git.*` keys locked. |
| `[stewardkit.docs]` | `timezone` | Display timestamps in your own local or preferred IANA timezone. |
| `[stewardkit.docs]` | `clock_format` | Choose `"12h"` or `"24h"` personally. |
| `[stewardkit.hygiene]` | `min_free_disk_gb` | Set a higher personal disk guard threshold (e.g., `20–50 GB`) for your laptop/workstation while keeping the shared repo default CI-safe at `5.0 GB`. |
| `[stewardkit.hygiene]` | `disk_check_path` | Safely check an external host path (e.g., `/tmp` or `D:\work`) without putting host paths in committed repo config. |
| `[stewardkit.hygiene]` | `allow_overnight_loops` | Personal preference for whether long runs pause before overnight. |
| `[stewardkit.hygiene]` | `allow_agent_allow_once` | Personal preference (`true` default in `light`, `false` in `standard`/`strict`) controlling whether agents may run `stewardkit hooks allow-once` (`false` restricts `allow-once` to the owner's terminal; rejected in shared `.stewardkit.toml`). |
| `[stewardkit.specialists]` | `model_routing` | Personal override for `"recommended"` (right-size workers with floor protection) vs. `"inherit"`. |
| `[stewardkit.specialists]` | `coordinator_model_routing` | Personal override for `"advisory"`, opt-in `"auto"` self-switching, or `"off"`. |
| `[stewardkit.specialists]` | `tier_map` | Personal/local-only per-harness multi-vendor model failover lists and `.domains.<slug>` overrides (strictly forbidden in shared `.stewardkit.toml`). |

**Locked out of `.stewardkit.local.toml` (raises `ConfigError`; only the 12 allowlisted keys are permitted):**
- Entire tables: `[stewardkit.bar]`, `[stewardkit.tests]`, `[stewardkit.simplify]`, and user-only `[stewardkit.projectless]`.
- Individual keys: `schema_version`, `profile`, `require_specialist_skills`, `harnesses`, `antigravity_file`, `junie_legacy_guidelines`, `copilot_apply_to`, `skills_mode`, locked `[stewardkit.git]` keys (`git.default_branch`, `git.delivery_mode`, `git.merge_strategy`, `git.blocked_staged_globs`), locked `[stewardkit.specialists]` keys (`specialists.tailor_missing`, `specialists.storage`, `specialists.repo_dir`, `specialists.min_match_score`, `specialists.ttl_days`, `specialists.installed_stale_days`, `specialists.architect_handoff`), `docs.intent`, `docs.how_it_works`, `docs.tests`, `docs.findings`, `docs.nits_dir`, and `hygiene.max_followups_before_checkin`.

### Git Hygiene, CI Isolation, & Global Mode Behavior

- **Git ignore hygiene:** Run `stewardkit init --update-gitignore` to idempotently add `.stewardkit.local.toml` to `.gitignore` (or add it to `.git/info/exclude` if you cannot edit `.gitignore`). `.stewardkit.local.toml` is also included in `config.DefaultBlockedStagedGlobs` (the default `git.blocked_staged_globs`), so `stewardkit doctor` **fails** `git_hygiene` if it is staged or tracked in git and **warns** if it exists on disk without being gitignored.
- **CI isolation (shared config only):** `stewardkit sync`, `stewardkit uninstall-repo`, `stewardkit check-tests`, and `stewardkit scaffold-ci` load shared `.stewardkit.toml` only (ignoring local and user config layers). Even a broken or locked `.stewardkit.local.toml` cannot cause sync drift or break CI parity or workflow scaffolding checks. (`stewardkit nits {add,resolve,lint,archive,list}` and `stewardkit findings` resolve effective config so `excluded` and Global `chat`/`external` modes—and personal `docs.timezone`/`docs.clock_format` on `nits add` and `findings`—are honored consistently while `docs.nits_dir` and `docs.findings` remain locked to shared `.stewardkit.toml` in Project Mode.)
- **Fail-closed validation:** Shared `.stewardkit.toml` is validated completely before `.stewardkit.local.toml` overrides are merged, so valid local overrides never mask an invalid shared config.
- **Global Mode Layer 4:** Even in a repository without `.stewardkit.toml`, placing an untracked `.stewardkit.local.toml` (ignored via `.git/info/exclude`) applies Layer 4 overrides on top of user-level defaults.

### Annotated `.stewardkit.local.toml` Example

```toml
# Gitignored personal/machine overrides (never commit this file).

[stewardkit]
orchestration_mode = "single-agent"     # Override team default on a single-agent harness
recommended_specialist_catalog = ""     # Silence advisory catalog warnings locally

[stewardkit.git]
push_policy = "on-delivery"             # "on-delivery" (default) or "every-commit" (other git.* keys stay locked)

[stewardkit.docs]
timezone = "America/Chicago"            # Override "local" with an explicit IANA zone
clock_format = "12h"                    # "12h" or "24h"

[stewardkit.hygiene]
min_free_disk_gb = 50.0                 # Higher personal disk floor (20–50 GB recommended; shared default stays 5.0 GB for CI)
disk_check_path = "/tmp"                # External host path (trusted in local/user config)
allow_overnight_loops = false

[stewardkit.specialists]
model_routing = "recommended"           # "recommended" (default) or "inherit"
coordinator_model_routing = "advisory"  # "advisory" (default), "auto", or "off"

# Optional multi-vendor per-harness tier_map (personal/local ONLY — never in .stewardkit.toml)
[stewardkit.specialists.tier_map.antigravity]
lightweight = "Gemini Helium (Low)"
standard    = ["Gemini Helium (Medium)", "Claude Sonnet (Medium)"]
flagship    = ["Gemini Neon (High)", "Claude Sonnet (High)"]
frontier    = ["Gemini Neon (High)", "Claude Opus (High)"]

[stewardkit.specialists.tier_map.antigravity.domains]
security-audit = ["Claude Opus (High)", "Gemini Neon (High)"]
code-review    = ["Claude Sonnet (High)", "Gemini Neon (High)"]
triage         = ["Claude Opus (High)", "Gemini Neon (High)"]

[stewardkit.specialists.tier_map.claude]
lightweight = "haiku"
standard    = "sonnet"
flagship    = "opus"
frontier    = ["fable", "opus"]
```

---

## 4. User-Level Config & Automatic Global Mode

User-level config lets you set personal defaults once per machine and automatically enables **zero-footprint Global Mode** in any repository that does not have `.stewardkit.toml` (company repos, client repos, open-source contributions, or scratch folders).

### Cross-OS File & External State Paths

| Platform | User Config Path (`stewardkit user-config path`) | External State Base (`state_mode = "external"`) |
| --- | --- | --- |
| **macOS / Linux (default)** | `~/.config/stewardkit/config.toml` | `~/.local/state/stewardkit/repos/<name>-<12-hex-sha256>` |
| **macOS / Linux (XDG)** | `$XDG_CONFIG_HOME/stewardkit/config.toml` *(when absolute)* | `$XDG_STATE_HOME/stewardkit/repos/<name>-<12-hex-sha256>` *(when absolute)* |
| **Windows (default)** | `%APPDATA%\stewardkit\config.toml` *(when truly absolute; fallback `<home>\AppData\Roaming\stewardkit\config.toml`)* | `%LOCALAPPDATA%\stewardkit\repos\<name>-<12-hex-sha256>` *(when truly absolute; fallback `<home>\AppData\Local\stewardkit\repos\...`)* |

- **Custom `--home` containment:** Passing `--home <dir>` ignores ambient `$XDG_CONFIG_HOME`, `$XDG_STATE_HOME`, `%APPDATA%`, and `%LOCALAPPDATA%` values pointing outside `<dir>` (including escaping or cyclic symlinks). Relative, drive-relative (`C:foo`), and root-relative (`\foo`) Windows env values always fall back safely to `<home>`.
- **Symlink safety & external state permissions:** Reading `config.toml` follows valid file symlinks (supporting dotfiles repos) while rejecting broken/cyclic symlinks, directories, and broken/non-directory parent paths with `ConfigError`. Writing via `stewardkit user-config init` **always refuses** symlinked targets even with `--force`. In Global Mode (`state_mode = "external"`), `findings` and `nits` create external state directories and files with owner-only `0o700` directory and `0o600` file permissions via `os.Root`-contained symlink/junction-safe writes.

### All 41 Allowed User-Level Keys

| Table | Key | Type / Default | Scope in Project Mode (`.stewardkit.toml` exists) | Scope in Global Mode (no `.stewardkit.toml`) |
| --- | --- | --- | --- | --- |
| `[stewardkit]` | `orchestration_mode` | `str` (`profile`) | **Project Mode fallback** (if omitted in shared) | Active Global default |
| `[stewardkit]` | `recommended_specialist_catalog` | `str` (`""`) | **Project Mode fallback** (if omitted in shared) | Active Global default |
| `[stewardkit.git]` | `push_policy` | `str` (`"on-delivery"`) | **Project Mode fallback** (if omitted in shared; `"on-delivery"` or `"every-commit"`) | Active Global default |
| `[stewardkit.hygiene]` | `min_free_disk_gb` | `float` (`5.0`) | **Project Mode fallback** (if omitted in shared; recommended `20–50 GB` personal floor while shared stays CI-safe at `5.0 GB`) | Active Global default |
| `[stewardkit.hygiene]` | `disk_check_path` | `str` (`""`) | **Project Mode fallback** (if omitted in shared; external paths trusted) | Active Global default (external paths trusted) |
| `[stewardkit.hygiene]` | `allow_overnight_loops` | `bool` (`false`) | **Project Mode fallback** (if omitted in shared) | Active Global default |
| `[stewardkit.hygiene]` | `allow_agent_allow_once` | `bool` (`true` in `light`, `false` in `standard`/`strict`) | **Project Mode personal setting** (personal/local ONLY; local overrides user; rejected in `.stewardkit.toml`) | Active Global personal setting |
| `[stewardkit.docs]` | `timezone` | `str` (`"local"`) | **Project Mode fallback** (if omitted in shared) | Active Global default |
| `[stewardkit.docs]` | `clock_format` | `str` (`"12h"`) | **Project Mode fallback** (if omitted in shared) | Active Global default |
| `[stewardkit.specialists]` | `model_routing` | `str` (`"recommended"`) | **Project Mode fallback** (if omitted in shared; `"recommended"` or `"inherit"`) | Active Global default |
| `[stewardkit.specialists]` | `coordinator_model_routing` | `str` (`"advisory"`) | **Project Mode fallback** (if omitted in shared; `"advisory"`, `"auto"`, or `"off"`) | Active Global default |
| `[stewardkit.specialists]` | `tier_map` | `table` (`{}`) | **Project Mode personal mapping** (personal/local ONLY; local overrides user per-key; written via `user-config set-tier`) | Active Global personal mapping |
| `[stewardkit]` | `schema_version` | `int` (`1`) | Governs user config schema validation | Governs user config schema validation |
| `[stewardkit]` | `profile` | `str` (`"standard"`) | Ignored (team shared `profile` always wins) | Selects Global Mode profile defaults |
| `[stewardkit]` | `require_specialist_skills` | `bool` (`profile`) | Ignored (team shared config wins) | Enforces specialist skills in Global Mode & `doctor` |
| `[stewardkit.git]` | `delivery_mode` | `str` (`profile`) | Ignored (team shared config wins) | Active Global delivery mode |
| `[stewardkit.git]` | `blocked_staged_globs` | `list[str]` (default globs) | Ignored (team shared config wins) | Enforced by `doctor` `git_hygiene` in Global git repos |
| `[stewardkit.hygiene]` | `max_followups_before_checkin` | `int` (`profile`) | Ignored (team shared config wins) | Active Global follow-up cap |
| `[stewardkit.bar]` | `security_audit` | `bool` (`true`) | **Ignored** (team shared config always wins; never weakens Project Mode) | Active Global Mode security-audit toggle (`secret_scan` stays active) |
| `[stewardkit.bar]` | `security_audit_mode` | `str` (`"auto"`) | **Ignored** (team shared config always wins; never weakens Project Mode) | Active Global Mode tri-state security-audit policy (`"auto" \| "always" \| "off"`) |
| `[stewardkit.bar]` | `security_audit_paths` | `list[str]` (`[]`) | **Ignored** (team shared config always wins; never weakens Project Mode) | Active Global Mode repo-relative globs that always trigger security audit |
| `[stewardkit.bar]` | `performance_audit` | `bool` (`true`) | **Ignored** (team shared config always wins; never weakens Project Mode) | Active Global Mode performance-audit & `perf_prescreen` toggle |
| `[stewardkit.bar]` | `performance_audit_mode` | `str` (`"auto"`) | **Ignored** (team shared config always wins; never weakens Project Mode) | Active Global Mode tri-state performance-audit policy (`"auto" \| "always" \| "off"`) |
| `[stewardkit.bar]` | `performance_audit_paths` | `list[str]` (`[]`) | **Ignored** (team shared config always wins; never weakens Project Mode) | Active Global Mode repo-relative globs that always trigger performance audit |
| `[stewardkit.bar]` | `verifier_audit_mode` | `str` (`profile`: `"off"` in `light`, `"auto"` in `standard`/`strict`) | **Ignored** (team shared config always wins; never weakens Project Mode) | Active Global Mode tri-state verifier-audit policy (`"auto" \| "always" \| "off"`) |
| `[stewardkit.bar]` | `verifier_audit_paths` | `list[str]` (`[]`) | **Ignored** (team shared config always wins; never weakens Project Mode) | Active Global Mode repo-relative globs that always trigger verifier pass |
| `[stewardkit.bar]` | `release_audit_mode` | `str` (`profile`: `"off"` in `light`, `"auto"` in `standard`/`strict`) | **Ignored** (team shared config always wins; never weakens Project Mode) | Active Global Mode tri-state release-audit policy (`"auto" \| "always" \| "off"`) |
| `[stewardkit.bar]` | `release_audit_paths` | `list[str]` (`[]`) | **Ignored** (team shared config always wins; never weakens Project Mode) | Active Global Mode repo-relative globs that always trigger release-manager pass |
| `[stewardkit.specialists]` | `tailor_missing` | `str` (`"auto"`) | **Ignored** (team shared config always wins) | Active Global Mode missing-specialist tailoring policy (`storage` always forced to `"cache"`) |
| `[stewardkit.specialists]` | `min_match_score` | `float` (`5.0`) | **Ignored** (team shared config always wins) | Active Global Mode minimum specialist match score threshold |
| `[stewardkit.specialists]` | `ttl_days` | `int` (`30`) | **Ignored** (team shared config always wins) | Active Global Mode tailored-specialist cache TTL in days |
| `[stewardkit.specialists]` | `installed_stale_days` | `int` (`90`) | **Ignored** (team shared config always wins) | Active Global Mode installed-specialist staleness threshold in days |
| `[stewardkit.specialists]` | `architect_handoff` | `str` (`profile`: `"off"` in `light`, `"auto"` in `standard`/`strict`) | **Ignored** (team shared config always wins) | Active Global Mode Architect-First Spec Handoff policy (`"auto" \| "always" \| "off"`) |
| `[stewardkit.simplify]` | `auto_sweep` | `bool` (`profile`: `false` in `light`, `true` in `standard`/`strict`) | **Ignored** (team shared config always wins) | Active Global Mode automatic diff-scoped simplification toggle |
| `[stewardkit.simplify]` | `dedup_prescreen` | `bool` (`profile`: `false` in `light`, `true` in `standard`/`strict`) | **Ignored** (team shared config always wins) | Active Global Mode advisory dedup pre-screen toggle |
| `[stewardkit.simplify]` | `min_lines` | `int` (`8`; range `3..200`) | **Ignored** (team shared config always wins) | Active Global Mode minimum non-test duplicate block lines |
| `[stewardkit.simplify]` | `test_min_lines` | `int` (`15`; range `3..200`) | **Ignored** (team shared config always wins) | Active Global Mode minimum test duplicate block lines |
| `[stewardkit.simplify]` | `min_tokens` | `int` (`50`; range `10..2000`) | **Ignored** (team shared config always wins) | Active Global Mode minimum duplicate block tokens |
| `[stewardkit.simplify]` | `ignore_globs` | `list[str]` (`[]`) | **Ignored** (team shared config always wins) | Active Global Mode repo-relative globs excluded from dedup pre-screen |
| `[stewardkit.projectless]` | `state_mode` | `"chat"` \| `"external"` (`"chat"`) | Reported in `config`, `external_state_dir = null` | `"chat"` keeps notes in chat; `"external"` computes external per-repo dir |
| `[stewardkit.projectless]` | `exclude_paths` | `list[str]` (`[]`) | **Never overrides Project Mode** (`.stewardkit.toml` always wins) | Matches dirs (and descendants) into `mode = "excluded"` |

**Repo-only keys rejected in user config:** Placing `harnesses`, `antigravity_file`, `junie_legacy_guidelines`, `copilot_apply_to`, `skills_mode`, repo-only `[stewardkit.bar]` keys (`real_cases_only`, `no_test_figures_in_docs`, `require_tests_doc_parity`, `protected_files`, `exempt_review_files`, `blocked_new_globs`, `ratchet_no_growth_globs`), `[stewardkit.tests]`, repo-only `[stewardkit.specialists]` keys (`storage`, `repo_dir`), `git.default_branch`, `git.merge_strategy`, or shared `docs.*` paths in user `config.toml` raises `ConfigError` on `schema_version <= 1` (and emits advisory warnings on `schema_version > 1`).

### `[stewardkit.projectless]` Validation & Behavior

- **`state_mode`:** `"chat"` (default — findings and nits stay in conversation, `external_state_dir` is `null`) or `"external"` (computes a deterministic `<state-base>/stewardkit/repos/<sanitized-repo-name>-<12-hex-sha256>` path without creating directories on read).
- **`exclude_paths`:** Every entry must be a truly absolute POSIX/Windows path or start with `~`, `~/`, or `~\` (expanding `~` against `--home` when supplied). Relative paths, Windows drive-relative (`C:foo`), root-relative (`\foo`), NUL bytes, and ambiguous `~user` forms raise `ConfigError`.
- **Project Mode always wins:** If a repository contains `.stewardkit.toml`, it always runs in `project` mode even if it lives inside an `exclude_paths` directory.

### Annotated User `config.toml` Example

```toml
# ~/.config/stewardkit/config.toml (generated by `stewardkit user-config init`)

[stewardkit]
schema_version = 1
profile = "standard"                   # Default profile for Global Mode repos
orchestration_mode = "auto"            # Also acts as Project Mode fallback if omitted

[stewardkit.git]
delivery_mode = "pull-request"         # Global Mode default delivery mode
push_policy = "on-delivery"            # Project Mode fallback + Global Mode default ("on-delivery" | "every-commit")
blocked_staged_globs = [
  ".env", ".env.*", "!.env.example", ".stewardkit.local.toml",
  "*.db", "*.sqlite", "*.sqlite3", "*.pem", "*.key",
]                                      # Ordered gitignore-style rules (`!` allowlists; last match wins)

[stewardkit.hygiene]
min_free_disk_gb = 50.0                # Project Mode fallback + Global Mode default (20–50 GB recommended; shared default stays 5.0 GB for CI)
max_followups_before_checkin = 2       # Global Mode follow-up cap

[stewardkit.docs]
timezone = "America/Chicago"           # Project Mode fallback + Global Mode default
clock_format = "12h"

[stewardkit.specialists]
tailor_missing = "auto"                # Global Mode only ("auto" | "prompt" | "off"; storage always forced to "cache")
min_match_score = 5.0
ttl_days = 30
installed_stale_days = 90
architect_handoff = "auto"             # Global Mode only ("auto" | "always" | "off"; profile default: "off" in light, "auto" in standard/strict)

[stewardkit.simplify]
auto_sweep = true                      # Global Mode only (profile default: false in light, true in standard/strict)
dedup_prescreen = true                 # Global Mode only (profile default: false in light, true in standard/strict)
min_lines = 8
test_min_lines = 15
min_tokens = 50
ignore_globs = []

[stewardkit.projectless]
state_mode = "chat"                    # "chat" or "external"
exclude_paths = ["~/scratch", "~/tmp"] # Silence Global Mode in throwaway directories
```

### Concrete Mode Walkthroughs

1. **Project Mode (`~/work/payments-service` has `.stewardkit.toml`):**
   - Team sets `profile = "strict"` and omits `docs.timezone`.
   - `stewardkit config` reports `mode = "project"`, `profile = "strict"` (`shared`), `bar.require_tests_doc_parity = true` (`profile`), and `docs.timezone = "America/Chicago"` (`user`).
   - Team gates stay intact while your personal timezone flows in cleanly.
2. **Global Mode (`~/oss/upstream-lib` has no `.stewardkit.toml`):**
   - `stewardkit config` reports `mode = "global"`, `git_repo = true`, `inferred_default_branch = "main"` (from `origin/HEAD` -> `main` -> `master`), `profile = "standard"` (`user`), and `external_state_dir = null` (or the computed path under `~/.local/state/stewardkit/repos/...` if `state_mode = "external"`).
   - Agents follow branch-first sweeps, respect existing repo rules, run `stewardkit check-bar` or `stewardkit check-tests --doc-readers-only` across any of the 27 supported languages, and never create kit files inside `~/oss/upstream-lib`.
3. **Excluded Mode (`~/scratch/quick-script` is under `exclude_paths = ["~/scratch"]` and has no `.stewardkit.toml`):**
   - `stewardkit config` reports `mode = "excluded"`.
   - Global workflow automation stays silent, and `stewardkit doctor` skips `specialists`, `repo_sync`, `git_hygiene`, and `tests_parity` cleanly (`PASS`).

---

## 5. Opt-In Gates Deep Dive

### `bar.real_cases_only` (Default: `false`)

An anti-bloat, anti-loop evidence gate for domain edge cases.

- **Turn ON (`true`)** for external-world, real-data, or integration-heavy domains where speculative edge cases are practically unbounded: financial/billing/tax engines, ETL pipelines, scrapers, third-party API integrations, or compliance-heavy systems.
- **Leave OFF (`false`, default)** for general-purpose libraries, CLIs, compilers, developer tools, and standard CRUD/web apps where standard boundary tests (empty input, negative numbers, cyclic symlinks, zero-state UI) should not require a historical external citation.
- **Citation rule when `true`:** Every domain edge case in code, tests, or review findings must cite one verified real-world instance—**(1) entity/subject, (2) exact dates, (3) primary or credible source** (filing, exchange notice, vendor spec, news report, or post-mortem). Record it **once**: beside the pinning test in `docs.tests` when `bar.require_tests_doc_parity = true`, or in the pinning test's docstring/comment when `bar.require_tests_doc_parity = false`.
- **Never cuts safety/intent guards:** Core security, auth, isolation, halts, cutoffs, caps, and `docs.intent` invariants are never "hypothetical cases" and are never removed under this gate.

### `docs.nits_dir` (Default: `"docs/nits"`)

Out-of-bar notes (wording polish, style, speculative coverage edges, optional refactors, DX tweaks) are **not** findings and never block merges.

- **Categorized files only:** Log nits in separate per-category files under `<nits_dir>/<category>.md` (for example `style.md`, `wording.md`, `coverage.md`, `refactor.md`, `dx.md`)—**never** one giant `nits.md`.
- **Statuses & schedule:** Mark entries `Open`, `Done`, or `Wontfix`; address them strictly on the owner's schedule.
- **Sweep exemption & disabling:** `docs.nits_dir` is included in default `bar.exempt_review_files`. Set `docs.nits_dir = ""` (or pass `--nits-dir ""` to `init`) to disable it completely. If your `.stewardkit.toml` explicitly lists `bar.exempt_review_files` and you manually rename or disable `docs.nits_dir`, update `bar.exempt_review_files` to match.
- **Logging, resolving, linting, listing, & archiving:** Use [`stewardkit nits {add, resolve, lint, archive, list}`](#8-stewardkit-nits-add-resolve-lint-archive-list) to deterministically append GFM-escaped, timestamped nits with default open-row deduplication (`nits add`, with `--allow-duplicate` or `--no-new-nits` during nit-clearing sweeps), atomically mark entries resolved/closed (`nits resolve`), audit structural table hygiene (`nits lint [--strict]`), inspect active/archived/unlinked nit counts by category (`nits list [--unlinked]`), and move resolved/closed entries into `<nits_dir>/archive/<category>.md` (`nits archive [--category <cat>]`).

### `bar.require_tests_doc_parity` & Directory-or-File Docs

- **Opt-in enforcement:** `false` by default in `light` and `standard` (`init --scaffold-docs` omits `docs.tests` and `doctor` reports `tests_parity` `PASS` as disabled); `true` by default in `strict`. Running `stewardkit check-tests` directly **always executes** even when `bar.require_tests_doc_parity = false`.
- **Supported parsers & advisory warning:** `check-tests` statically parses **27 languages** with zero code execution: **Python** (pure-Go static lexer/parser: sync/async `test_*`, `Test*`, `unittest.TestCase` / `IsolatedAsyncioTestCase` subclasses, nested classes, skipping `__test__ = False`), **JS/TS/TSX** (custom lexer for `*.test.{js,jsx,mjs,cjs,ts,tsx,mts,cts}` and `*.spec.{js,jsx,mjs,cjs,ts,tsx,mts,cts}`: `.only`/`.skip`/`.todo`/`.concurrent`/`.fails`/`.each<T>`/`.for<T>`/`.skipIf<T>`/`.runIf<T>`, `describe`-scoped duplicate disambiguation, dynamic loop counts), and **Go, Rust, Java, Kotlin, C#, Swift, PHP, Zig, C/C++, Dart, Gleam, Elixir, Scala, Ruby, Lua, Perl, Bats, PowerShell, R, VB.NET, SQL, COBOL, Terraform/OpenTofu, OPA/Rego, and Helm** (compiled Go parsers in `internal/testparsers` covering Go `Test*`/`Benchmark*`/`Fuzz*`/`Example*`, Rust attributed tests across inline `mod` scopes, JUnit/TestNG Java & Kotlin including `TestCase`/`IT`, xUnit/NUnit/MSTest C#, `XCTestCase` & Swift Testing `@Test`, PHPUnit & Pest PHP, Zig `test` blocks, GoogleTest & Catch2/doctest C/C++ including `_tests` plural filenames, Dart/Flutter `test`/`testWidgets`/`group`, Gleam Gleeunit `pub fn *_test()`, Elixir ExUnit `describe`/`test`, Scala MUnit/ScalaTest/ZIO Test/JUnit, Ruby RSpec/Minitest/Rails/InSpec, Lua busted/LuaUnit, Perl Test::More/Test2 `subtest` & Test::Class, Bats `@test`, PowerShell Pester `Describe`/`Context`/`It`, R `testthat`, VB.NET `*Test.vb`/`*Tests.vb` xUnit/NUnit/MSTest, SQL `*_test.sql`/`test_*.sql` pgTAP `CREATE FUNCTION test_*` & tSQLt `CREATE PROC[EDURE] test*`, COBOL `*_test.{cbl,cob}`/`test_*.{cbl,cob}`/`*.cut` cobolcheck `TESTSUITE`/`TESTCASE`, Terraform/OpenTofu `*.tftest.{hcl,json}`/`*.tofutest.{hcl,json}` HCL2/JSON `run` blocks, OPA/Rego `*_test.rego` Rego v0/v1 complete `test_*` rules, and Helm `*_test.{yaml,yml}` `helm-unittest` `tests:`/`it:` with `suite:` disambiguation). When zero supported-language tests are found alongside unsupported-language test files (such as Haskell `*Test.hs`/`*Spec.hs`, Clojure `*_test.clj`/`*_test.cljs`/`*_test.cljc`, F# `*Test.fs`/`*Tests.fs`, Erlang `*_SUITE.erl`/`*_tests.erl`, Julia `runtests.jl`/`*_test.jl`, Groovy/Spock `*Test.groovy`/`*Spec.groovy`, Solidity/Foundry `*.t.sol`, or GDScript `test_*.gd`/`*_test.gd` until GDScript promotes to Language #28 in `v2.2.0+` — see [`ROADMAP.md`](../ROADMAP.md)), `check-tests` and `doctor` emit an advisory `WARN` (`unsupported_lang`) listing all supported languages and recommending `bar.require_tests_doc_parity = false`.
- **Directory-or-file docs:** `docs.intent`, `docs.how_it_works`, `docs.tests`, and `docs.findings` accept either a single `.md` file or a relative directory (e.g., `docs/tests`). For directory-configured `docs.tests`, `check-tests` recursively scans contained `.md` files (skipping `README.md` and symlinks) and detects cross-file duplicates with file paths and line numbers. Under `--scaffold-docs`, directory-configured doc paths scaffold `<dir>/README.md`.
- **PR-only `docs.findings = ""` opt-out:** Teams tracking review state exclusively in GitHub/GitLab PRs can set `docs.findings = ""` to omit findings from default `bar.exempt_review_files` and skip scaffolding it.

### Multi-Developer Teams (Avoiding Doc Merge Conflicts)

Concurrent feature branches can create merge conflicts on shared single-file workflow logs—especially `docs/findings.md` (every active branch edits the top table), `docs/tests.md` (multiple branches append tests under overlapping sections), and `docs/nits/*.md` (concurrent sweeps append rows at the end of the same category table).

Initialize team repositories with `--team --update-gitattributes`:

```bash
stewardkit init --team --update-gitignore --update-gitattributes --scaffold-docs
```

- **`--team` preset:** Sets directory-mode docs (`docs.intent = "docs/decisions"`, `docs.how_it_works = "docs/architecture"`, `docs.tests = "docs/tests"`), disables the shared findings log (`docs.findings = ""` so PRs hold review state), and defaults `git.delivery_mode = "pull-request"` (any individual `--docs-*` or `--delivery-mode` flag still overrides `--team`).
- **`.gitattributes` union merge (`--update-gitattributes`):** Idempotently appends `<nits_dir>/*.md merge=union` to `.gitattributes` so concurrent nit table appends merge automatically (preserving existing custom `merge` / `-merge` / `!merge` / `merge=...` drivers, `CRLF`, and POSIX modes, and skipping cleanly when `nits_dir = ""`).
- **Per-branch findings directory (`--docs-findings docs/findings`):** Teams that want committed sweep logs without conflicts can pass `--team --docs-findings docs/findings` (with `--scaffold-docs` on `standard`/`strict`, scaffolding `docs/findings/README.md` via `templates.RenderFindingsDirReadme`), write one `<branch-slug>.md` per active branch, and delete or archive that file once merged.

---

## 6. Complete CLI Reference

The `stewardkit` console entry point (`stewardkit --version`) exposes eighteen subcommands (plus built-in Cobra `completion`). All eighteen subcommands support `--json`, emitting structured JSON on success and `{"ok": false, "error": "..."}` with exit code `1` on errors.

### Upward Repository Discovery

All repo-scoped commands accept an optional repo path defaulting to `.` (`[repo]` positional argument, or `--repo <dir>` on `skills match`, `sweep-stamp`, `sweep-verify`, and `hooks` subcommands):
- **`config`, `sync`, `uninstall-repo`, `check-tests`, `check-bar`, `scaffold-ci`, `doctor`, `sweep-prep`, `sweep-stamp`, `sweep-verify`, `spec`, `hooks`, and `skills` (`list [repo]`, `match --repo`)** walk upward from nested subdirectories to the nearest `.stewardkit.toml`, stopping at `.git` boundaries (both `.git` directories and worktree/submodule `.git` files) so nested repos never inherit an outer repo's config. Nonexistent typo paths fail closed immediately without walking upward.
- **`init`, `nits`, and `findings`** always target the exact requested directory so nested packages can be initialized and maintained independently.

### 1. `stewardkit install-global`

Install or cleanly remove global plugin assets, all 5 bundled workflow skills (`steward-init`, `steward-orchestrate`, `steward-sweep`, `steward-intent-bar`, `steward-simplify`), user-level harness lifecycle hooks (installed by default for detected/selected hook-capable harnesses, cleanly skipping `not_applicable` harnesses and repo-only `copilot`, and honoring `--dry-run` read-only without writing while validating existing harness hook configs/scripts fail-closed; pass `--no-hooks` to opt out), and optional global rules across coding harnesses.

| Flag | Default | Description |
| --- | --- | --- |
| `--kit-root <dir>` | auto-discovered | Explicit path to a `stewardkit` root (defaults to `STEWARDKIT_ROOT`, verified source checkout, or embedded `KitAssets` compiled into the Go binary via `embed.go`). |
| `--home <dir>` | current home | Override user home directory (sandboxed; ignores out-of-home ambient `$XDG_CONFIG_HOME` / `%APPDATA%` / `$HERMES_HOME` vars). |
| `--harnesses <id ...>` | auto-detected | Explicit harness subset (`antigravity`, `claude`, `codex`, `copilot`, `junie`, `opencode`, `pi`, `qwen`, `deepseek`, `goose`, `hermes`, `cursor`, `windsurf`, `gemini`, `cline`, `roo`, `amp`, `kiro`, `factory`; comma- or space-separated). Mutually exclusive with `--all`. |
| `--all` | `false` | Install across all supported harnesses even in an empty home directory. Mutually exclusive with `--harnesses`. |
| `--mode auto\|symlink\|copy` | `auto` | `auto` uses `copy` on Windows and whenever sourcing from embedded `KitAssets` inside the standalone Go binary, and uses `symlink` with `copy` fallback for local POSIX source checkouts. Explicit `--mode symlink` is honored on POSIX source checkouts and errors with Developer Mode guidance if blocked on Windows. |
| `--with-global-rules` | `false` | Upsert managed workflow blocks into supported global harness rules files (refuses symlinked files). |
| `--no-hooks` | `false` | Skip default user-level harness lifecycle hook installation (by default, user-level hooks are installed for detected/selected hook-capable harnesses, cleanly skipping `not_applicable` harnesses and repo-only `copilot`, preserving dotfiles-symlinked parent directories under `$HOME` and `$HERMES_HOME` via `fsutil.ResolveDirStrictCycles` while failing closed on broken/cyclic ancestors, `symlink/..` traversals, or leaf symlinks, and honoring `--dry-run` read-only while validating existing harness hook configs/scripts fail-closed). |
| `--uninstall` | `false` | Remove only `stewardkit` plugin/skills and strip managed blocks from global rules files without modifying harness settings files (deleting empty rules files; skipping symlinks; works without a local kit checkout). |
| `--dry-run` | `false` | Preview actions (including planned user-level hook installs, validating existing harness hook configs/scripts fail-closed) without filesystem writes. |
| `--json` | `false` | Emit structured JSON output. |

### 2. `stewardkit init [repo]`

Initialize `.stewardkit.toml`, managed harness shims, default native Git hooks (`pre-commit`, `pre-push`, `commit-msg`, when inside a git repo — preserving any custom existing hooks with a warning rather than overwriting) and repo-level harness lifecycle hooks (for explicitly specified `--harnesses` or detected installed hook-capable harnesses when `--harnesses` is omitted/`all`, cleanly skipping `not_applicable` harnesses, honoring `--dry-run` read-only while validating existing harness hook configs/scripts fail-closed, and reporting `hook_actions` alongside non-nil `warnings` surfacing preserved custom Git hooks or global-harness auto-detection warnings in `--json` output; pass `--no-hooks` to opt out), optional `.gitignore`/`.gitattributes` entries, optional starter docs, and optional GitHub Actions CI workflow. Fails closed if `.stewardkit.toml` already exists unless `--force` is passed.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Exact target repository directory (no upward walk). |
| `--profile light\|standard\|strict` | `standard` | Workflow preset. |
| `--team` | `false` | Team-friendly conflict-free doc preset (`docs/decisions`, `docs/architecture`, `docs/tests`, `docs.findings = ""`, `git.delivery_mode = "pull-request"`; explicit `--docs-*` / `--delivery-mode` flags still override). |
| `--orchestration-mode auto\|subagents\|single-agent` | from profile | Override `orchestration_mode`. |
| `--require-specialist-skills` / `--no-require-specialist-skills` | from profile | Explicitly enable or disable `require_specialist_skills`. |
| `--delivery-mode pull-request\|direct-merge` | from profile | Override `git.delivery_mode`. |
| `--require-tests-doc-parity` / `--no-require-tests-doc-parity` | from profile | Explicitly enable or disable `bar.require_tests_doc_parity`. |
| `--harnesses <id ...>` | `"all"` | Enabled harnesses (`"all"` or comma-/space-separated IDs; cannot mix `"all"` with explicit names). |
| `--antigravity-file AGENTS.md\|GEMINI.md` | `AGENTS.md` | Antigravity repo rule target file. |
| `--junie-legacy-guidelines` | `false` | Also manage `.junie/guidelines.md`. |
| `--copilot-apply-to <glob>` | `**` | `applyTo` YAML frontmatter glob for Copilot scoped instructions. |
| `--recommended-specialist-catalog <url>` | `""` | Optional specialist catalog URL (`""` disables). |
| `--real-cases-only` | from profile | Enable `bar.real_cases_only = true`. |
| `--no-security-audit` | `false` (`bar.security_audit = true`) | Write `bar.security_audit = false` in `.stewardkit.toml` to disable automatic security-audit triggers and `security-audit` routing (`secret_scan` stays active). Mutually exclusive with `--detect`. |
| `--no-performance-audit` | `false` (`bar.performance_audit = true`) | Write `bar.performance_audit = false` in `.stewardkit.toml` to disable automatic performance-audit triggers, `perf_prescreen`, and `performance-audit` routing. Mutually exclusive with `--detect`. |
| `--no-verifier-audit` | `false` (`bar.verifier_audit_mode = profile`) | Write `bar.verifier_audit_mode = "off"` in `.stewardkit.toml` to disable automatic `verifier` triggers and routing. Mutually exclusive with `--detect`. |
| `--no-release-audit` | `false` (`bar.release_audit_mode = profile`) | Write `bar.release_audit_mode = "off"` in `.stewardkit.toml` to disable automatic `release-manager` triggers and routing. Mutually exclusive with `--detect`. |
| `--no-architect-handoff` | `false` (`specialists.architect_handoff = profile`) | Write `specialists.architect_handoff = "off"` in `.stewardkit.toml` to disable Architect-First Spec Handoff gates, advisories, and workflow triggers. Mutually exclusive with `--detect`. |
| `--no-hooks` | `false` | Skip default native Git hook (`pre-commit`, `pre-push`, `commit-msg`) and repo-level harness lifecycle hook installation (`init` installs both by default while preserving custom Git hooks with a warning, honoring `--dry-run` with fail-closed validation of existing harness hook configs/scripts, and emitting `hook_actions` and non-nil `warnings` in JSON). Mutually exclusive with `--detect`. |
| `--default-branch <name>` | `main` | Protected default branch name. |
| `--merge-strategy no-ff\|squash\|ff-only` | `no-ff` | Post-sweep merge strategy. |
| `--push-policy on-delivery\|every-commit` | `on-delivery` | Set `git.push_policy` (`"on-delivery"` default: commit locally during sweeps and push once at Step 6 delivery; `"every-commit"`: push on each checkpoint/fix commit). Mutually exclusive with `--detect`. |
| `--min-free-disk-gb <float>` | `5.0` | Minimum free disk space in GB (`0` disables). |
| `--disk-check-path <path>` | `""` | Optional repo-relative path for disk checks. |
| `--timezone <tz>` | `local` | `"local"` or valid IANA timezone. |
| `--clock-format 12h\|24h` | `12h` | Timestamp clock format. |
| `--docs-intent <path>` | `docs/intent.md` (`docs/decisions` with `--team`) | Relative path to intent doc file or directory. |
| `--docs-how-it-works <path>` | `docs/how-it-works.md` (`docs/architecture` with `--team`) | Relative path to architecture/decisions doc file or directory. |
| `--docs-tests <path>` | `docs/tests.md` (`docs/tests` with `--team`) | Relative path to tests parity doc file or directory. |
| `--docs-findings <path>` | `docs/findings.md` (`""` with `--team`) | Relative path to findings log file or per-branch directory (`""` disables). |
| `--nits-dir <dir>` | `docs/nits` | Categorized nits directory (`""` disables). |
| `--test-roots <dir ...>` | `tests` | Repo-relative test roots (comma- or space-separated; `"."` allowed). |
| `--scaffold-docs` | `false` | Create missing starter docs without overwriting existing ones (`light`: intent + how-it-works; `standard`/`strict`: adds findings—using per-branch `README.md` when directory-configured—plus nits README when enabled; adds tests doc only when parity is enabled). |
| `--scaffold-ci` | `false` | Also generate hardened, SHA-pinned `.github/workflows/stewardkit-ci.yml` (pre-validates branch name and `.github`/`.github/workflows` symlink containment before writing `.stewardkit.toml`; overwrites an existing workflow only when `--force` is also passed). |
| `--update-gitignore` | `false` | Idempotently append `.stewardkit.local.toml` to `.gitignore` (preserves `CRLF` and POSIX mode; blocks symlinks). |
| `--update-gitattributes` | `false` | Idempotently append `<nits_dir>/*.md merge=union` to `.gitattributes` (preserves existing custom `merge` / `-merge` / `!merge` / `merge=...` drivers, `CRLF`, and POSIX mode; blocks symlinks/non-files/non-UTF-8; skipped when `nits_dir = ""`). |
| `--full` | `false` | Materialize all 8 omitted core profile-governed keys plus `git.push_policy`, `bar.security_audit`, `bar.performance_audit`, `bar.blocked_new_globs`, `bar.ratchet_no_growth_globs`, `specialists.model_routing`, and `specialists.coordinator_model_routing` explicitly instead of minimal TOML (`bar.{security,performance,verifier,release}_audit_{mode,paths}`, `[stewardkit.specialists].architect_handoff`, and `[stewardkit.simplify]` are always emitted; personal/local `specialists.tier_map` is never emitted in `.stewardkit.toml`). |
| `--force` | `false` | Overwrite an existing `.stewardkit.toml`. |
| `--dry-run` | `false` | Preview actions without writing (validates existing harness hook configs/scripts fail-closed unless `--no-hooks` is passed). |
| `--detect` | `false` | Purely read-only Mode B onboarding discovery: inspects git context (default branch, commits, authors, `CODEOWNERS`, workflows, `.gitattributes`), existing config/rule files (with byte sizes and managed-marker status via `O_NOFOLLOW`), docs, `.gitignore`, installed harnesses & specialist count, universal 27-language test roots/languages, and `detected_companion_formats` (9 companion UI/game/mobile/desktop/notebook/bundler/container format families), emitting `recommended_flags` and `recommended_command` with zero writes. Mutually exclusive with all mutating `init` flags (including `--dry-run`). |
| `--home <dir>` | current home | Override user home directory for harness and specialist skill discovery (requires `--detect`). |
| `--json` | `false` | Emit structured JSON output. |

#### Read-Only Discovery JSON Output Fields (`init --detect --json`)

`ok`, `detect` (`true`), `repo`, `is_git_repo`, `default_branch`, `commit_count`, `author_count`, `has_codeowners`, `has_workflows`, `has_gitattributes`, `team_detected`, `has_stewardkit_config`, `has_local_config`, `existing_rule_files` (`[{path, bytes, has_managed_markers}]`), `has_readme`, `existing_docs` (`{intent, how_it_works, tests, findings, nits_dir}`), `gitignore_has_local_config`, `installed_harnesses`, `specialist_skill_count`, `detected_test_roots`, `detected_languages`, `detected_companion_formats`, `detected_test_files`, `unsupported_test_files`, `scan_truncated`, `recommended_profile`, `recommended_team`, `recommended_antigravity_file`, `recommended_default_branch`, `recommended_test_roots`, `recommended_flags`, `recommended_command`.

### 3. `stewardkit config [repo]`

Inspect effective operating mode (`project` / `global` / `excluded`), git context, projectless state (including `external_state_dir`), resolved timezone, active user/local overrides, schema, managed-instruction drift, and legacy default `harnesses` warnings, `sync_drift` (`--json`), and per-key provenance. In Project Mode, `config` runs a read-only non-blocking drift check—listing drifted or missing managed instruction files in `sync_drift` (`--json`) and adding an actionable `stewardkit sync` warning (or sync-check error detail) to `warnings` (in both table and `--json` output)—and emits a non-blocking advisory warning when `.stewardkit.toml` pins a legacy default `harnesses` list (suggesting `stewardkit sync --backfill-harnesses`), while always exiting `0` (skipped with empty `sync_drift` in `--json` in Global and Excluded modes).

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Target directory (walks upward to nearest `.stewardkit.toml`). |
| `--home <dir>` | current home | Override user home directory for user-config/state resolution. |
| `--json` | `false` | Emit structured JSON payload. |

### 4. `stewardkit user-config {init, path, show, backfill, set-tier}`

Manage cross-OS user-level defaults (`~/.config/stewardkit/config.toml`).

- **`stewardkit user-config init`**:
  - Flags: `--profile light|standard|strict` (default `standard`), `--orchestration-mode auto|subagents|single-agent`, `--require-specialist-skills` / `--no-require-specialist-skills`, `--delivery-mode pull-request|direct-merge`, `--push-policy on-delivery|every-commit` (default `on-delivery` — emits `[stewardkit.git]` with `push_policy = "on-delivery"` by default, overridable via `--push-policy`), `--recommended-specialist-catalog <url>` (default `""`), `--timezone local|<IANA>` (default `local`), `--clock-format 12h|24h` (default `12h`), `--min-free-disk-gb <float>` (default `5.0`), `--tailor-missing auto|prompt|off` (default `auto`), `--architect-handoff auto|always|off` (profile-aware default: `"off"` in `light`, `"auto"` in `standard`/`strict`), `--model-routing recommended|inherit` (default `recommended`), `--coordinator-model-routing advisory|auto|off` (default `advisory`), `--state-mode chat|external` (default `chat`), `--exclude-path <path>` (repeatable), `--home <dir>`, `--force`, `--json`.
  - Fails closed if `config.toml` already exists (unless `--force`) and always refuses symlinked targets.
- **`stewardkit user-config path`**: Flags `--home <dir>`, `--json`. Prints the resolved config path (and `exists` in JSON).
- **`stewardkit user-config show`**: Flags `--home <dir>`, `--json`. Validates and displays current user-level settings (including `model_routing`, `coordinator_model_routing`, and redacted `tier_map`) and any forward-compat warnings.
- **`stewardkit user-config backfill`**: Flags `--home <dir>`, `--dry-run`, `--json`. Surgically backfills missing `[stewardkit.git].push_policy = "on-delivery"`, Global Mode `[stewardkit.bar]` audit controls (`security_audit_mode`, `security_audit_paths`, `performance_audit_mode`, `performance_audit_paths`, `verifier_audit_mode`, `verifier_audit_paths`, `release_audit_mode`, `release_audit_paths` — preserving legacy `security_audit = false` / `performance_audit = false` as `"off"`), `[stewardkit.specialists]` defaults (`tailor_missing`, `min_match_score`, `ttl_days`, `installed_stale_days`, profile-aware `architect_handoff`, `model_routing`, `coordinator_model_routing` — placing keys cleanly above any `[stewardkit.specialists.tier_map.*]` subtable and never adding repo-only `storage`/`repo_dir` or empty `tier_map` stubs), and profile-aware `[stewardkit.simplify]` defaults, and clears the legacy `v1.0.x` default `recommended_specialist_catalog` URL to `""` (preserving custom values, custom catalog URLs, comments, and `CRLF`; idempotent; validates rewritten TOML before atomic write; fails closed if `config.toml` is missing, symlinked, or uses inline tables).
- **`stewardkit user-config set-tier`**: Code-First deterministic writer for personal multi-vendor `[stewardkit.specialists.tier_map.<harness>]` tier and `.domains.<slug>` overrides in `~/.config/stewardkit/config.toml` (never hand-edit `config.toml` or commit concrete models to `.stewardkit.toml`). Remains allowed for `steward-init`'s guided `tier_map` onboarding flow outside active freezes and mutating sessions (blocked without `--dry-run` under `(4) active_freeze` and under `(8) subagent_write_authority` for read-only `scratchpad-propose`, `git-workflow`, `docs-only`, and `specialist-author` subagents; `user-config init`/`backfill` and direct agent writes to `.stewardkit.local.toml` / user `config.toml` remain blocked whenever `hooks guard` is active).
  - Flags: `--harness <id>` (required canonical harness ID from `internal/harnesses`), `--tier <lightweight|standard|flagship|frontier>` (mutually exclusive with `--domain`), `--domain <slug>` (valid domain slug for `.domains.<slug>` override; mutually exclusive with `--tier`), `--model <string>` (repeatable via `StringArrayVar` so commas/parens inside model names are never split; `1..8` entries, mutually exclusive with `--remove`), `--remove` (idempotently removes the entry and prunes now-empty `tier_map` subtables, exiting `0` with `action: "unchanged"` when already absent; mutually exclusive with `--model`), `--home <dir>`, `--dry-run`, `--json` (`ok`, `action`, `path`, `harness`, `target`, `models`, `dry_run`). Fails closed on missing `config.toml` (instructs `stewardkit user-config init`), inline `tier_map = { ... }` tables, symlinks/junctions, or invalid bounds; preserves comments and `CRLF` via `os.Root`-pinned atomic writes.

### 5. `stewardkit sync [repo]`

Idempotently update managed workflow blocks and Copilot `applyTo:` frontmatter from shared `.stewardkit.toml` (ignoring local and user config layers), and check canonical unmanaged rule hygiene across secondary harness instruction files (`canonical_rules`).

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Target directory (walks upward). |
| `--check` | `false` | Verify zero drift without writing; exits `1` on drift or errors (for CI / pre-commit). Mutually exclusive with `--backfill-harnesses` and `--backfill-config`. |
| `--strict-canonical` | `false` | Promote `canonical_rules` unmanaged-prose duplication violations in secondary harness instruction files (`CLAUDE.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.junie/guidelines.md`, `.cursor/rules/stewardkit.mdc`, etc. — duplicate `##` headings from canonical `AGENTS.md`/`GEMINI.md` or unmanaged prose exceeding 6 non-empty lines / 500 bytes outside managed markers) from advisory `WARN` to `FAIL` (exit `1`). |
| `--backfill-harnesses` | `false` | Surgically migrate a historical or full default `harnesses` list in `.stewardkit.toml` to `"all"` before syncing (preserves intentional custom subsets untouched, comments, and `CRLF`; composable with `--backfill-config`; supports `--dry-run`; mutually exclusive with `--check`). |
| `--backfill-config` | `false` | Surgically backfill missing `[stewardkit.bar]` audit controls (`security_audit_mode`, `security_audit_paths`, `performance_audit_mode`, `performance_audit_paths`, `verifier_audit_mode`, `verifier_audit_paths`, `release_audit_mode`, `release_audit_paths`, preserving legacy `security_audit = false` / `performance_audit = false` as `"off"`), `[stewardkit.specialists]` shared defaults, and profile-aware `[stewardkit.simplify]` defaults, and clear the legacy default `recommended_specialist_catalog` in `.stewardkit.toml` before syncing—intentionally leaving `git.push_policy`, `specialists.model_routing`, and `specialists.coordinator_model_routing` omitted in shared `.stewardkit.toml` (`BackfillProjectConfigTOML`) so personal `~/.config/stewardkit/config.toml` preferences are never shadowed under `profile -> user -> shared -> local` precedence (composable with `--backfill-harnesses`; preserves comments and `CRLF`; idempotent; validates rewritten TOML before atomic write; fails closed on inline tables; supports `--dry-run`; mutually exclusive with `--check`). |
| `--dry-run` | `false` | Preview planned actions without writing. |
| `--json` | `false` | Emit structured JSON output (`canonical_rules` included alongside `harnesses_backfill*` and `config_backfill*` fields when applicable). |

### 6. `stewardkit uninstall-repo [repo]`

Cleanly strip managed blocks from repository harness files while preserving surrounding user content, `CRLF`/`LF` line endings, and POSIX modes; deletes kit-only files (including frontmatter-only Copilot scoped instructions files).

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Target directory (walks upward). |
| `--remove-config` | `false` | Also delete `.stewardkit.toml`. |
| `--dry-run` | `false` | Preview planned actions without writing. |
| `--json` | `false` | Emit structured JSON output. |

### 7. `stewardkit check-tests [repo]`

Run static test-doc parity and universal 27-language doc-reader checks across all 27 supported languages (Python, JS/TS/TSX, Go, Rust, Java, Kotlin, C#, Swift, PHP, Zig, C/C++, Dart, Gleam, Elixir, Scala, Ruby, Lua, Perl, Bats, PowerShell, R, VB.NET, SQL, COBOL, Terraform/OpenTofu, OPA/Rego, Helm; read-only `check-tests` stays isolated from user and local configs, while `--scaffold --write` resolves user/local config to enforce Project Mode and `projectless.exclude_paths`). Doc-reader scanning flags tests reading repository Markdown docs (`README.md`, `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `ACCESSIBILITY.md`, `docs/*.md`), skill/instruction files (`skills/*/SKILL.md`, `.github/copilot-instructions.md`, `.github/instructions/*.md`, `.junie/guidelines.md`, `.cursor/rules/*.mdc`), or sibling test files across all 27 canonical languages via `testparsers.MatchesTestPath` (excluding self-reads and synthetic `testdata`/`fixtures`/`__fixtures__` or temp-dir fixtures). Always runs when invoked directly, even when `bar.require_tests_doc_parity = false`. Under `--json`, each `doc_readers` entry includes `file`, `test_name`, `line`, `doc_ref`, and `language`.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Target directory (walks upward). |
| `--tests-doc <path>` | config or `docs/tests.md` | Override tests doc file or directory path. |
| `--test-roots <dir ...>` | config or `tests` | Override repo-relative test roots (comma- or space-separated). |
| `--ignore-globs <glob ...>` | config or `[]` | Override excluded glob patterns (comma- or space-separated). |
| `--no-doc-reader-check` | `false` | Skip universal 27-language scanning of tests for repo Markdown doc reads. Mutually exclusive with `--doc-readers-only`. |
| `--doc-readers-only` | `false` | Run only the universal 27-language doc-reader scan without requiring `.stewardkit.toml` or `docs/tests.md` (ideal for Global Mode). Mutually exclusive with `--no-doc-reader-check` and `--scaffold`. |
| `--scaffold` | `false` | Emit ready-to-paste `docs/tests.md` Markdown stubs (`### <file>` + bullet entries) for missing tests in exact source-file order with zero concrete test figures. Prints raw Markdown to stdout (or `INFO` when no tests are missing) and adds `scaffold_markdown` and `missing_by_file` under `--json`; exits `0` when stubs are generated with zero `parse_errors` and `doc_readers`. Mutually exclusive with `--doc-readers-only`. |
| `--write` | `false` | Atomically splice missing test stubs under sorted `### <file>` headings in single-file `docs.tests` without modifying existing test descriptions (requires `--scaffold`; Project Mode only; resolves user/local config to enforce `projectless.exclude_paths`; refuses directory-mode `docs.tests`, `.git/*`, `.stewardkit*.toml`, and `bar.protected_files`; uses `os.Root`-contained symlink-safe writes). |
| `--prune-extra` | `false` | Also prune stale entries for deleted tests and remove empty pruned `### <file>` sections during `--scaffold --write` (requires `--scaffold --write`). |
| `--dry-run` | `false` | Preview `--scaffold --write` splice and `--prune-extra` changes without modifying `docs.tests` (requires `--scaffold --write`). |
| `--home <dir>` | current home | Override user home directory for user-config / `projectless.exclude_paths` resolution under `--scaffold --write`. |
| `--json` | `false` | Emit structured JSON output (`doc_readers` entries include `language`; `--scaffold` adds `scaffold_markdown` and `missing_by_file`, and `--write` adds the `scaffold_write` object containing splice/prune counts, lists, and rendered Markdown). |

### 8. `stewardkit nits {add, resolve, lint, archive, list}`

Deterministically log categorized nits with open-row fingerprint deduplication (`add`), transition a nit row's status to `Resolved` or `Closed` atomically (`resolve`), lint categorized nits tables for structural and hygiene violations (`lint`), inspect and filter categorized nit tables (`list`), or archive resolved/closed nits out of active `<nits_dir>/<category>.md` files (`archive`). All subcommands resolve effective config (`project`, `global`, `excluded`), refuse symlinks/junctions and escaping paths via `os.Root` containment checks, and operate strictly inside `<external_state_dir>/nits/` (anchored at `config.ExternalStateBase` with owner-only `0o700` directories and `0o600` files) in Global `external` mode. Under `--staged` inspection, `nits_hygiene` also enforces `gitutil.StagedSnapshot.CheckAncestors` to fail closed on staged `120000` ancestor symlinks or non-regular entries. Mutating subcommands (`add`, `resolve`, `archive`) and `lint` fail closed in `excluded` mode and reject `--nits-dir` in Global Mode to preserve zero repo footprint (`resolve` and `archive` also fail closed in Global `chat` mode; `add` returns a rendered Markdown row with zero disk writes in `chat` mode, and `lint` skips cleanly in `light` profile, Global `chat`, or disabled `docs.nits_dir = ""`), whereas read-only `list` returns cleanly (`exists = false`) in `excluded`, Global `chat`, disabled (`docs.nits_dir = ""`), or missing-directory states. In Project Mode, `docs.nits_dir` remains locked to shared `.stewardkit.toml`.

#### `stewardkit nits add [repo]`

Appends a GFM-pipe-escaped, dynamically backticked, timestamped nit row to `<nits_dir>/<category>.md` in Project Mode (creating a 4-column table if the category file is absent, or preserving an existing 3-column table unless `--issue` triggers a 4-column upgrade), deduplicating matching open-row fingerprints by default (returning `deduplicated: true`, `written: false`, and `existing_id` unless `--allow-duplicate` is passed), returns a rendered Markdown row with zero disk writes in Global Mode (`chat`), or writes to `<external_state_dir>/nits/<category>.md` in Global Mode (`external`). Fails closed in `excluded` mode or when `--no-new-nits` is active.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Exact target repository directory (no upward walk). |
| `--category <name>` | *(required)* | Nit category filename stem (lowercase `^[a-z0-9][a-z0-9_-]{0,48}$`; rejects reserved `readme`, `archive`, `nits`, and Windows reserved DOS device stems `con`, `prn`, `aux`, `nul`, `com1`–`com9`, `lpt1`–`lpt9`). |
| `--location <loc>` | *(required)* | File or symbol location for the nit (wrapped in dynamic backtick inline code span). |
| `--note <text>` | *(required)* | Concise description of the out-of-bar nit (auto-appends `(<branch>, logged <timestamp>)` or `(logged <timestamp>)` unless provenance is already present). |
| `--status <status>` | `Open` | Valid nit status (`Open`, `Resolved`/`Done`/`Fixed`/`Completed`, or `Closed`/`Wontfix`/`Dropped`). |
| `--issue <ref>` | `""` | Optional GitHub issue link or `#NN` reference (upgrades an existing 3-column table to 4 columns when supplied). |
| `--branch <name>` | auto-detected git branch | Branch name override for the logged provenance suffix. |
| `--nits-dir <dir>` | `[stewardkit.docs].nits_dir` | Relative nits directory override in Project Mode (rejected in Global Mode to preserve zero repo footprint). |
| `--no-new-nits` | `false` | Fail closed when adding new nits is forbidden (e.g., during a nit-clearing pass). |
| `--allow-duplicate` | `false` | Bypass open-row fingerprint deduplication and append the nit row even if a matching open nit already exists in the category. |
| `--dry-run` | `false` | Preview without writing files. |
| `--home <dir>` | current home | Override user home directory for user-config/state resolution. |
| `--json` | `false` | Emit structured JSON output (`ok`, `category`, `file`, `status`, `issue`, `location`, `note`, `timestamp`, `rendered_row`, `created_file`, `written`, `dry_run`, `deduplicated`, `existing_id` *(omitted when not deduplicated)*, `mode`, `state_mode`). |

#### `stewardkit nits resolve <id> [repo]`

Deterministically marks a matching nit row `Resolved` (default) or `Closed` atomically via `fsutil.WriteFileAtomicInRoot` while preserving surrounding prose, comments, and other table rows verbatim. Matches by explicit `ID` cell (case-insensitive), full 16-hex-char fingerprint, or unambiguous 6–16-char hex fingerprint prefix across all active `<nits_dir>/*.md` files (or a single `--category` when supplied), failing closed on ambiguous or not-found targets, invalid statuses (`Open` or unrecognized strings), invalid issue references, `excluded` mode, Global `chat` mode, or symlinks/junctions. Upgrades a 3-column table to 4 columns automatically when `--issue` is supplied.

| Flag | Default | Description |
| --- | --- | --- |
| `<id>` | *(required positional)* | Explicit nit ID, full 16-hex-char fingerprint, or unambiguous 6–16-char hex fingerprint prefix. |
| `repo` | `.` | Exact target repository directory (no upward walk). |
| `--category <name>` | `""` | Optional category filename stem to disambiguate or scope lookup to one active `<nits_dir>/<category>.md` file. |
| `--status <Resolved\|Closed>` | `Resolved` | Terminal resolution status (`Resolved` or `Closed`; rejects `Open` or unrecognized statuses fail-closed). |
| `--issue <ref>` | `""` | Optional GitHub `#NN` or issue URL link update (upgrades 3-column tables to 4 columns). |
| `--note <text>` | `""` | Optional resolution note suffix appended to the nit's Note cell. |
| `--nits-dir <dir>` | `[stewardkit.docs].nits_dir` | Relative nits directory override in Project Mode (rejected in Global Mode). |
| `--dry-run` | `false` | Preview the resolved row without writing files. |
| `--home <dir>` | current home | Override user home directory for user-config/external-state resolution. |
| `--json` | `false` | Emit structured JSON output (`ok`, `id`, `category`, `file`, `line`, `old_status`, `status`, `issue`, `location`, `note`, `rendered_row`, `written`, `dry_run`, `mode`, `state_mode`). |

#### `stewardkit nits lint [repo]`

Audits `<nits_dir>` across Project Mode and Global Mode `external` for structural and hygiene violations via `nits.LintNits` (skips cleanly with `ok: true, skipped: true` in `light` profile, Global `chat` mode, or when `docs.nits_dir = ""`; fails closed in `excluded` mode or on symlinks/junctions). Reports `monolithic_nits_file` (`nits.md`, `docs/nits.md`, or `<nits_dir>.md` alongside categorized `<nits_dir>`), `missing_table` (non-empty category file lacking a valid table), `malformed_row` (truncated/non-pipe rows without halting parsing), `unknown_status` (unrecognized status cells), and `duplicate_id` (case-insensitive duplicate explicit IDs across active files) as `FAIL`, and reports `duplicate_open_fingerprint` (two or more open rows sharing a category fingerprint) and `exempt_review_files_drift` (Project Mode `docs.nits_dir` or `docs.findings` missing from `bar.exempt_review_files`) as advisory `WARN` by default or `FAIL` under `--strict`.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Exact target repository directory (no upward walk). |
| `--strict` | `false` | Promote advisory hygiene warnings (`duplicate_open_fingerprint`, `exempt_review_files_drift`) from `WARN` to `FAIL` (exit `1`). |
| `--nits-dir <dir>` | `[stewardkit.docs].nits_dir` | Relative nits directory override in Project Mode (rejected in Global Mode). |
| `--home <dir>` | current home | Override user home directory for user-config/external-state resolution. |
| `--json` | `false` | Emit structured JSON output (`ok`, `mode`, `state_mode`, `nits_dir`, `strict`, `skipped`, `detail`, `scan` (`files_scanned`, `total_rows`, `open_rows`, `resolved_rows`, `unknown_status_count`, `unknown_rows`, `malformed_rows`, `missing_table_files`, `duplicate_ids`, `duplicate_open_fingerprints`), `issues` (`[{severity, code, file, line, detail}]`)). |

#### `stewardkit nits archive [repo]`

Moves `Resolved` / `Done` / `Fixed` / `Completed` and `Closed (by design)` / `Wontfix` / `Dropped` rows from active `<nits_dir>/<category>.md` tables into `<nits_dir>/archive/<category>.md` (deduplicating by issue number or fingerprint while keeping headers, `Open`, and unknown-status rows intact). Fails closed in `excluded` mode and Global `chat` mode (never modifying repo files), rejects `--nits-dir` in Global Mode, and archives inside `<external_state_dir>/nits/` in Global `external` mode.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Target repository directory. |
| `--category <name>` | `""` | Optional single validated category filename stem to archive without touching other category files. |
| `--nits-dir <dir>` | `[stewardkit.docs].nits_dir` | Relative nits directory override in Project Mode (rejected in Global Mode). |
| `--dry-run` | `false` | Preview archive counts without writing files. |
| `--home <dir>` | current home | Override user home directory for user-config and external state resolution. |
| `--json` | `false` | Emit structured JSON output. |

#### `stewardkit nits list [repo]`

Deterministically discovers, parses, filters, and counts categorized nits across active `<nits_dir>/<category>.md` tables (and optional `<nits_dir>/archive/*.md` tables when `--include-archive` is passed) with `os.Root` containment and symlink/junction refusal. Returns cleanly with `exists = false` and zero counts in `excluded` mode, Global `chat` mode, when `docs.nits_dir = ""`, or when the nits directory does not exist yet.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Exact target repository directory (no upward walk). |
| `--status all\|open\|resolved` | `all` | Filter returned nit `items` by status (`total_count`, `open_count`, `resolved_count`, `archived_count`, and `by_category` still summarize all scanned rows). |
| `--category <name>` | `""` | Filter nits to a single validated category filename stem (lowercase `^[a-z0-9][a-z0-9_-]{0,48}$`, rejecting reserved stems). |
| `--unlinked` | `false` | Return only open nit items that have no linked GitHub issue number. |
| `--nits-dir <dir>` | `[stewardkit.docs].nits_dir` | Contained repo-relative nits directory override. |
| `--include-archive` | `false` | Also include `<nits_dir>/archive/*.md` files. |
| `--home <dir>` | current home | Override user home directory for user-config and external state resolution. |
| `--json` | `false` | Emit structured JSON output (`ok`, `mode`, `state_mode`, `nits_dir`, `exists`, `status_filter`, `category_filter`, `include_archive`, `unlinked_only` *(omitted when false)*, `total_count`, `open_count`, `resolved_count`, `archived_count`, `by_category`, `items` (`[{id?, fingerprint?, category, file, archived, status, is_resolved, issue, location, note}]`)). |

### 9. `stewardkit doctor [repo]`

Run full environment, manifest, install, config, sync, git hygiene, test-parity, and nits-hygiene diagnostics.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Target directory (walks upward). |
| `--kit-root <dir>` | auto-discovered | Explicit `stewardkit` root directory. |
| `--home <dir>` | current home | Override user home directory. |
| `--cache-dir <dir>` | OS cache dir | Override external tailored-specialist cache root directory. |
| `--min-free-disk-gb <float>` (`--min-free-gb`) | config (`5.0`) | Override `hygiene.min_free_disk_gb` threshold (`0` disables). |
| `--allow-missing-specialists` | `false` | Downgrade `specialists` `FAIL` to `WARN` when `require_specialist_skills = true` (for headless CI runners). |
| `--json` | `false` | Emit structured JSON output. |

#### Exit Codes

- **`0`**: All checks returned `PASS` or advisory `WARN`.
- **`1`**: At least one check returned `FAIL` (or a fatal `ConfigError` / invalid path occurred).

#### All 13 Base Diagnostics (+ Conditional `schema_version`, `config_backfill`, `scaffold_ci_drift`, & `non_convergence`)

| # | Check | Status Semantics |
| --- | --- | --- |
| 1 | `runtime` | `PASS` reporting compiled `stewardkit` binary version, Go runtime version, and `GOOS/GOARCH` platform. |
| 2 | `disk_space` | `PASS` when disabled (`0`) or free space meets threshold; `WARN` when shared `.stewardkit.toml` specifies an external host `disk_check_path` (trusted only from `.stewardkit.local.toml` or user `config.toml`); `FAIL` when below threshold, invalid override, missing path, or OS/IO error. |
| 3 | `kit_manifests` | Validates `plugin.json`, `.claude-plugin/plugin.json` (with version alignment against `plugin.json`), `.claude-plugin/marketplace.json` (when present or in a source checkout: required `name`, `owner.name`, `metadata.version`, and non-empty `plugins` with version alignment and contained relative `source`), `rules/AGENTS.md` (no frontmatter, `<= 24,000` bytes), and all 5 bundled `skills/*/SKILL.md` workflow skills (`steward-init`, `steward-orchestrate`, `steward-sweep`, `steward-intent-bar`, `steward-simplify` — enforcing strict `{name, description}` frontmatter and the 4 canonical Odysseus H2 headings `## When to use`, `## Procedure`, `## Pitfalls`, `## Verification` once in exact order outside fenced code blocks; `WARN` if kit root not found; `FAIL` on schema/UTF-8/read errors). |
| 4 | `global_install` | Checks per-root completeness and content freshness across all supported harnesses, byte-comparing every installed plugin asset (`plugin.json`, `.claude-plugin/plugin.json`, `rules/AGENTS.md`, `assets/logo.svg`, `hooks.json`, `hooks/hooks.json`, and `skills/<name>/SKILL.md`) against `kitRoot` (`PASS` when complete, byte-identical, and free of broken symlinks; `WARN` when uninstalled, partial, or stale with drifted files listed and `"run 'stewardkit install-global' to refresh"`; `FAIL` on broken symlinks). |
| 5 | `specialists` | Checks specialist readiness across all 3 tiers (`installed` user-level skills, Project-only `repo` `fresh`/`stale`/`invalid` counts—never inspected in Global Mode—and external `cache` `fresh`/`stale`/`invalid` counts) plus `tailor_missing`, `architect_handoff`, effective `storage`, and `model_routing`/`coordinator_model_routing`/`tier_map` harness summary reporting. `PASS` (`skipped`) in `excluded` mode or when effective `orchestration_mode = "single-agent"` (including via `.stewardkit.local.toml` on a `strict` repo). When `tailor_missing != "off"` (default `"auto"` or `"prompt"`): `PASS` even with zero user-installed skills when all tiers are healthy; advisory `WARN` when any repo or cached tailored specialist is stale or invalid, when any repo specialist is missing `recommended_model_tier`/`recommended_effort` (directing to `stewardkit skills sync-metadata`), or when installed global skills exceed `specialists.installed_stale_days` (`> 0`). When `tailor_missing = "off"` (legacy mode): `PASS` when at least one user-installed or fresh repo specialist exists (`WARN` if stale/invalid/aged advisories exist), or when `require_specialist_skills = false` and `recommended_specialist_catalog = ""`; `FAIL` when `require_specialist_skills = true` and zero user-installed or fresh repo specialists exist (downgraded to `WARN` under `--allow-missing-specialists`, suggesting `tailor_missing = 'auto'`, `orchestration_mode = 'single-agent'` in `.stewardkit.local.toml`, or `--allow-missing-specialists`); advisory `WARN` with catalog URL when `require_specialist_skills = false` and none found. |
| 6 | `user_config` | Validates user-level `config.toml` (`PASS` when absent or valid with mode shown; `FAIL` on malformed TOML, repo-only/unknown keys, invalid values, directories, or broken/cyclic symlinks). |
| 7 | `local_config` | Validates `.stewardkit.local.toml` independently (`PASS` listing active or inactive-valid overrides, or none; `FAIL` on locked keys/tables, unknown keys, invalid values, malformed TOML, or bad symlinks). |
| * | `schema_version` *(conditional)* | Emitted only as an advisory `WARN` when `.stewardkit.toml` or user `config.toml` declares `schema_version > 1` with ignored future keys/tables. |
| * | `config_backfill` *(conditional)* | Emitted only as an advisory `WARN` when `.stewardkit.toml` (Project Mode) is missing `[stewardkit.bar]` audit controls (`security_audit_mode`, `security_audit_paths`, `performance_audit_mode`, `performance_audit_paths`, `verifier_audit_mode`, `verifier_audit_paths`, `release_audit_mode`, `release_audit_paths`), `[stewardkit.specialists]` (including profile-aware `architect_handoff`), and/or `[stewardkit.simplify]` defaults (including missing `[stewardkit.simplify].auto_sweep` in upgraded `v1.2.x` configs, while intentionally leaving `git.push_policy`, `specialists.model_routing`, and `specialists.coordinator_model_routing` omitted in shared `.stewardkit.toml`) or when a loaded `~/.config/stewardkit/config.toml` is missing `[stewardkit.git].push_policy`, `[stewardkit.bar]` audit controls, `[stewardkit.specialists]` (`architect_handoff`, `model_routing`, `coordinator_model_routing`, etc.), and/or `[stewardkit.simplify]` defaults (including `auto_sweep`), or either config still pins the legacy `recommended_specialist_catalog` default—naming the missing section(s)/key(s) and pointing to `stewardkit sync --backfill-config` and/or `stewardkit user-config backfill` (omitted once backfilled or in `excluded` mode). |
| 8 | `repo_sync` | `PASS` (`skipped`) in `global` and `excluded` modes; in `project` mode runs `installer.SyncRepo` in check-only mode on shared config (`FAIL` on config error, drift, marker error, symlink, non-UTF-8, or `24,000`-byte cap). |
| 9 | `canonical_rules` | `PASS` (`skipped`) in `global`, `excluded`, or invalid-project-config modes; in `project` mode verifies unmanaged project rules live in one canonical file (`AGENTS.md`, or `GEMINI.md` for Antigravity-only repos) and are not duplicated across secondary harness instruction files (`CLAUDE.md`, `GEMINI.md`, Copilot instructions, `.junie/guidelines.md`, `.cursor/rules/stewardkit.mdc`, etc.), emitting advisory `WARN` when any secondary file duplicates a canonical `##` heading or exceeds 6 non-empty lines / 500 bytes of unmanaged prose outside managed markers (`FAIL` on symlinks, escapes, or read errors; promote duplication warnings to `FAIL` via `stewardkit sync --check --strict-canonical`). |
| 10 | `git_hygiene` | `PASS` (`skipped`) in `excluded` mode and on non-git folders in `global` mode (`WARN` on non-git in `project` mode). `FAIL` if a `blocked_staged_globs` file is staged (`ACMR`) or `.stewardkit.local.toml` is tracked in git; `WARN` if an existing `.stewardkit.local.toml` is unignored or the working tree is dirty on `git.default_branch`. |
| 11 | `tests_parity` | `PASS` (`skipped`) in `global`/`excluded` modes or when `bar.require_tests_doc_parity = false`. When enabled in `project` mode: `PASS` on 1:1 parity, `WARN` when tests doc is missing or `unsupported_lang` detected, `FAIL` on symlinks, parity gaps, parse errors, or doc-reader violations. |
| 12 | `nits_hygiene` *(project mode, when `docs.nits_dir` enabled)* | Runs `nits.LintNits` alongside `<nits_dir>` / `<nits_dir>/archive` symlink containment checks: `PASS` when `<nits_dir>` does not exist yet (or skipped in `light` profile) or all active files are clean with resolved/closed nit count `< 10` (`NitsArchiveWarnThreshold`); `FAIL` on monolithic nits files (`nits.md`, `docs/nits.md`, `<nits_dir>.md`), non-empty category files missing a valid nits table (`missing_table`), malformed/truncated table rows (`malformed_row`), unrecognized statuses (`unknown_status`), duplicate explicit IDs (`duplicate_id`), symlinks, escapes, non-directory archive paths, or encoding/read errors; advisory `WARN` on duplicate open fingerprints (`duplicate_open_fingerprint`), `exempt_review_files_drift`, or `>= 10` resolved/closed rows (suggesting `stewardkit nits archive`). |
| 13 | `findings_hygiene` *(when shared config is valid; Project Mode and Global Mode `external`)* | Validates structural integrity of the active findings ledger across Project Mode (when `docs.findings` is enabled) and Global Mode `external` (`projectless.state_mode = "external"`): checks duplicate IDs, unrecognized statuses, malformed table rows, mixed active branches, missing drop reasons, deleted committed `Dropped` rows, and (in single-file ledgers) fails closed whenever a branch stamped `Completed` retains uncleared non-dropped active rows (`PASS` when clean, skipped in `light` profile / `excluded` / Global `chat` / disabled `docs.findings = ""`, or when ledger does not exist yet; `FAIL` on integrity violations, symlinks, escapes, or read errors). |
| * | `non_convergence` *(conditional, emitted after `findings_hygiene` when triggered)* | Non-blocking advisory `WARN` emitted whenever `findings_hygiene` detects 2+ consecutive review rounds touching the same file (`PASS` omitted when clean; kept non-blocking for CI while `sweep-prep` fails closed unless `--ack-non-convergence` is passed). |
| * | `scaffold_ci_drift` *(optional, Project Mode when committed `.github/workflows/stewardkit-*.yml` exist)* | Emits `PASS` when committed `.github/workflows/stewardkit-*.yml` workflows match `.stewardkit.toml` and a non-blocking advisory `WARN` on drift (`stewardkit scaffold-ci --check`; omitted when neither scaffolded workflow exists). |

### 10. `stewardkit sweep-prep [repo]`

Run pre-sweep verification gates (including folded `check-bar` `protected_files`, `blocked_new_globs`, `ratchet_no_growth_globs`, `no_test_figures_in_docs`, `specialist_generated_at`, `repo_specialists_fresh`, and `intent_propagation` plus diff-scoped static pre-screens `secret_scan`, `python_compat`, advisory `perf_prescreen`, and advisory `dedup_prescreen`), detect security-sensitive surfaces (`security_audit_required`, honoring `bar.security_audit`, tri-state `bar.security_audit_mode`, `bar.security_audit_paths`, deleted `-` diff-line `removed_safety_guard` scanning, and `--force-security-audit`), performance-sensitive surfaces (`performance_audit_required` via `skills.DetectPerformanceSurfaces`, `bar.performance_audit_paths`, and `perf_prescreen` advisory `WARN` escalation—never `dedup_prescreen`—honoring `bar.performance_audit`, tri-state `bar.performance_audit_mode`, and `--force-performance-audit`), verifier surfaces (`verifier_audit_required`, honoring `bar.verifier_audit_mode`, `bar.verifier_audit_paths`, and `--force-verifier-audit`), release surfaces (`release_audit_required`, honoring `bar.release_audit_mode`, `bar.release_audit_paths`, and `--force-release-audit`), and automatic diff-scoped simplification candidates (`simplify_enabled`, `simplify_required`, `simplify_triggers`, `## Simplification Trigger` + candidates + guardrails, and 4-tier `refactoring` specialist routing whenever `[stewardkit.simplify].auto_sweep = true` and candidates are detected, without requiring Owner Plan Check-In; explicit `--simplify` overrides `auto_sweep = false`), compute `non_exempt_tree_hash` and `required_review_passes`, render `## Required Review Passes` near the top of the bundle, and record a zero-footprint external pending sweep receipt on clean trees (`$XDG_STATE_HOME/stewardkit/repos/<repo-id>/sweeps/<tree-hash>.json` on POSIX or `%LOCALAPPDATA%\stewardkit\repos\<repo-id>\sweeps\<tree-hash>.json` on Windows, respecting `--home` and preserving any existing valid stamps for the same hash while never writing a receipt when dirty), redact any matched secrets across rendered handoff bundles while embedding a `## Static Pre-Screens` summary, bundle `(b)` interaction-surface references alongside embedded `## Live Repo-Context Packet`, `## Per-Task Focus Overlay`, 4-tier `## Recommended Specialist Bindings` (with a `Source` column), and `## Tailored Specialist Actions` (omitted under `--no-skills` or zero-change exit), optionally include a Round 2+ `--prev-sha` incremental diff, a Round 2+ `--pre-commit` fix-verification handoff (uncommitted tracked/staged/untracked diff + `## Prior Findings Regression Checklist` + `triage`-first specialist routing), explicit Tier 2 lossless simplification & deduplication analysis (`--simplify [repeatable --scope <path> | --baseline]` across 4 deterministic detectors with `refactoring` + `triage` 4-tier routing), opt-in `--run-tests` capture, or deterministic whole-repo baseline subsystem chunking (`--baseline [--max-bytes <N>]`), and generate a self-contained Frozen Review Handoff Bundle (or Pre-Commit Fix-Verification / Scoped Simplification & Refactoring / Baseline Whole-Repo Sweep Bundle) Markdown document across Project Mode and zero-footprint Global Mode (excluding `bar.exempt_review_files` via literal pathspecs with boundary-safe rename handling, detecting exempt-only zero-change exits, embedding the explicit `.git/` guardrail banner, and escaping embedded backtick fences dynamically). Fails closed in `excluded` mode, on non-git directories, on nonexistent paths, or (outside `--pre-commit`) on unborn `HEAD`.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Target repository directory (walks upward; scopes diff and `git grep` to package subdir in monorepos). |
| `--base <ref>` | configured `git.default_branch` | Base git ref to diff against (inferred in Global Mode; under `--baseline` and `--pre-commit`, forwarded to folded `protected_files`, `blocked_new_globs`, `ratchet_no_growth_globs`, `specialist_generated_at`, and `intent_propagation` validation; rejects empty, leading-`-`, whitespace, or control-char refs). |
| `--baseline` | `false` | Partition tracked non-exempt files (`git ls-files --stage -z`, excluding `bar.exempt_review_files` and `tests.ignore_globs`, never excluding `.stewardkit.toml` / `.stewardkit.local.toml`, flagging git `120000` symlinks and working-tree symlinks/junctions without following them) into deterministic byte-budgeted subsystem chunks paired with per-chunk security and performance triggers (honoring `bar.security_audit` and `bar.performance_audit`) and matched specialist bindings. Composes with `--simplify` for whole-repo simplification analysis (`simplify_scope = "baseline"`, `owner_checkin_required = true`) and supports `--base <ref>` (forwarded to folded `protected_files`, `blocked_new_globs`, and `ratchet_no_growth_globs` validation); mutually exclusive with `--scope`, `--pre-commit`, `--prev-sha`, `--grep`, `--no-auto-refs`, `--no-prescreens`, `--force-verifier-audit`, `--force-release-audit`, `--arch-spec`, and `--no-arch-spec`. |
| `--max-bytes <int>` | `100000` | Maximum byte budget per baseline chunk (positive integer; single files exceeding `--max-bytes` are isolated with `oversized: true`). Requires `--baseline`. |
| `--prev-sha <sha>` | none | Prior review checkpoint commit/ref; embeds an exempt-filtered `## Incremental Fix Diff` (`<prev-sha>..HEAD`) alongside the full branch diff for Round 2+ re-reviews. Mutually exclusive with `--baseline`, `--pre-commit`, `--scope`, and `--unfreeze`. |
| `--pre-commit` | `false` | Generate a `# Pre-Commit Fix-Verification Handoff Bundle` for Round 2+ pre-commit fix-verification triage from uncommitted tracked, staged, and bounded untracked regular text files (excluding `bar.exempt_review_files` and `git.blocked_staged_globs`; supports unborn `HEAD`), with unconditional secret redaction, folded Bar gates + static pre-screens, working-tree interaction refs, auto-extracted `## Prior Findings Regression Checklist` (`prior_findings` check), deterministic `## Mandatory Sibling-Class Verification Gate` (listing touched directories and their sibling files alongside the fail-closed rejection rule requiring a complete `Sibling-Class Coverage Table`), `## Spec & Skill-Contract Drift Alert` (triggered when uncommitted changes touch `.stewardkit.toml`, `docs.intent`, canonical harness rule files from `harnesses.AllRepoRuleCandidates()`, any `SKILL.md` file, or `bar.protected_files` — requiring `FAIL` if any documented CLI command or skill workflow was disabled or downgraded without explicit owner approval), and `triage`-prioritized specialist routing (`Single-Agent Triage Hat` guidance in `single-agent` mode). Mutually exclusive with `--baseline`, `--prev-sha`, and `--simplify`. |
| `--simplify` | `false` | Explicitly run StewardKit's Tier 2 deterministic multi-language simplification & deduplication analyzer (overriding `simplify.auto_sweep = false` on diff sweeps and powering on-demand scoped/baseline sweeps via the 5th bundled skill `skills/steward-simplify/SKILL.md`; maintains full 27-language and 9-companion-format parity across Detectors 1–4 via `SimplifyLanguageRegistry` and `SimplifyCompanionRegistry` in `internal/simplify/registry.go`, declaring explicit `not_applicable` rationales only for declarative/markup/data DSLs and locked in CI by `TestUniversalLanguageParityContract`) across 4 detectors (`clone_clusters`, `complexity_hotspots`, `unused_helper_candidates` with `verify_before_deleting: true` and an explicit dynamic-caller verification note, and `redundancy_patterns`), render `## Simplification & Deduplication Candidates` and `## Lossless Simplification Guardrails`, and route `refactoring` (backed by the embedded `refactoring` blueprint and validated showcase `.stewardkit/specialists/refactoring/SKILL.md`) + `triage` specialists through 4-tier precedence (`triage` omitted under `profile = "light"` or `orchestration_mode = "single-agent"`). Supports 3 scopes: default branch `diff` (`owner_checkin_required = false`), explicit `paths` via `--scope` (`owner_checkin_required = true`), and whole-repo `baseline` via `--simplify --baseline` (`owner_checkin_required = true`). Honors `[stewardkit.simplify].*` and `bar.exempt_review_files`, redacts secrets unconditionally across Markdown and JSON, is mutually exclusive with `--pre-commit`, and fails closed in `excluded` mode. |
| `--scope <path>` | none | Repeatable repository-relative file or directory path for scoped simplification analysis (`simplify_scope = "paths"`, `owner_checkin_required = true`). Enforces fail-closed `os.Root` repository containment (rejecting empty/whitespace, control or invisible Unicode characters, anchored/UNC/drive-relative paths, `..` traversal, intermediate or leaf symlinks/junctions, non-regular/non-dir targets, and nonexistent paths). Requires `--simplify`; mutually exclusive with `--baseline`, `--prev-sha`, `--freeze`, `--unfreeze`, `--arch-spec`, and `--no-arch-spec`. |
| `--arch-spec <path>` | auto-detect branch store | Explicitly attach an Architect Spec Markdown file under `## Architect Spec Contract` (symlink-safe regular-file read capped at `64 KiB`, NUL/UTF-8 checked, secret-redacted, bounded inline at `16 KiB` with `mdutil.RenderFencedBlock` dynamic fencing; skipped on `ZeroChangeExit` and `--baseline`). Mutually exclusive with `--no-arch-spec` (exit code `2`), and with `--baseline`, `--unfreeze`, and `--scope` (exit code `1`). |
| `--no-arch-spec` | `false` | Suppress automatic `## Architect Spec Contract` attachment from the external branch spec store. Mutually exclusive with `--arch-spec` (exit code `2`), and with `--baseline`, `--unfreeze`, and `--scope` (exit code `1`). |
| `--allow-protected` | `false` | Downgrade folded `protected_files`, `blocked_new_globs`, and `ratchet_no_growth_globs` violations from `FAIL` to advisory `WARN` after explicit owner approval (does not bypass `specialist_generated_at` or `repo_specialists_fresh`). |
| `--allow-dirty` | `false` | Downgrade dirty working-tree check from `FAIL` to `WARN` for diff-scoped preview bundles; never bypasses `--freeze`. |
| `--ack-non-convergence` | `false` | Acknowledge a fail-closed `non_convergence` (`2+` consecutive same-file rounds) check in `sweep-prep` after an explicit owner design check-in, downgrading `non_convergence` from `FAIL` to advisory `WARN` so the sweep can proceed. On the very first `non_convergence` check-in, the coordinator must not seek rubber-stamp approval—diagnose converging vs. oscillating findings and offer early-exit options upfront (boundary clarification + pruning, simpler monotonic invariant/vetted dependency, or a bounded final patch with a hard-stop ceiling). |
| `--force-security-audit` | `false` | Force `security_audit_required = true` (`category = "forced_by_cli"`) and include `security-audit` in `required_review_passes` / specialist routing on any non-empty diff or `--baseline` sweep even when `bar.security_audit_mode = "off"` / `bar.security_audit = false` or no heuristic security surface matched (`zero_change_exit = true` with zero non-exempt changes still exits cleanly with `0` required review passes across JSON, Markdown, and `sweep-verify`). |
| `--force-performance-audit` | `false` | Force `performance_audit_required = true` (`category = "forced_by_cli"`) and include `performance-audit` in `required_review_passes` / specialist routing on any non-empty diff or `--baseline` sweep even when `bar.performance_audit_mode = "off"` / `bar.performance_audit = false` or no heuristic performance surface matched (`zero_change_exit = true` with zero non-exempt changes still exits cleanly with `0` required review passes across JSON, Markdown, and `sweep-verify`). |
| `--force-verifier-audit` | `false` | Force `verifier_audit_required = true` (`category = "forced_by_cli"`) and include `verifier` in `required_review_passes` / specialist routing on any non-empty diff even when `bar.verifier_audit_mode = "off"` or no CLI/UI/E2E surface matched (`zero_change_exit = true` still exits with `0` required review passes; mutually exclusive with `--baseline`). |
| `--force-release-audit` | `false` | Force `release_audit_required = true` (`category = "forced_by_cli"`) and include `release-manager` in `required_review_passes` / specialist routing on any non-empty diff even when `bar.release_audit_mode = "off"` or no release/packaging surface matched (`zero_change_exit = true` still exits with `0` required review passes; mutually exclusive with `--baseline`). |
| `--same-spot-conflict` | `false` | Signal that multiple review passes or findings conflict on the same code spot, escalating coordinator model tier via `CoordinatorEscalationSignals`. |
| `--harness <id>` | `STEWARDKIT_HARNESS` or all configured | Filter rendered `tier_map` entries and installed-skill discovery to specific canonical harness ID(s) (repeatable or comma-separated; fails closed on unknown or blank tokens). |
| `--grep <pattern>` | none | Bundle fixed-string (`git grep -F -e`) repo-wide reference hits for `<pattern>` inside `## Interaction Surface & Repo-Wide References` (repeatable; rejects empty, whitespace, NUL, and newline `\n`/`\r` patterns). Mutually exclusive with `--baseline`. |
| `--no-auto-refs` | `false` | Disable automatic changed-symbol reference lookups (still honors explicit `--grep` patterns). Mutually exclusive with `--baseline`. |
| `--no-skills` | `false` | Skip embedded `## Live Repo-Context Packet`, `## Per-Task Focus Overlay`, 4-tier `## Recommended Specialist Bindings`, and `## Tailored Specialist Actions` in the handoff bundle, omit `live_repo_context`, and set `specialist_routing` to `null` in JSON output. |
| `--no-prescreens` | `false` | Skip only the diff-scoped static pre-screens (`secret_scan`, `python_compat`, advisory `perf_prescreen`, advisory `dedup_prescreen`) while keeping all other pre-sweep checks active; unconditional secret redaction across rendered bundle and JSON text remains active. Mutually exclusive with `--baseline`. |
| `--run-tests` | `false` | Strictly opt-in execution of `[stewardkit.tests].command` (or `--test-cmd`) directly via shell-free `os/exec`, capturing up to the last `16 KiB` of output into `## Verification & Test Run` (tracking streaming evicted-byte PEM/PGP header/footer state across `tailBuffer`'s eviction seam via `prescreens.SanitizeSubprocessErrorTextWithPEMState` so private-key bodies remain redacted even when opening headers were evicted) and appending a `test_suite` check. Never auto-runs without this flag. |
| `--test-cmd <cmd>` | configured `[stewardkit.tests].command` | Explicit test command string (parsed via Windows-portable shell-free argv splitting, executed directly via `os/exec`) overriding `[stewardkit.tests].command`. Requires `--run-tests`. |
| `--test-timeout <sec>` | `300` | Timeout in seconds for `--run-tests` execution (positive integer). |
| `--out <file>` | none | Atomically write the rendered Frozen Review Handoff Bundle Markdown to `<file>` (rejects empty/whitespace paths, directories, symlink/junction leaves, symlink loops, and any symlink/junction traversed inside the repo; creates missing parent dirs). |
| `--skip-checks` | `false` | Skip the folded pre-sweep Bar gates and diff-scoped static pre-screens (including `secret_scan`, whereas `--no-prescreens` skips only the static pre-screens), leaving `checks: []` (unless `--run-tests` appends `test_suite` or `--pre-commit` fails `prior_findings`, e.g., on a symlinked or unreadable findings ledger) and annotating the bundle; unconditional secret redaction across rendered bundle and JSON text remains active. |
| `--freeze` | `false` | Acquire the external zero-footprint sweep freeze lockfile (`active_freeze.json` under `$XDG_STATE_HOME/stewardkit/repos/<repo-id>/sweeps/` or Windows `%LOCALAPPDATA%`, honoring `--home`) while reviews run so `stewardkit hooks guard` physically blocks repo writes and mutating `git` commands until `--unfreeze`. Requires a clean working tree and skips freeze acquisition when any pre-sweep check fails or exit code `3` (`pause_required == true`) triggers so a pause never strands an active lockfile; mutually exclusive with `--unfreeze`, `--pre-commit`, `--baseline`, and `--scope`. |
| `--unfreeze` | `false` | Release the external sweep freeze lockfile (`active_freeze.json`) for the repository (`action` is `"released"` or `"already_unfrozen"`). Mutually exclusive with `--freeze`, `--pre-commit`, `--baseline`, `--simplify`, `--scope`, `--out`, `--prev-sha`, `--arch-spec`, and `--no-arch-spec`. |
| `--home <dir>` | current home | Override user home directory for user-config and specialist skill resolution. |
| `--cache-dir <dir>` | OS cache dir | Override external tailored-specialist cache base directory across standard, `--pre-commit`, `--simplify`, and `--baseline` modes. |
| `--json` | `false` | Emit structured JSON summary (omits raw `diff_text`, `incremental_diff_text`, and `bundle_markdown`; pass `--out <file>` to write the bundle). |

#### Exit Codes

- **`0`**: All executed pre-sweep checks (including folded Bar gates and opt-in `test_suite`) returned `PASS` or advisory `WARN`, `pause_required` is `false`, and bundle generation succeeded.
- **`1`**: At least one check returned `FAIL`, or a fatal error occurred (`SweepPrepError`, `ConfigError`, `MarkerError`, invalid/excluded/non-git/unborn-HEAD repo (outside `--pre-commit`), unresolvable/invalid `--base` or `--prev-sha`, incompatible `--simplify`/`--scope`/`--baseline`/`--pre-commit`/`--prev-sha`/`--arch-spec`/`--no-arch-spec` flag combinations, fail-closed `--scope` containment/existence errors, invalid `--grep`/`--test-cmd`/`--test-timeout`, missing test command under `--run-tests`, or unsafe/unwritable `--out`).
- **`2`**: CLI usage error (combining `--arch-spec` with `--no-arch-spec`, or passing an empty/whitespace `--arch-spec` value).
- **`3`**: Specialist pause required (`pause_required == true`, including fail-closed `invalid_repo_skill`, under `orchestration_mode != "single-agent"`).

#### Pre-Sweep Checks (Standard Checks Skipped Under `--skip-checks`)

| # | Check | Status Semantics |
| --- | --- | --- |
| 1 | `disk_space` | Free space on `hygiene.disk_check_path` (or repo root) vs. `hygiene.min_free_disk_gb`. |
| 2 | `repo_sync` | Project Mode: runs `installer.SyncRepo` in check-only mode on shared `.stewardkit.toml` (ignoring local and user config layers). Global Mode: `PASS` (`skipped`). |
| 3 | `tests_parity` | Project Mode: runs `doctor.CheckTestsParity` (1:1 parity + universal 27-language doc-reader scan) when `bar.require_tests_doc_parity = true`; when `bar.require_tests_doc_parity = false`, still runs the universal 27-language doc-reader scan (`testparity.FindDocReaderTests`; `FAIL` on doc-reader violations or parse errors) whenever `tests.check_doc_readers = true`, skipping cleanly (`PASS`) when `tests.check_doc_readers = false`. Global Mode: runs the same universal 27-language doc-reader scan (`FAIL` on violations/parse errors; `PASS` skipped if `tests.check_doc_readers = false`). |
| 4 | `git_hygiene` | Staged `git.blocked_staged_globs`, tracked/unignored `.stewardkit.local.toml`, and dirty default-branch checks. |
| 5 | `protected_files` | Folded `check-bar` gate: Project Mode checks committed `merge-base..HEAD` and staged/working-tree changes against `bar.protected_files` (`FAIL` unless `--allow-protected` downgrades to `WARN`). Global Mode: `PASS` (`skipped`). |
| 6 | `blocked_new_globs` | Folded `check-bar` gate: Project Mode blocks newly added files (committed `merge-base..HEAD`, staged, untracked, or intent-to-add) matching `bar.blocked_new_globs` with ordered `!` negations via `doublestar/v4` (`FAIL` unless `--allow-protected` downgrades to `WARN`). Global Mode or empty list: `PASS` (`skipped`). |
| 7 | `ratchet_no_growth_globs` | Folded `check-bar` gate: Project Mode enforces net-zero or net-negative line growth (and blocks binary additions/modifications) deterministically via `git diff --numstat` on files matching `bar.ratchet_no_growth_globs` with ordered `!` negations (`FAIL` unless `--allow-protected` downgrades to `WARN`). Global Mode or empty list: `PASS` (`skipped`). |
| 8 | `no_test_figures_in_docs` | Folded `check-bar` gate: Project Mode scans `docs.tests` and diff-added non-exempt `.md` lines for concrete test figures when `bar.no_test_figures_in_docs = true` (`FAIL` on violations; `PASS` skipped if `docs.tests` is absent and `bar.require_tests_doc_parity = false` with no diff-added violations, or `WARN` if absent when parity is enabled). Global Mode: `PASS` (`skipped`). |
| 9 | `specialist_generated_at` | Folded `check-bar` gate: Project Mode with `specialists.storage = "repo"` inspects modified existing `<repo_dir>/<domain>/SKILL.md` files and fails closed (`FAIL`) if `generated_at` changed without a Markdown body edit or if the Markdown body changed without updating `generated_at` (never bypassed by `--allow-protected`). Skips cleanly with `PASS` for newly added or deleted specialists, `storage = "cache"`, Global Mode, or non-git directories. |
| 10 | `repo_specialists_fresh` | Folded `check-bar` gate: Project Mode with `specialists.storage = "repo"` validates all `<repo_dir>/*/SKILL.md` files fail-closed across Gates A–E plus `stale_version` and `stale_fingerprint` (ignoring 30-day `stale_ttl`; never bypassed by `--allow-protected`). Skips cleanly with `PASS` for `storage = "cache"`, Global Mode, or when no repo specialists exist. |
| 11 | `intent_propagation` | Folded `check-bar` gate: Project Mode git repositories verify same-turn propagation when `docs.intent` changes across `<base>..HEAD` or the working tree (supporting both single-file and `--team` directory-mode `docs.intent` / `docs.how_it_works` layouts)—returning `FAIL` if neither existing `README.md` nor `docs.how_it_works` was updated in the same diff, advisory `WARN` if only one of the two existing targets was updated, and `PASS` when all existing targets were updated, neither target exists in the repo, `docs.intent` is unchanged, or in Global Mode / non-git / unborn-`HEAD` repos. |
| 12 | `global_zero_footprint` | Folded `check-bar` gate: Global Mode only (`PASS` skipped in Project Mode). Fails closed (`FAIL`) if any StewardKit repo-footprint artifact (`.stewardkit.toml`, `.stewardkit/specialists/`, `docs/findings.md`, `docs/nits/`, or managed `<!-- stewardkit:start -->` markers) was newly introduced in the repository. |
| 13 | `unconfirmed_intent` | Folded `check-bar` gate: Project Mode scans `docs.intent` for unconfirmed `(Inferred — confirm)` tags, emitting advisory `WARN` in `sweep-prep` (`PASS` when clean or in Global Mode). |
| 14 | `real_cases_only` | Folded `check-bar` gate: active when `bar.real_cases_only = true`, verifying real-case provenance markers in changed tests / `docs.tests` (`FAIL` on missing provenance; `PASS` skipped when disabled). |
| 15 | `findings_hygiene` | Validates active findings ledger structural integrity across Project Mode (when `docs.findings` is enabled) and Global Mode `external` (duplicate IDs, unknown statuses, malformed rows, mixed active branches, missing drop reasons, deleted committed `Dropped` rows; `FAIL` on integrity errors, `PASS` when clean or skipped in `light` profile, Global `chat`, `excluded`, or when disabled). |
| 16 | `non_convergence` *(conditional, emitted after `findings_hygiene` when present)* | Inspects the active findings ledger for 2+ consecutive review rounds modifying the same file and **fails closed (`FAIL`)** by default in `sweep-prep` to force an owner design check-in before continuing loops (`--ack-non-convergence` downgrades `FAIL` to advisory `WARN` after an owner check-in where the coordinator diagnoses converging vs. oscillating findings and presents early-exit options upfront—(1) clarify threat-model/scope boundary in `docs.intent` + `AGENTS.md` and prune out-of-boundary complexity, (2) simpler monotonic invariant or vetted dependency, or (3) bounded final patch with hard-stop ceiling; `PASS` when clean; `doctor`, `check-bar`, and `findings list` keep `non_convergence` as non-blocking `WARN` for CI). |
| 17 | `working_tree` | `PASS` when working tree is clean (and always `PASS` in `--pre-commit` mode, reporting uncommitted file count); advisory `WARN` in `--baseline` or when `--allow-dirty` is passed for diff-scoped preview bundles (never bypassing `--freeze`); **`FAIL`** by default in standard diff-scoped mode when uncommitted/untracked paths exist. |
| 18 | `branch_target` | `PASS` on a feature branch or detached `HEAD` (and always `PASS` on any branch under `--baseline` or `--simplify --scope`); **`FAIL`** by default when currently on the base or `git.default_branch` during diff-scoped runs (advisory `WARN` in `--pre-commit`). |
| * | `prior_findings` *(when `--pre-commit`)* | Loads the active findings ledger via `findings.ListFindings` to populate `## Prior Findings Regression Checklist` (`PASS` when loaded cleanly or absent; advisory `WARN` when `followup_checkin_required` or `missing_drop_reasons` are triggered; `FAIL` on ledger containment/read errors). |
| 19 | `secret_scan` *(diff-scoped; skipped on zero-change exit, `--no-prescreens`, or `--skip-checks`)* | Static secret/credential pre-screen on non-exempt added diff lines (`FAIL` on PEM private keys, high-confidence provider tokens, or non-placeholder URL credentials with mandatory redaction in terminal, JSON, and rendered handoff bundles; zero inline ignore bypasses; stays active even when `bar.security_audit = false` or `bar.security_audit_mode = "off"`; unconditional secret redaction across rendered bundle and JSON text remains active even when skipped; `PASS` when clean). |
| 20 | `python_compat` *(diff-scoped; skipped on zero-change exit, `--no-prescreens`, or `--skip-checks`)* | Parses `[project].requires-python` from a target Python repository's `pyproject.toml` and statically checks changed `.py` files in pure Go (PEP 701 f-string backslash/same-quote checks for `<3.12`, PEP 695 `type`/generics, PEP 654 `except*`; zero Python runtime required; `FAIL` on syntax incompatibilities; `PASS` when compatible or skipped with no `requires-python` / no changed `.py` files). |
| 21 | `perf_prescreen` *(diff-scoped; skipped on zero-change exit, `--no-prescreens`, or `--skip-checks`)* | Advisory (`WARN`-only, never `FAIL`) static performance pre-screen on non-test/non-doc source diffs flagging nested-quantifier ReDoS regexes, unbounded whole-file reads without nearby size guards, pure-Go Python scope/call analysis for hot-loop calls (`perf_hot_loop_call`) and `async def` blocking I/O (`perf_async_blocking_io`), and extension/glob-scoped rules across all 27 languages + 9 companion formats (`perf_web_render_blocking`, `perf_web_img_dimensions`, `perf_web_layout_thrash`, `perf_mobile_main_thread_block`, `perf_desktop_sync_ipc`, `perf_game_frame_hotspot`, `perf_data_antipattern`, `perf_async_blocking_io`, `perf_lang_antipattern`); escalates `performance_audit_required = true` (`category = "perf_prescreen"`) and resolves active **8 Performance Audit Domains** (`performance_domains` + **Audit Focus Areas** checklist) when findings occur (`PASS` skipped when `bar.performance_audit = false` or `bar.performance_audit_mode = "off"`, unless forced via `--force-performance-audit`, or `PASS` when clean). |
| 22 | `dedup_prescreen` *(diff-scoped; skipped on zero-change exit, `--no-prescreens`, or `--skip-checks`)* | Advisory (`WARN`-only, never `FAIL`; never escalates `performance_audit_required`) pure-Go Type-1 exact (`dedup_type1_exact`) and Type-2 token-normalized (`dedup_type2_normalized`) diff-vs-diff, same-file, and diff-vs-repo duplication detector across separate production (`simplify.min_lines = 8`) and test (`simplify.test_min_lines = 15`) partitions (`simplify.min_tokens = 50`; honors `[stewardkit.simplify].dedup_prescreen`, `simplify.ignore_globs`, and `bar.exempt_review_files` with mandatory secret redaction); feeds `simplify_triggers` and escalates `simplify_required = true` when findings occur and `simplify.auto_sweep = true` (`PASS` skipped when `simplify.dedup_prescreen = false`, or `PASS` when clean). |
| * | `test_suite` *(when `--run-tests`)* | `PASS` when the opt-in test command exits `0`; `FAIL` on non-zero exit code or timeout (`--test-timeout`). |

#### JSON Output Fields (`--json`)

- **Diff-scoped / `--pre-commit` / `--simplify [repeatable --scope <path>]` mode:** `ok`, `mode`, `orchestration_mode`, `repo`, `git_toplevel`, `branch`, `base_ref`, `base_sha`, `head_sha`, `merge_base`, `prev_sha`, `non_exempt_tree_hash`, `diff_sha256`, `freeze_active`, `freeze_path` *(omitted when not frozen)*, `required_review_passes` *(non-nil `[]`, listing all required passes such as `code-review`, triggered or CLI-forced `security-audit`/`performance-audit`/`refactoring`/`verifier`/`release-manager`, and `triage` when `profile != "light"`; always empty on `zero_change_exit = true` even when `--force-security-audit`, `--force-performance-audit`, `--force-verifier-audit`, or `--force-release-audit` is passed, matching Markdown and `sweep-verify`)*, `dirty`, `dirty_files`, `checks` (`[{name, status, detail}]`), `reviewable_files` (`[{status, path, old_path}]`), `exempt_files` (`[{status, path, old_path}]`), `diff_stat`, `diff_bytes`, `incremental_diff_stat`, `incremental_diff_bytes`, `security_audit_enabled`, `security_audit_required`, `security_triggers` (`[{category, path, reasons}]`), `performance_audit_enabled`, `performance_audit_required`, `performance_domains`, `performance_triggers` (`[{category, path, reasons}]`), `verifier_audit_enabled`, `verifier_audit_required`, `verifier_triggers` (`[{category, path, reasons}]`), `release_audit_enabled`, `release_audit_required`, `release_triggers` (`[{category, path, reasons}]`), `interaction_refs` (`[{query, source, matches, truncated, timed_out}]`), `live_repo_context` *(omitted under `--no-skills` or zero-change exit)*, `specialist_routing` (`{domains, unmatched_domains, require_specialist_skills, recommended_specialist_catalog, pause_required, orchestration_mode, tailor_missing, storage, min_match_score, tailor_required_domains, coordinator_model_routing?, coordinator_recommendation?, tier_map?}` or `null`), `test_result` (`{command, exit_code, passed, timed_out, duration_sec, output_excerpt, truncated}` or `null`), `prescreen_findings` (`[{category, rule_id, severity, path, line, summary, snippet}]`), `zero_change_exit`, `bundle_path`, `architect_spec` *(metadata + `present`, `source`, `path`, `branch`, `revision`, `updated_at`, `spec_sha256`, `owner_checkin_required`, `owner_checkin_reasons`, `revisions`, `truncated`, omitted when absent/skipped)*, `simplify_enabled` (`simplify.auto_sweep || --simplify`; always `false` in `--pre-commit`), `simplify_required` (`true` when `--simplify` is set or `auto_sweep = true` detects diff candidates), `simplify_triggers` *(redacted trigger strings, non-nil `[]`)*, plus (when `--pre-commit`) `pre_commit` (`true`), `sibling_surface` (`[{directory, touched_files, sibling_files, truncated?}]`), and `prior_findings` (`{exists, storage_mode, file, open_count, closed_count, open_followup_count, dropped_count, followup_checkin_required, missing_drop_reasons, items}`), and (when `--simplify` or auto-triggered `simplify_required = true`) `simplify_mode` (`true` only for explicit `--simplify`), `simplify_scope` (`"diff" | "paths"`), `simplify_scope_paths` *(explicit `--simplify` only; validated repo-relative paths for `"paths"`, else `[]`)*, `owner_checkin_required` *(explicit `--simplify` only; `false` for `"diff"`, `true` for `"paths"`)*, and `simplify_report` (`{scope_kind, scope_paths, scanned_files, scanned_file_count, total_repo_files_scanned, truncated, clone_clusters, complexity_hotspots, unused_helper_candidates, redundancy_patterns}`, where every `unused_helper_candidates[]` item includes `verify_before_deleting: true` and `note`, all slices serialize as non-nil `[]`, and all snippets/reasons/summaries/notes are redacted unconditionally).
- **Unfreeze mode (`--unfreeze`):** `ok`, `mode`, `active` (`false`), `action` (`"released"` or `"already_unfrozen"`), `freeze_path` *(optional)*, `state` *(omitted when unfrozen)*.
- **Baseline mode (`--baseline [--simplify]`):** `ok`, `baseline` (`true`), `mode`, `orchestration_mode`, `repo`, `git_toplevel`, `branch`, `head_sha`, `dirty`, `dirty_files`, `checks` (`[{name, status, detail}]`), `total_tracked_files`, `excluded_files_count`, `total_bytes`, `max_bytes`, `chunk_count`, `security_audit_enabled`, `security_audit_required`, `performance_audit_enabled`, `performance_audit_required`, `performance_domains`, `live_repo_context` *(omitted under `--no-skills`)*, `chunks` (`[{index, subsystem, files, total_bytes, oversized, security_audit_required, security_triggers, performance_audit_required, performance_triggers, specialist_routing}]`), `test_run` (`{command, exit_code, passed, timed_out, duration_sec, output_excerpt, truncated}` or `null`), `bundle_path`, plus (when `--simplify`) `simplify_mode` (`true`), `simplify_scope` (`"baseline"`), `simplify_scope_paths` (`[]`), `owner_checkin_required` (`true`), `simplify_report`, and top-level `specialist_routing` (`refactoring` + conditional `triage`).

### 11. `stewardkit skills {list, blueprints, match, tailor-brief, validate, promote, cache, sync-metadata}`

Discover, inspect blueprints/presets, match, tailor-brief, validate, promote, cache-manage, and metadata-sync specialist skills across enabled harnesses' flat (`<skills_dir>/<skill>/SKILL.md`) and 2-level nested (`<skills_dir>/<category>/<skill>/SKILL.md`) directories as well as StewardKit's external tailored-skill cache and opt-in Project Mode `specialists.repo_dir` store. Discovery excludes hidden directories and managed `steward-*` skills by default, deduplicates canonical symlinked `SKILL.md` paths across harnesses, guards against symlinks/junctions, FIFOs, non-regular, and oversized files, surfaces `require_specialist_skills`, `pause_required`, `recommended_specialist_catalog`, and `recommended_model_tier`/`recommended_effort` metadata, and never copies global skills into repositories.

#### `stewardkit skills blueprints`

Read-only CLI listing all **38** canonical embedded SDLC blueprints (filterable by `--kind role|stack|sdlc`) with `domain`, `kind`, `role`, `write_authority`, `mission`, `recommended_model_tier`, `recommended_effort`, `min_model_tier`, `min_effort`, and 5-state live repo status (`repo` | `installed` | `cache` | `invalid` | `blueprint_only`), or listing all **7** named `/swarm` SDLC playbook presets (`discovery`, `design-to-build`, `launch-readiness`, `compliance-review`, `incident-response`, `arena`, `full-sdlc`) via `--presets`. Fails closed on `--kind` + `--presets`, unknown `--kind`, nonexistent `--repo`, and `ModeExcluded`, and never reads `.stewardkit/specialists/` in Global Mode.

| Flag | Default | Description |
| --- | --- | --- |
| `--repo <dir>` | `.` | Target repository directory (walks upward to nearest `.stewardkit.toml`). |
| `--cache-dir <dir>` | OS cache dir | Override external tailored-specialist cache base directory. |
| `--kind role\|stack\|sdlc` | all (`38`) | Filter blueprints by kind (`role`, `stack`, or `sdlc`; mutually exclusive with `--presets`). |
| `--presets` | `false` | List all 7 named `/swarm` SDLC playbook presets with phases and domain crews (mutually exclusive with `--kind`). |
| `--home <dir>` | current home | Override user home directory. |
| `--json` | `false` | Emit structured JSON output (non-nil `[]` slices, HTML-unescaped, redacted). |

#### `stewardkit skills list [repo]`

List discovered user-level specialist skills across configured (or explicitly selected) harnesses.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Target repository directory (walks upward to nearest `.stewardkit.toml` for harness, `require_specialist_skills`, and catalog settings). |
| `--harness <id>` | configured harnesses | Filter to specific harness ID(s) (repeatable or comma-separated; overrides configured harnesses). |
| `--home <dir>` | current home | Override user home directory (sandboxed; ignores out-of-home ambient env vars). |
| `--include-managed` | `false` | Include `stewardkit`'s managed workflow skills (`steward-*`). |
| `--json` | `false` | Emit structured JSON inventory. |

#### `stewardkit skills match [<query ...> | --from-diff [--base <ref>] | --preset <name> [--domain <slug>...]]`

Deterministically rank installed specialist skills matching a task/domain query, resolve an entire `/swarm` multi-discipline crew via `--preset <name>` and/or repeatable `--domain <slug>`, or automatically infer domains from non-exempt changed files in `<base>..HEAD` plus the working tree via `--from-diff` (always excludes managed `steward-*` skills). In `--from-diff` and `--preset`/`--domain` modes, each domain resolves through StewardKit's **4-tier specialist precedence** plus `coordinator` (`role = "lead"`) self-recommendation, `model_tier`/`effort`, `write_authority`, and configured `tier_map` entries (filterable via `--harness` / `STEWARDKIT_HARNESS`). Mutating presets (`design-to-build`, `launch-readiness`, `arena`, `full-sdlc`) automatically append `git-workflow` when `orchestration_mode != "single-agent"` and omit it under `single-agent`.

| Flag | Default | Description |
| --- | --- | --- |
| `query` | *(required unless `--from-diff`, `--preset`, or `--domain`)* | Task or domain query (one or more quoted or unquoted words; mutually exclusive with `--from-diff`, `--preset`, and `--domain`). |
| `--from-diff` | `false` | Infer domains across all 27 supported languages + 9 companion format families (including `coordinator`, `code-review`, `security-audit`, `performance-audit`, `verifier`, `release-manager`, `git-workflow`, `triage`, and supporting roles `architect`/`researcher`/`debugger`/`specialist-author`, while keeping `auditor` and all 8 `sdlc` domains strictly on-demand) from non-exempt changed files in `<base>..HEAD` and the working tree. Mutually exclusive with positional `query`, `--preset`, and `--domain`. |
| `--preset <name>` | none | Resolve a named `/swarm` SDLC playbook preset (`discovery`, `design-to-build`, `launch-readiness`, `compliance-review`, `incident-response`, `arena`, `full-sdlc`) in one call (composable with `--domain` and `--harness`; mutually exclusive with positional `query`, `--from-diff`, and `--base`). |
| `--domain <slug>` | none | Repeatable/comma-separated specialist domain slug(s) (`<= 38`, validated via `ValidateDomainSlug`, rejecting empty/blank tokens; composable with `--preset` and `--harness`; mutually exclusive with positional `query`, `--from-diff`, and `--base`). |
| `--base <ref>` | configured `git.default_branch` | Base git ref for `--from-diff` (inferred in Global Mode; requires `--from-diff`). |
| `--prev-sha <sha>` | none | Previous sweep commit SHA for `--from-diff` (enables `debugger` auto-routing and Round 2+/3+ coordinator escalation via `CoordinatorEscalationSignals`; requires `--from-diff`). |
| `--round <int>` | `0` | Current sweep round number for `--from-diff` (wires `CoordinatorEscalationSignals.Round` for `debugger` auto-routing and coordinator escalation; requires `--from-diff`). |
| `--same-spot-conflict` | `false` | Signal a same-spot conflict resolution for `--from-diff` coordinator escalation (requires `--from-diff`). |
| `--kept-security-findings` | `false` | Signal kept security findings for `--from-diff` coordinator escalation (requires `--from-diff`). |
| `--repo <dir>` | `.` | Target repository directory (walks upward to nearest `.stewardkit.toml`). |
| `--limit <int>` | `5` (`3` with `--from-diff` / crew mode) | Maximum number of ranked matches to return per query/domain (must be `>= 1`). |
| `--harness <id>` | `STEWARDKIT_HARNESS` or configured harnesses | Filter installed-skill discovery and rendered `tier_map` entries to specific canonical harness ID(s) (repeatable or comma-separated; fails closed on blank/unknown tokens). |
| `--home <dir>` | current home | Override user home directory. |
| `--cache-dir <dir>` | OS cache dir | Override external tailored-specialist cache base directory when running with `--from-diff` or `--preset`/`--domain`. |
| `--json` | `false` | Emit structured JSON ranked matches, diff-scoped routing, or phased `/swarm` crew payload. |

#### `stewardkit skills tailor-brief`

Render a deterministic Specialist Author brief grounded in the repository's live stack manifests, workflow policy/rules context, SHA-256 stack & rules fingerprints, one of StewardKit's **38** embedded canonical domain blueprints (**15** workflow roles: `coordinator`, `code-review`, `security-audit`, `performance-audit`, `triage`, `refactoring`, `verifier`, `release-manager`, `architect`, `specialist-author`, `debugger`, `researcher`, `documentation`, `git-workflow`, `auditor`; **15** stack/craft domains: `systems-cli`, `ai-ml`, `api-design`, `desktop`, `data-engineering`, `accessibility`, `observability`, `prompt-engineering`, `backend`, `frontend`, `database`, `mobile`, `game-dev`, `devops`, `testing`; **8** on-demand SDLC domains: `product-owner`, `business-analyst`, `compliance-privacy`, `ux-designer`, `project-manager`, `data-analyst`, `devrel-gtm`, `support-ops`) or custom-domain rubric, `recommended_model_tier`/`recommended_effort` authoring instructions, the **`generated_at` body-only hard rule**, and optional task/diff focus overlay. Fails closed in `excluded` mode or when requesting `--storage repo` in Global Mode.

| Flag | Default | Description |
| --- | --- | --- |
| `--domain <slug>` | *(required)* | Specialist domain slug (`^[a-z0-9][a-z0-9-]{0,63}$`, rejecting reserved Windows device names and `steward-*` managed skill names; e.g., `backend`, `security-audit`, `payments-billing`). |
| `--repo <dir>` | `.` | Target repository directory (walks upward to nearest `.stewardkit.toml`). |
| `--base <ref>` | best-effort `git.default_branch` | Base git ref for collecting changed diff files (non-git repos succeed gracefully when omitted; explicit `--base` fails closed if unresolvable). |
| `--file <path>` | none | Explicit changed file path(s) to include in the focus overlay (repeatable or comma-separated; merged and deduplicated with diff files). |
| `--task <text>` | `""` | Optional active task description for the focus overlay. |
| `--storage cache\|repo` | configured `specialists.storage` | Override storage mode (`cache` or `repo`; `repo` requires Project Mode and fails closed in Global Mode). |
| `--home <dir>` | current home | Override user home directory for user-config and external cache path resolution. |
| `--cache-dir <dir>` | OS cache dir | Override external tailored specialist cache base directory. |
| `--out <file>` | stdout | Safely write rendered brief Markdown to `<file>` (refuses empty paths, symlinks/junctions, and unsafe paths) and print a summary table instead of raw Markdown. |
| `--json` | `false` | Emit structured brief metadata, context packet, blueprint, and Markdown as JSON. |

#### `stewardkit skills validate [<path>]`

Deterministically validate a single tailored `SKILL.md` file—or batch-validate every specialist in Project Mode repository storage (`--all-repo`) or external cache storage (`--all-cache [--cache-dir <dir>]`) inside `os.Root`—across StewardKit's five validation gates (rejecting symlinks/junctions, FIFOs/non-regular files, `..` hops across symlinks, oversized files, and invalid UTF-8): **(A)** strict YAML frontmatter & metadata via `go.yaml.in/yaml/v4` (`yaml.Node`, zero alias expansion, plus optional `recommended_model_tier`/`recommended_effort` with anti-weakening minimum-floor checks and freshness against live repo fingerprints/TTL when repo context is enabled), **(B)** CommonMark fence-aware required H2 section structure, **(C)** section/body depth & anti-stub placeholder rejection, **(D)** embedded secret rejection, live repository stack-grounding verification, and core-specialist Hard-Blocker synchronization (`missing_hard_blocker` requiring all 13 core specialist domains—`backend`, `systems-cli`, `coordinator`, `architect`, `auditor`, `verifier`, `specialist-author`, `debugger`, `code-review`, `security-audit`, `triage`, `refactoring`, `testing`—to mirror every `(Hard Blocker)` heading in unmanaged `AGENTS.md` extracted via `skills.ExtractHardBlockerHeadings`), and **(E)** linear-time bounded fail-closed clause-prohibitor anti-weakening / anti-poisoning security checks (covering all 15 `readOnlyWorkflowDomains` while keeping `coordinator` out of `readOnlyWorkflowDomains` and scanning it under universal anti-weakening rules; zero English-prose NLP regexes for `unslop`/`no-comments`). Gate E is a fast, deterministic, linear-time static defense-in-depth guardrail against prompt injection, Hard-Ban or standing-rule weakening, and piped shell payloads—designed to complement human and PR review for repo-stored team specialists rather than act as a full POSIX shell interpreter or semantic NLP firewall; semantic English double-negation inversions and multi-verb English grammar heuristics are **blocked non-goals** handled by human and PR review rather than static NLP expansion (see [`docs/intent.md`](intent.md)). In YAML frontmatter, Gate E2 rejects any HTML comment delimiter (`<!--` or `-->`) outright across both raw frontmatter lines and YAML-decoded frontmatter scalars (`decodedFrontmatterValues`) with `poisoned_comment`, closing YAML-escaped (`\u003c!--`, `\x3c!--`) and cross-slot comment-splitting bypasses, while Gate E3 also scans CR-only (`\r`) decoded frontmatter scalars. In Markdown bodies, benign HTML comments (such as `` `<!-- stewardkit:start -->` ``) whose body contains no anti-poisoning directive remain allowed, while Gate E2 scans body `<!-- ... -->` (and unclosed trailing `<!-- ...`) HTML comments fail-closed (`poisoned_comment`, negation disabled) and Gate E3 stitches multiline and comment-only-line body HTML comments across physical lines and wrapped paragraphs. For repo-stored specialists (`storage = "repo"`), `generated_at` body-only update compliance across diffs is additionally enforced deterministically by the `specialist_generated_at` gate in `check-bar`, `sweep-prep`, and native `pre-commit`/`pre-push` Git hooks.

| Flag | Default | Description |
| --- | --- | --- |
| `path` | *(required unless `--all-repo` or `--all-cache`)* | Path to a single tailored `SKILL.md` file to validate (mutually exclusive with `--all-repo` and `--all-cache`). |
| `--domain <slug>` | inferred from frontmatter | Expected specialist domain slug for single-file validation (fails validation on mismatch; mutually exclusive with `--all-repo` / `--all-cache`). |
| `--repo <dir>` | `.` | Repository directory for live stack-grounding, freshness, and batch store discovery (walks upward; fails closed in `excluded` mode unless single-file `--no-repo` is passed). |
| `--no-repo` | `false` | Skip repository stack-grounding and freshness checks in single-file mode (all structural, depth, secret, and anti-poisoning gates remain enforced; mutually exclusive with `--all-repo` / `--all-cache`). |
| `--strict-fingerprint` | `false` | Escalate stale version, fingerprint, or TTL against `--repo` from advisory warning to validation error (exit `1`). |
| `--all-repo` | `false` | Batch-validate all Project Mode repo-stored specialists under `specialists.repo_dir` via root-confined `os.Root` traversal (requires Project Mode; fails closed in `excluded` and Global modes; mutually exclusive with `<path>`, `--all-cache`, `--domain`, `--no-repo`, and `--cache-dir`). |
| `--all-cache` | `false` | Batch-validate all external cached specialists for the target repository via root-confined `os.Root` traversal (fails closed in `excluded` mode; mutually exclusive with `<path>`, `--all-repo`, `--domain`, and `--no-repo`). |
| `--cache-dir <dir>` | OS cache dir | Override external tailored specialist cache base directory (valid only with `--all-cache`). |
| `--home <dir>` | current home | Override user home directory for user-config and external cache resolution. |
| `--json` | `false` | Emit structured single-file or batch validation results as JSON. |

#### `stewardkit skills promote <domain|path>`

Validate and promote a tailored specialist skill (selected by domain slug from the tailored store or by explicit `SKILL.md` file path) to user-level global harness skill directories (`--to global`) or Project Mode repository storage (`--to repo`). Runs mandatory fail-closed 5-gate validation before writing, stamps `promoted_from` and `promoted_at` YAML frontmatter provenance, refuses overwriting existing destinations unless `--force` is passed, blocks reserved `steward-*` names on global promotion, and fails closed in `excluded` mode or on `--to repo` in Global Mode.

| Flag | Default | Description |
| --- | --- | --- |
| `domain\|path` | *(required)* | Domain slug in the tailored store, or explicit path to a `SKILL.md` file (cannot combine an explicit file path with `--storage`). |
| `--to global\|repo` | `global` | Promotion destination: user-level global harness directories (`global`) or Project Mode `specialists.repo_dir` (`repo`). |
| `--repo <dir>` | `.` | Target repository directory (walks upward to nearest `.stewardkit.toml`). |
| `--storage cache\|repo` | configured `specialists.storage` | Source store override (`cache` or `repo`) when promoting by domain slug (rejected with an explicit file path source). |
| `--harness <id>` / `--harnesses <id>` | configured or detected harnesses | Target harness ID(s) for `--to global` (repeatable or comma-separated; `--harnesses` is an alias for `--harness`). |
| `--home <dir>` | current home | Override user home directory for source cache, global promotion paths, and config resolution. |
| `--cache-dir <dir>` | OS cache dir | Override external tailored specialist cache base directory. |
| `--force` | `false` | Overwrite an existing destination `SKILL.md` instead of failing closed. |
| `--dry-run` | `false` | Run validation and plan promotion actions (`would_promote` / `would_overwrite`) without writing files. |
| `--json` | `false` | Emit structured promotion results as JSON. |

#### `stewardkit skills cache [list | prune | clear]`

Inspect, prune, or clear cached tailored specialist skills for a repository (defaults to `list` when invoked without a subcommand). All cache subcommands operate strictly on the external cache store (never mutating repository files), skip symlinks safely, and fail closed in `excluded` mode.

- **`list`** *(default)*: Lists cached tailored skills for the repository alongside their freshness classification (`fresh`, `stale_version`, `stale_fingerprint`, `stale_ttl`, `invalid`) and per-state summary counts.
- **`prune`**: Removes stale and invalid cached tailored skills for the repository while keeping `fresh` skills intact.
- **`clear`**: Removes all cached tailored skills for the repository without touching repository files.

| Flag | Default | Description |
| --- | --- | --- |
| `--repo <dir>` | `.` | Target repository directory (walks upward to nearest `.stewardkit.toml`; persistent across `list`, `prune`, and `clear`). |
| `--home <dir>` | current home | Override user home directory for user-config and external cache path resolution (persistent across subcommands). |
| `--cache-dir <dir>` | OS cache dir | Override external tailored specialist cache base directory (persistent across subcommands). |
| `--json` | `false` | Emit structured cache results as JSON (persistent across subcommands). |

#### `stewardkit skills sync-metadata [repo]`

Deterministically synchronize YAML frontmatter `stewardkit_version`, `stack_manifest_hash`, and `rules_hash`—backfilling missing `recommended_model_tier` and `recommended_effort` from canonical embedded blueprints and safely auto-bumping any valid single-line tier/effort strictly below `DomainMinFloor` up to the domain's minimum floor while failing closed on malformed/vendor values and preserving valid above-floor customizations—across Project Mode `<repo_dir>/*/SKILL.md` team specialists in pure Go while strictly preserving `generated_at`, other frontmatter keys, line endings, and Markdown bodies verbatim (and failing closed on Gate D `missing_hard_blocker` across the 13 core specialist domains). Enforces `os.Root` repository containment and symlink/junction blocking, writes atomically with full byte-snapshot rollback on mid-transaction write failure, and fails closed in `excluded` mode, Global Mode, or when `specialists.storage != "repo"`.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Target repository directory (walks upward to nearest `.stewardkit.toml`). |
| `--home <dir>` | current home | Override user home directory for user-config resolution. |
| `--dry-run` | `false` | Preview which specialist files would be updated or unchanged without writing files. |
| `--json` | `false` | Emit structured sync-metadata results as JSON. |

#### Exit Codes

- **`0`**: Discovery, `blueprints` (including `--presets` or `--kind`), matching (including zero skills/matches, zero reviewable diff files, or `--preset`/`--domain` without pause), `tailor-brief` rendering, `validate` with `ok: true` (including non-strict freshness warnings), `promote` (including `--dry-run`), `cache`, or `sync-metadata` (including `--dry-run`) completed cleanly.
- **`1`**: Validation failure in `skills validate` (`ok: false`, with errors reported in table or `--json`), or any configuration, containment, symlink/FIFO/size/UTF-8, flag-combination, Excluded Mode, overwrite-without-`--force`, or skills error (`SkillsError`, `ConfigError`, `MarkerError`, unknown/empty harness ID, missing `--domain`, nonexistent or unresolvable repo/file path, combining `query` with `--from-diff`/`--preset`/`--domain`, combining `--from-diff` with `--preset`/`--domain`, `--base` without `--from-diff`, combining `--kind` with `--presets`, unknown `--kind`/`--preset`, `> 38` `--domain` slugs, empty/whitespace query, invalid `--base`, `--limit < 1`, `--storage repo`, `--to repo`, or `--all-repo` in Global Mode, `sync-metadata` outside Project Mode `storage = "repo"`, or combining `--storage` with an explicit promote file path).
- **`2`**: CLI usage error in `skills validate` on invalid flag/argument combinations (omitting `<path>` without `--all-repo`/`--all-cache`, combining `--all-repo` and `--all-cache`, passing `<path>`, `--domain`, or `--no-repo` alongside `--all-repo`/`--all-cache`, combining `--cache-dir` with `--all-repo`, or passing `--cache-dir` without `--all-cache`).
- **`3`**: `skills match --from-diff` or `skills match --preset` / `--domain` returned `pause_required == true` under `orchestration_mode != "single-agent"` (including fail-closed `invalid_repo_skill`, `tailor_missing = "prompt"`, or legacy `tailor_missing = "off"` with `require_specialist_skills = true`).

#### JSON Output Fields (`--json`)

- **`skills blueprints`**: `ok`, `mode` (`"project"` or `"global"`), `kind_filter?`, `count`, `blueprints` (`[{domain, title, kind, role, write_authority, mission, recommended_model_tier, recommended_effort, recommendation_source?, min_model_tier, min_effort, status, bound_path?, status_reason?}]`), `warnings`.
- **`skills blueprints --presets`**: `ok`, `mode` (`"project"` or `"global"`), `count`, `presets` (`[{name, description, mutating, detect_repo_stacks, phases: [{name, domains}], domains, execution_notes, single_agent_notes?}]`), `warnings`.
- **`skills list`**: `ok`, `count`, `harnesses_scanned`, `orchestration_mode`, `require_specialist_skills`, `recommended_specialist_catalog`, `warnings`, `skills` (`[{name, dir_name, category, description, recommended_model_tier?, recommended_effort?, path, harnesses, managed}]`).
- **`skills match <query>`**: `ok`, `query`, `matched`, `count`, `limit`, `harnesses_scanned`, `orchestration_mode`, `require_specialist_skills`, `recommended_specialist_catalog`, `warnings`, `matches` (`[{rank, score, matched_tokens, name, dir_name, category, description, recommended_model_tier?, recommended_effort?, path, harnesses}]`).
- **`skills match --from-diff`**: `ok`, `mode` (`"from-diff"`), `base_ref`, `limit`, `files`, `harnesses_scanned`, `warnings`, `domains` (`[{domain, query, files, matched, matches, source?, tailored_skill?, tailor_reason?, role?, write_authority?, recommended_model_tier?, recommended_effort?, recommendation_source?, tier_map_models?}]`, where `tailored_skill` is `{name, domain, path, storage, freshness, recommended_model_tier?, recommended_effort?, stewardkit_version?, stack_manifest_hash?, rules_hash?, generated_at?}`), `unmatched_domains`, `require_specialist_skills`, `recommended_specialist_catalog`, `pause_required`, `orchestration_mode`, `tailor_missing`, `storage`, `min_match_score`, `tailor_required_domains` (`[{domain, reason, storage, target_path?, existing_path?, weak_match_name?, weak_match_score?, brief_command, validation_errors?}]`), `coordinator_model_routing?`, `coordinator_recommendation?` (`{tier, effort, phase, reason, binding?, tier_map_models?}`), `tier_map?`.
- **`skills match --preset / --domain`**: `ok`, `mode` (`"preset"` or `"domains"`), `preset?`, `preset_description?`, `mutating?`, `phases` (`[{name, domains}]`), `execution_notes`, `single_agent_notes?`, `detected_stack_domains`, `limit`, `harnesses_scanned`, `warnings`, `coordinator_model_routing?`, `coordinator_recommendation?` (`{tier, effort, phase, reason, binding?, tier_map_models?}`), `domains`, `unmatched_domains`, `require_specialist_skills`, `recommended_specialist_catalog`, `pause_required`, `orchestration_mode`, `tailor_missing`, `storage`, `min_match_score`, `tailor_required_domains`, `tier_map?`.
- **`skills tailor-brief`**: `ok`, `domain`, `kind`, `storage`, `target_path`, `out_path` *(omitted when not written via `--out`)*, `fingerprint`, `context`, `blueprint`, `changed_files`, `task`, `brief_markdown`, `warnings`.
- **`skills validate <path>`**: `ok`, `path`, `domain` *(omitted if unset)*, `meta` (`{name, description, tailored, domain, recommended_model_tier?, recommended_effort?, stewardkit_version, stack_manifest_hash, rules_hash, generated_at, promoted_from?, promoted_at?}`), `freshness` *(omitted under `--no-repo`)*, `sections_found`, `errors` (`[{code, section?, message}]`), `warnings` (`[{code, section?, message}]`).
- **`skills validate --all-repo | --all-cache`**: `ok`, `mode`, `storage` (`"repo"` or `"cache"`), `target_dir`, `checked_count`, `passed_count`, `failed_count`, `results` (`[{domain, path, ok, meta, freshness?, sections_found, errors, warnings}]`), `warnings`.
- **`skills promote`**: `ok`, `domain`, `source_path`, `promoted_from`, `target`, `dry_run`, `promoted_at`, `actions` (`[{harness?, target_path, status}]`, where `status` is `"promoted"`, `"would_promote"`, `"overwritten"`, or `"would_overwrite"`).
- **`skills cache [list]`**: `ok`, `cache_dir`, `repo_id`, `skills` (`[{domain, path, storage, meta, freshness, reason?}]`), `warnings`, `counts` (`{fresh, stale_version, stale_fingerprint, stale_ttl, invalid}`).
- **`skills cache {prune, clear}`**: `ok`, `cache_dir`, `removed_domains`, `kept_domains`, `skipped` *(omitted when empty)*.
- **`skills sync-metadata`**: `ok`, `repo`, `dry_run`, `fingerprint`, `updated_files`, `unchanged_files`, `floor_bumps`, `warnings`.

### 12. `stewardkit check-bar [repo]`

Run deterministic static Bar enforcement across Project Mode and zero-footprint Global Mode, checking `bar.protected_files`, `bar.blocked_new_globs`, `bar.ratchet_no_growth_globs`, universal 27-language `tests.check_doc_readers`, `bar.no_test_figures_in_docs` (covering both `docs.tests` and diff-added non-exempt `.md` lines), `specialist_generated_at` (for repo-stored specialists under `storage = "repo"`), `repo_specialists_fresh` (fail-closed Gate A–E + `stale_version`/`stale_fingerprint` check across `<repo_dir>/*/SKILL.md` under `storage = "repo"`, ignoring 30-day `stale_ttl`, never bypassed by `--allow-protected`), `intent_propagation` (same-turn propagation check when `docs.intent` changes without companion updates to `README.md` or `docs.how_it_works`), `git_hygiene`, `global_zero_footprint` (Global Mode), `unconfirmed_intent` (advisory `WARN`), `real_cases_only`, `findings_hygiene`, `nits_hygiene`, and diff-scoped static pre-screens (`secret_scan`, `python_compat`, advisory `perf_prescreen`, advisory `dedup_prescreen`, including bounded untracked new files in git repos—or strictly staged index changes when `--staged` is passed). Fails closed in `excluded` mode, on missing or non-directory repository paths, or on invalid/unresolvable explicit `--base` refs.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Target repository directory (walks upward to nearest `.stewardkit.toml`; scopes `protected_files`, `blocked_new_globs`, `ratchet_no_growth_globs`, `specialist_generated_at`, `intent_propagation`, and pre-screen diffs to package subdirs in monorepos). |
| `--base <ref>` | configured `git.default_branch` | Base git ref to diff against for `protected_files`, `blocked_new_globs`, `ratchet_no_growth_globs`, `specialist_generated_at`, `intent_propagation`, and static pre-screens (rejects empty, leading-`-`, whitespace, control-char, or unresolvable explicit refs). |
| `--staged` | `false` | Scope diff-based Bar checks and pre-screens strictly to staged index changes (`git diff --cached`) instead of `<base>..HEAD` plus working tree. |
| `--allow-protected` | `false` | Downgrade modified `bar.protected_files`, `bar.blocked_new_globs`, and `bar.ratchet_no_growth_globs` violations from `FAIL` to advisory `WARN` after explicit owner approval (does not bypass `specialist_generated_at` or `repo_specialists_fresh`). |
| `--no-prescreens` | `false` | Skip diff-scoped static pre-screens (`secret_scan`, `python_compat`, advisory `perf_prescreen`, advisory `dedup_prescreen`). |
| `--home <dir>` | current home | Override user home directory for user-config resolution. |
| `--json` | `false` | Emit structured JSON output. |

#### Exit Codes

- **`0`**: All executed Bar and static pre-screen checks returned `PASS` or advisory `WARN`.
- **`1`**: At least one check returned `FAIL`, or a fatal error occurred (`CheckBarError`, `ConfigError`, `MarkerError`, excluded/missing/non-directory repo, or invalid/unresolvable explicit `--base`).

#### Automated Bar Checks (18 Ordered Gates)

| # | Check | Status Semantics |
| --- | --- | --- |
| 1 | `protected_files` | Project Mode only (`PASS` skipped in Global Mode or when `bar.protected_files` is empty). Inspects both committed `merge-base..HEAD` diffs (`git diff --name-status -z`, falling back to `<base>..HEAD` on disjoint histories) and staged/working-tree changes (`git status --porcelain -z --untracked-files=all`, or strictly staged `git diff --cached` under `--staged`), catching renames/copies on either side, matching paths according to `git config core.ignorecase`, and preserving literal POSIX backslashes. Returns `FAIL` if any protected path changed (`WARN` with `--allow-protected`), `WARN` on non-git Project repos or unborn `HEAD`/missing default base ref (working tree still inspected), and `PASS` when clean. |
| 2 | `blocked_new_globs` | Project Mode only (`PASS` skipped in Global Mode or when `bar.blocked_new_globs` is empty). Inspects committed `merge-base..HEAD` additions, staged additions, untracked files, and intent-to-add (`git add -N`) paths (or strictly staged additions under `--staged`; `hooks run pre-push` additionally enforces committed `HEAD` additions via `CheckCommittedHead: true` so uncommitted working-tree deletions cannot mask committed violations) against ordered `!` negation `doublestar/v4` globs, verifying base-tree existence (case-insensitively when `core.ignorecase=true`) so modifying existing files passes while newly created matching paths return `FAIL` (`WARN` with `--allow-protected`), populating `blocked_new_violations`. |
| 3 | `ratchet_no_growth_globs` | Project Mode only (`PASS` skipped in Global Mode or when `bar.ratchet_no_growth_globs` is empty). Runs `git diff --numstat -z --no-renames` (plus untracked/intent-to-add line counts when not `--staged`; `hooks run pre-push` additionally checks committed `diffBase..HEAD` via `CheckCommittedHead: true` so uncommitted working-tree reverts cannot mask committed growth or binary additions/modifications) on paths matching ordered `!` negation `doublestar/v4` globs: returns `FAIL` (`WARN` with `--allow-protected`) on any net line-count growth (`Added - Deleted > 0`) or binary addition/modification (excluding deleted or moved-out binaries), populating `ratchet_no_growth_violations`, and `PASS` on net-zero or net-negative line deltas. |
| 4 | `doc_readers` | Runs universal 27-language doc-reader scanning (`testparity.FindDocReaderTests`, honoring `tests.roots` and `tests.ignore_globs`) across both Project and Global modes, flagging tests that read repository Markdown docs (`README.md`, `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `ACCESSIBILITY.md`, `docs/*.md`), skill/instruction files (`skills/*/SKILL.md`, `.github/copilot-instructions.md`, `.github/instructions/*.md`, `.junie/guidelines.md`, `.cursor/rules/*.mdc`), or sibling test files across all 27 canonical languages via `testparsers.MatchesTestPath` (excluding self-reads and synthetic `testdata`/`fixtures`/`__fixtures__` or temp-dir fixtures; `PASS` when disabled via `tests.check_doc_readers = false` or zero violations; `FAIL` on doc-reader violations or parse errors). |
| 5 | `no_test_figures_in_docs` | Project Mode only (`PASS` skipped in Global Mode or when `bar.no_test_figures_in_docs = false`). Enforces symlink containment on `docs.tests` (single file or directory, skipping `README.md` and symlinks) and also scans diff-added lines in non-exempt `.md` files for leaked concrete test figures. Skips cleanly with `PASS` when `docs.tests` does not exist yet and `bar.require_tests_doc_parity = false` (still scanning diff-added non-exempt `.md` files and failing on leaked figures, and emitting `WARN` when `docs.tests` is missing with `bar.require_tests_doc_parity = true`), skips Markdown headings, fenced/inline code, and safe technical tokens (ratios like `1:1`, standards/versions like `UTF-8`/`RFC 3629`/`Python 3.11`/`v1.2`), permits ISO calendar dates (`YYYY-MM-DD`) when `bar.real_cases_only = true` (while currency, percentages, numeric quantities, and decimals remain flagged), and returns `FAIL` on leaked concrete test figures (`currency`, `percentage`, `iso_date`, `quantity_with_unit`, `decimal_number` in `docs.tests`; `currency`, `test_count_figure`, `decimal_percentage` on diff-added non-exempt `.md` lines) or parse/symlink errors (`PASS` when clean). |
| 6 | `specialist_generated_at` | Project Mode with `[stewardkit.specialists].storage = "repo"` only. Inspects modified existing `<repo_dir>/<domain>/SKILL.md` files and fails closed (`FAIL`) if YAML frontmatter `generated_at` changed without a Markdown body edit (such as version-only or frontmatter-only metadata refreshes) or if the Markdown body changed without updating `generated_at`. Never bypassed by `--allow-protected`. Skips cleanly with `PASS` for newly added or deleted specialists, `storage = "cache"`, Global Mode, or non-git directories. |
| 7 | `repo_specialists_fresh` | Project Mode with `[stewardkit.specialists].storage = "repo"` only. Validates every `<repo_dir>/*/SKILL.md` file fail-closed across Gates A–E (including Gate D `missing_hard_blocker` verifying that all 13 core specialist domains—`backend`, `systems-cli`, `coordinator`, `architect`, `auditor`, `verifier`, `specialist-author`, `debugger`, `code-review`, `security-audit`, `triage`, `refactoring`, `testing`—mirror every `(Hard Blocker)` heading in unmanaged `AGENTS.md`, reading staged `AGENTS.md` under `--staged`) plus `stale_version` and `stale_fingerprint` (ignoring 30-day `stale_ttl`; never bypassed by `--allow-protected`), populating `repo_specialist_freshness_violations` on failure (run `stewardkit skills sync-metadata` for metadata-only fingerprint/version/tier-backfill syncs; body drift requires updating both the specialist Markdown body and `generated_at`). Skips cleanly with `PASS` for `storage = "cache"`, Global Mode, or when no repo specialists exist. |
| 8 | `intent_propagation` | Project Mode git repositories only. Verifies same-turn propagation when `docs.intent` changes across `<base>..HEAD` or the working tree (or staged changes under `--staged`, supporting both single-file and `--team` directory-mode `docs.intent` / `docs.how_it_works` layouts, matching descendant edits inside directory targets while excluding `docs.intent` edits if `docs.how_it_works` encloses it)—returning `FAIL` if neither existing `README.md` nor `docs.how_it_works` was updated in the same diff, advisory `WARN` if only one of the two existing targets was updated, and `PASS` when all existing targets were updated, neither target exists in the repo, `docs.intent` is unchanged, or in Global Mode / non-git / unborn-`HEAD` repos. |
| 9 | `git_hygiene` | Checks staged `git.blocked_staged_globs`, tracked/unignored `.stewardkit.local.toml`, and dirty default-branch hygiene (`PASS` when clean or non-git in Global Mode; `FAIL` on staged blocked files or tracked `.stewardkit.local.toml`). |
| 10 | `global_zero_footprint` | Global Mode only (`PASS` skipped in Project Mode). Fails closed (`FAIL`) if any StewardKit repo-footprint artifact (`.stewardkit.toml`, `.stewardkit/specialists/`, `docs/findings.md`, `docs/nits/`, or managed `<!-- stewardkit:start -->` markers) was newly written into the repository. |
| 11 | `unconfirmed_intent` | Project Mode only (`PASS` skipped in Global Mode). Scans `docs.intent` for unresolved `(Inferred — confirm)` tags and emits an advisory `WARN` in `check-bar` / `sweep-prep`. |
| 12 | `real_cases_only` | Active when `bar.real_cases_only = true` (`PASS` skipped when disabled). Enforces verified real-case provenance markers in changed test cases and `docs.tests` (`FAIL` when provenance is missing). |
| 13 | `findings_hygiene` | Project Mode when `docs.findings` is enabled and Global Mode `external` (`PASS` skipped in `light` profile, Global `chat` mode, `excluded`, or when disabled). Validates active findings ledger structural integrity (duplicate IDs, unknown statuses, malformed rows, mixed active branches, missing drop reasons, deleted committed `Dropped` rows, and—in single-file ledgers—failing closed whenever a branch stamped `Completed` retains uncleared non-dropped active rows; `FAIL` on integrity violations; any conditional `non_convergence` diagnostic on 2+ consecutive same-file rounds stays non-blocking `WARN` in `check-bar`, `doctor`, and `findings list` for CI while `sweep-prep` fails closed unless `--ack-non-convergence` is passed). |
| 14 | `nits_hygiene` | Project Mode when `docs.nits_dir` is enabled and Global Mode `external` (`PASS` skipped in `light` profile, Global `chat` mode, or when `docs.nits_dir = ""`; fails closed in `excluded` mode). Runs `nits.LintNits`: `FAIL` on monolithic nits files (`nits.md`, `docs/nits.md`, `<nits_dir>.md`), non-empty category files missing a table (`missing_table`), malformed/truncated table rows (`malformed_row`), unrecognized statuses (`unknown_status`), duplicate explicit IDs (`duplicate_id`), symlinks/junctions, escapes, or read errors; advisory `WARN` on duplicate open fingerprints (`duplicate_open_fingerprint`) or `exempt_review_files_drift`. |
| 15 | `secret_scan` *(git repos; skipped under `--no-prescreens`)* | Scans non-exempt `merge-base..HEAD`, working-tree, and bounded untracked added lines (or strictly staged changes under `--staged`) for PEM private keys, high-confidence provider tokens, and non-placeholder URL credentials with mandatory redaction (`FAIL` on matches; zero inline ignore bypasses; never exempts `.stewardkit*.toml`; stays active even when `bar.security_audit = false` or `bar.security_audit_mode = "off"`; `PASS` when clean). |
| 16 | `python_compat` *(git repos; skipped under `--no-prescreens`)* | Reads `[project].requires-python` from a target Python repository's `pyproject.toml` and statically verifies changed `.py` files in pure Go (PEP 701 `<3.12` f-string backslash/same-quote, PEP 695, and PEP 654 syntax checks; `FAIL` on incompatibilities; `PASS` when compatible or skipped). |
| 17 | `perf_prescreen` *(git repos; skipped under `--no-prescreens`)* | Advisory (`WARN`-only, never `FAIL`) static performance pre-screen on non-test/non-doc source diffs flagging nested-quantifier ReDoS regexes, unbounded whole-file reads without nearby size guards, pure-Go Python scope/call analysis for hot-loop calls (`perf_hot_loop_call`) and `async def` blocking I/O (`perf_async_blocking_io`), and extension/glob-scoped cross-stack rules across all 27 languages + 9 companion formats (`perf_web_render_blocking`, `perf_web_img_dimensions`, `perf_web_layout_thrash`, `perf_mobile_main_thread_block`, `perf_desktop_sync_ipc`, `perf_game_frame_hotspot`, `perf_data_antipattern`, `perf_async_blocking_io`, `perf_lang_antipattern`; `PASS` skipped when `bar.performance_audit = false` or `bar.performance_audit_mode = "off"`, or `PASS` when clean). |
| 18 | `dedup_prescreen` *(git repos; skipped under `--no-prescreens`)* | Advisory (`WARN`-only, never `FAIL`) pure-Go Type-1 exact (`dedup_type1_exact`) and Type-2 token-normalized (`dedup_type2_normalized`) diff-vs-diff, same-file, and diff-vs-repo duplication detector across separate production (`simplify.min_lines = 8`) and test (`simplify.test_min_lines = 15`) partitions (`simplify.min_tokens = 50`; honors `[stewardkit.simplify].dedup_prescreen`, `simplify.ignore_globs`, and `bar.exempt_review_files` with mandatory secret redaction; `PASS` skipped when `simplify.dedup_prescreen = false`, or `PASS` when clean). |

#### JSON Output Fields (`--json`)

`ok`, `mode`, `repo`, `base_ref`, `allow_protected`, `checks` (`[{name, status, detail}]`), `protected_violations` (`[path]`), `blocked_new_violations` (`[path]`), `ratchet_no_growth_violations` (`[{path, added, deleted, net_delta, binary?}]`), `doc_readers` (`[{file, test_name, line, doc_ref, language}]`), `figure_violations` (`[{file, line, match, reason, excerpt}]`), `specialist_generated_at_violations` (`[{file, reason, base_generated_at?, current_generated_at?}]`), `repo_specialist_freshness_violations` (`[{file, domain?, freshness, reason}]`), `prescreen_findings` (`[{category, rule_id, severity, path, line, summary, snippet}]`), `parse_errors`.

### 13. `stewardkit scaffold-ci [repo]`

Generate hardened, SHA-pinned, least-privilege, `persist-credentials: false`, expression-injection-free GitHub Actions CI workflows for a Project Mode repository (loads shared `.stewardkit.toml` only, ignoring local and user config layers). Enforces Project Mode (never writes in Global or Excluded Mode—fails closed when `.stewardkit.toml` is missing), validates the base branch against the strict ASCII allowlist `[A-Za-z0-9._/-]+`, pre-validates `.github`, `.github/workflows`, and workflow target paths against symlinks and non-directory/non-regular-file targets before any I/O, and preserves customized workflow files unless `--force` is passed.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Target repository directory (walks upward to nearest `.stewardkit.toml`). |
| `--with-check-bar` | `false` | Include an automated `check-bar --base "origin/${BASE_BRANCH}" --json` step in `.github/workflows/stewardkit-ci.yml` (enables `fetch-depth: 0` on checkout and avoids duplicating `--doc-readers-only` when parity is disabled). |
| `--base-branch <name>` | configured `git.default_branch` | Override the base branch used in workflow triggers, concurrency guards, and `check-bar` / `workflow_dispatch` checks (validated strictly before embedding in YAML). |
| `--pin-version <vX.Y.Z\|current>` | none (floating `/releases/latest`) | Pin scaffolded workflow binary downloads to an explicit SHA-256-verified release tag (`vX.Y.Z`) or `current` (resolving to the running `stewardkit` CLI version) instead of floating `/releases/latest`. |
| `--check` | `false` | Read-only drift detection comparing committed `.github/workflows/stewardkit-*.yml` files against `.stewardkit.toml` without writing; exits `1` on drift or containment errors. Mutually exclusive with `--force` and `--dry-run`. |
| `--force` | `false` | Overwrite existing workflow files when rendered content differs (default skips modified files cleanly without clobbering). Mutually exclusive with `--check`. |
| `--dry-run` | `false` | Preview planned workflow actions (`created`, `updated`, `unchanged`, `skipped`) without writing files or creating `.github/workflows`. Mutually exclusive with `--check`. |
| `--json` | `false` | Emit structured JSON output. |

#### Generated Workflow Paths

- **`.github/workflows/stewardkit-ci.yml`** *(always generated)*: Uses top-level `permissions: { contents: read }`, SHA-pinned `actions/checkout` (`persist-credentials: false`, plus `fetch-depth: 0` with `--with-check-bar`), a self-contained `Install stewardkit binary` step that downloads the static Linux `amd64` Go release archive and `checksums.txt` over TLS 1.2+ and verifies the SHA-256 digest fail-closed before extracting into `${RUNNER_TEMP}/stewardkit-bin/stewardkit` (zero `uv`/`uvx`/Python/PyPI; optionally pinned via `STEWARDKIT_VERSION`), `timeout-minutes: 10`, concurrency cancellation for non-base refs, and zero `${{ }}` expression interpolation inside `run:` blocks. Runs `sync --check --json`, `doctor --allow-missing-specialists --json`, `check-tests --json` (when `bar.require_tests_doc_parity = true`) or `check-tests --doc-readers-only --json` (when parity is `false`, `tests.check_doc_readers = true`, and `--with-check-bar` is not set), plus env-bound `check-bar --base "origin/${BASE_BRANCH}" --json` when `--with-check-bar` is passed.

#### Exit Codes

- **`0`**: Workflow scaffolding (or `--dry-run` preview) succeeded—including when existing workflows are `unchanged` or `skipped` without `--force`.
- **`1`**: Validation, Project Mode, containment, or I/O error (`ScaffoldCIError`, `ConfigError`, `MarkerError`, missing `.stewardkit.toml`, invalid `--base-branch`, or symlinked/invalid `.github` / `.github/workflows` / workflow paths).

#### JSON Output Fields (`--json`)

`ok`, `repo`, `base_branch`, `dry_run`, `force`, `actions` (`[{path, action, byte_size, detail}]`, where `action` is `"created"`, `"updated"`, `"unchanged"`, or `"skipped"`).

### 14. `stewardkit findings {record, drop, complete, archive, list}`

Deterministically manage and inspect findings ledger entries across Project single-file (`docs/findings.md`), Project per-branch directory (`docs/findings/<branch-slug>.md`), and zero-footprint Global Mode (`chat` / `external`). Resolves effective configuration for `docs.timezone`, `docs.clock_format`, `hygiene.max_followups_before_checkin`, and Global `state_mode`; mutating subcommands (`record`, `drop`, `complete`, `archive`) fail closed in `excluded` mode or when `docs.findings = ""` in Project Mode, while read-only `list` returns cleanly with `exists = false` in `excluded`, Global `chat`, disabled (`docs.findings = ""`), or missing-file states. Enforces non-deletion of `Dropped` rows with mandatory reasons, linear-time GFM pipe escaping, dynamic backtick spans, symlink/junction containment, `O_NOFOLLOW` bounded reads, owner-only `0o700`/`0o600` permissions for Global `external` state, fail-closed `StagedSnapshot.CheckAncestors` and `gitutil.ErrStagedBlobMissing` checks under `--staged` inspection, and atomic writes.

#### `stewardkit findings record [repo]`

Record a new finding row or update an existing finding ID in place (auto-scaffolding the target file if absent and preserving 3- or 5-column layouts). Rejects deletion statuses (`delete`, `deleted`, `remove`, `removed`).

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Exact target repository directory (no upward walk). |
| `--id <id>` | *(required)* | Unique finding ID. |
| `--status <status>` | *(required)* | Finding status (never deletes rows). |
| `--summary <text>` | *(required)* | Concise finding summary. |
| `--triage <value>` | `""` | Optional triage column value (e.g., `Keep`). |
| `--bar <value>` | `""` | Optional Bar category column value. |
| `--branch <name>` | auto-detected git branch | Branch name override (required in per-branch directory mode if not on a branch). |
| `--branch-status <text>` | none | Optional status text to update in the Current Branch table. |
| `--step <heading>` | none | Optional timestamped step bullet heading to insert in the active branch section. |
| `--dry-run` | `false` | Preview without writing files. |
| `--home <dir>` | current home | Override user home directory. |
| `--json` | `false` | Emit structured JSON output. |

#### `stewardkit findings drop [repo]`

Mark an existing finding `Dropped` in place—or append a new `Dropped` row—with a mandatory non-empty reason and configured timestamp (never deletes rows).

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Exact target repository directory (no upward walk). |
| `--id <id>` | *(required)* | Finding ID to mark `Dropped`. |
| `--reason <text>` | *(required)* | Mandatory non-empty reason for dropping the finding. |
| `--summary <text>` | `""` | Optional summary override. |
| `--branch <name>` | auto-detected git branch | Branch name override. |
| `--dry-run` | `false` | Preview without writing files. |
| `--home <dir>` | current home | Override user home directory. |
| `--json` | `false` | Emit structured JSON output. |

#### `stewardkit findings complete [repo]`

Stamp branch completion with the configured timestamp, optional merge commit SHA, and summary—updating the Current Branch status table, in single-file mode upserting any existing unmerged row for the same branch in `## Completed Branches` in place (avoiding duplicate rows when completing a branch before and after merge) or prepending a new row when none exists, and clearing non-dropped active branch finding rows (`Fixed`/`Closed`/`Open Follow-Up`) by default while preserving all `Dropped` rows and their reasons verbatim (pass `--keep-active` to opt out; combining `--clear-active` and `--keep-active` fails closed).

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Exact target repository directory (no upward walk). |
| `--summary <text>` | *(required)* | Completion summary for the branch. |
| `--branch <name>` | auto-detected git branch | Branch name override (required if not on a branch). |
| `--merge-commit <sha>` | `""` | Optional hexadecimal merge commit SHA (7–64 hex characters). |
| `--clear-active` | `true` | Clear non-dropped active branch finding rows (`Fixed`/`Closed`/`Open Follow-Up`) while preserving all `Dropped` rows and their reasons verbatim (default `true`; mutually exclusive with `--keep-active` — combining both fails closed). |
| `--keep-active` | `false` | Opt out of clearing non-dropped active branch finding rows when stamping completion (mutually exclusive with `--clear-active` — combining both fails closed). |
| `--force` | `false` | Override open-findings and ledger-integrity refusal when stamping branch completion. |
| `--dry-run` | `false` | Preview without writing files. |
| `--home <dir>` | current home | Override user home directory. |
| `--json` | `false` | Emit structured JSON output. |

#### `stewardkit findings archive [repo]`

In single-file mode, moves completed branch rows older than `--keep-recent` into sibling `findings-archive.md` (writing archive first, deduplicating exact lines, preserving `Dropped` rows, and rejecting `--delete`). In per-branch directory mode, atomically moves `<docs.findings>/<branch-slug>.md` to `<docs.findings>/archive/<branch-slug>.md` (or deletes it when `--delete` is passed; never targets `README.md`). No-op with zero writes in Global Mode (`chat`).

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Exact target repository directory (no upward walk). |
| `--branch <name>` | auto-detected git branch | Branch name for per-branch findings directory mode. |
| `--delete` | `false` | Delete a per-branch findings file instead of moving to `archive/` (rejected in single-file mode). |
| `--keep-recent <int>` | `0` | Number of newest `Completed Branches` rows to retain in single-file mode (`>= 0`). |
| `--dry-run` | `false` | Preview without writing files. |
| `--home <dir>` | current home | Override user home directory. |
| `--json` | `false` | Emit structured JSON output. |

#### `stewardkit findings list [repo]`

Read-only deterministic listing, filtering, structural-integrity, and non-convergence hygiene summary of active findings ledger entries (parsing active findings tables before `## Completed Branches`). Classifies `Closed`, `Resolved`, `Done`, `Fixed`, and `Verified` statuses as `closed`, computes `total_count`, `open_count`, `closed_count`, `dropped_count`, and `open_followup_count` across all active rows (before `--status` filters `items`), evaluates `followup_checkin_required` against `hygiene.max_followups_before_checkin`, flags any `Dropped` rows missing a reason in `missing_drop_reasons` (emitted as `WARN` rows in table output), detects ledger-integrity anomalies (`duplicate_ids`, `unknown_statuses`, `malformed_rows`, `mixed_active_branches`), and flags 2+ consecutive review rounds touching the same file (`non_convergence_warnings`, `non_convergence_warning`; non-blocking `WARN` in `findings list`, `doctor`, and `check-bar`, and fail-closed `FAIL` in `sweep-prep` unless `--ack-non-convergence` is passed after an owner check-in). Returns cleanly with `exists = false` in `excluded`, Global `chat`, disabled (`docs.findings = ""`), or missing-ledger states.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` | `.` | Exact target repository directory (no upward walk). |
| `--status all\|open\|closed\|dropped\|followup` | `all` | Filter returned finding `items` by status category (counts and hygiene gates still evaluate all active rows). |
| `--branch <name>` | auto-detected git branch | Branch name override for per-branch findings directory mode. |
| `--home <dir>` | current home | Override user home directory. |
| `--json` | `false` | Emit structured JSON output. |

#### Exit Codes

- **`0`**: Action, read-only `list`, `--dry-run`, or Global `chat` preview succeeded cleanly.
- **`1`**: Validation, configuration, storage, containment, or I/O error (`FindingsError`, `ConfigError`, invalid `--status` filter on `list`, `excluded` mode or disabled `docs.findings = ""` on mutating subcommands, disallowed deletion status, empty `--reason`, invalid `--merge-commit`, `--delete` in single-file mode, negative `--keep-recent`, reserved branch slug, or symlink/junction target).

#### JSON Output Fields (`--json`)

- **Mutating subcommands (`record`, `drop`, `complete`, `archive`):** `ok`, `action` (`"record"`, `"drop"`, `"complete"`, or `"archive"`), `mode`, `state_mode`, `storage_mode` (`"single_file"`, `"per_branch_dir"`, or `"chat"`), `file`, `archive_file`, `branch`, `finding_id`, `status`, `timestamp`, `created_file`, `updated_existing`, `archived_count`, `deleted`, `written`, `dry_run`, `rendered_markdown`, `detail`.
- **`findings list`:** `ok`, `mode`, `state_mode`, `storage_mode` (`"single_file"`, `"per_branch_dir"`, `"chat"`, `"disabled"`, or `"excluded"`), `file`, `branch`, `exists`, `status_filter`, `total_count`, `open_count`, `closed_count`, `dropped_count`, `open_followup_count`, `max_followups_before_checkin`, `followup_checkin_required`, `missing_drop_reasons`, `duplicate_ids`, `unknown_statuses`, `malformed_rows`, `mixed_active_branches`, `non_convergence_warnings`, `non_convergence_warning`, `items` (`[{id, triage, bar, status, summary, category}]`).

### 15. `stewardkit sweep-stamp [repo]`

Stamp a completed review, audit, triage, or pre-commit fix-verification pass onto the repository's external, zero-footprint sweep receipt (`$XDG_STATE_HOME/stewardkit/repos/<repo-id>/sweeps/<tree-hash>.json` on POSIX or `%LOCALAPPDATA%\stewardkit\repos\<repo-id>\sweeps\<tree-hash>.json` on Windows, respecting `--home` and `os.Root`-contained symlink-free atomic writes). Requires a pending receipt created by `stewardkit sweep-prep` for the exact current `non_exempt_tree_hash` (except `--pre-commit --pass fix-verify`, which initializes a minimal receipt if none exists yet). Fails closed in `excluded` mode, on invalid `--pass` or `--severity-tally` formats, on negative `--findings`, on symlinked/oversized receipt stores, or when no pending receipt exists for the live non-exempt diff hash.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` / `--repo <dir>` | `.` | Target repository directory (walks upward to nearest `.stewardkit.toml`; positional `[repo]` and `--repo` are mutually exclusive). |
| `--home <dir>` | current home | Override user home directory for user-config and external receipt store resolution (ignores out-of-home ambient `$XDG_STATE_HOME` / `%LOCALAPPDATA%`). |
| `--base <ref>` | configured `git.default_branch` | Base git ref to diff against (inferred in Global Mode). |
| `--pass <name>` | *(required)* | Pass to stamp: `code-review`, `security-audit`, `performance-audit`, `refactoring`, `verifier`, `release-manager`, `triage`, or `fix-verify`. |
| `--agent-id <id>` | `""` | Identifier of the agent or hat that executed this pass (required non-empty on both `triage` and every stamped reviewer pass—`code-review`, `security-audit`, `performance-audit`, `refactoring`, `verifier`, `release-manager`—with `triage`'s `agent_id` differing from every reviewer pass under Hard Ban #3 whenever `orchestration_mode != "single-agent"` and `profile != "light"`). |
| `--loaded-skill <name>` | `""` | Specialist skill cited during this pass. Required non-empty and non-`steward-*` strictly when `orchestration_mode != "single-agent"` and `require_specialist_skills = true` (falling back to profile defaults: `strict = true`, `standard = false`, `light = false`); advisory otherwise. |
| `--model-tier <tier\|fallback>` | `""` | Model capability tier used for this pass (`lightweight`, `standard`, `flagship`, `frontier`, or `fallback`). `StampPass` immediately enforces `ModelTierMeetsFloor` / `EffortMeetsFloor` and cross-checks observed `spawn_log.json` spawns (failing closed on contradictions). Receipt strictness scales by profile under `model_routing != "inherit"`: `strict` requires non-empty `--model-tier` and `--effort` (allowing `--model-tier fallback` only when `minTier == "lightweight"`, `tier_map` is unconfigured, or `--fallback-reason` is recorded); `standard` requires `--model-tier`/`--effort` when `tier_map` is configured (advisory otherwise) and rejects explicit below-floor tier/effort; `light` keeps omitted flags and `fallback` advisory while rejecting explicit below-floor tier/effort. |
| `--effort <level\|fallback>` | `""` | Reasoning effort level used for this pass (`low`, `medium`, `high`, `xhigh`, or `fallback`). `StampPass` immediately enforces `EffortMeetsFloor` and cross-checks observed `spawn_log.json` spawns. Explicit effort levels below the pass's minimum floor always fail closed; omitted `--effort` also fails closed under `model_routing != "inherit"` in `strict` or in `standard` when `tier_map` is configured; `--effort fallback` requires `--fallback-reason` in `strict` with `tier_map` on non-`low` `minEffort` domains (parity with `--model-tier fallback`). |
| `--fallback-reason <text>` | `""` | Human-readable reason recorded when `--model-tier fallback` or `--effort fallback` is used on a configured `tier_map` in `strict` profile. |
| `--findings <int>` | `0` | Non-negative count of kept findings recorded by this pass (must be `0` to clear `sweep-verify` and delivery). |
| `--severity-tally <C/H/M/L>` | `""` | `C/H/M/L` severity tally of four non-negative integers (required `0/0/0/0` on `security-audit` and `performance-audit` in `standard` and `strict`; any non-zero count fails verification). |
| `--pre-commit` | `false` | Mark this stamp as a Round 2+ pre-commit fix-verification pass (when paired with `--pass fix-verify`, allows creating a minimal receipt before `sweep-prep`). |
| `--siblings-checked <int>` | unset | Count of sibling files/callers inspected for whole-class verification on `--pre-commit --pass fix-verify` (persisted on `PassStamp`). Profile-scaled enforcement in `VerifyPreCommitFixVerify` on `git commit`: `strict` fails closed unless `--siblings-checked >= 1`, or `0` paired with a non-empty `--sibling-scope-note`; `standard` emits an advisory warning when omitted; `light` skips the check. |
| `--sibling-scope-note <text>` | `""` | Secret-redacted rationale explaining sibling-class scope (required when `--siblings-checked 0` is stamped on `--pre-commit --pass fix-verify` in `strict` profile; persisted on `PassStamp`). |
| `--json` | `false` | Emit structured JSON output with guaranteed non-nil slices and defense-in-depth secret redaction. |

#### Exit Codes

- **`0`**: Pass stamp recorded cleanly.
- **`1`**: Operational, validation, policy, or persistence error (`ReceiptError`, `ConfigError`, `excluded` mode, missing pending receipt, unknown pass, negative `--findings`, invalid `--severity-tally`, or symlink/oversize receipt store error).
- **`2`**: CLI usage error (missing required `--pass`, combining positional `[repo]` with `--repo`, or unknown flag).

#### JSON Output Fields (`--json`)

`ok`, `mode`, `pass`, `head_sha`, `non_exempt_tree_hash`, `receipt_path`, `required_review_passes`, `completed_passes`, `missing_passes`.

### 16. `stewardkit sweep-verify [repo]`

Verify fail-closed that the external, zero-footprint sweep receipt for the repository's live `non_exempt_tree_hash` satisfies every required review pass (`code-review`, triggered or `always`-mode `security-audit`/`performance-audit`/`refactoring`/`verifier`/`release-manager`, and `triage` when `profile != "light"`), confirms all stamped passes are clean (`findings = 0`, required `0/0/0/0` `--severity-tally` on `security-audit`/`performance-audit` when `profile != "light"`, zero non-zero `C/H/M/L` severity counts, and non-empty non-`steward-*` `--loaded-skill` when `require_specialist_skills = true` and `orchestration_mode != "single-agent"`), validates stamped `model_tier` and `effort` against each pass's anti-weakening minimum floor (`skills.DomainMinFloor`, mapping `fix-verify` to `triage`'s `standard`/`high` floor — failing closed in `issues` on explicit below-floor or invalid values, on omitted `model_tier`/`effort` when required by `strict` or `standard`+`tier_map` under `model_routing != "inherit"`, and on `model_tier=fallback` without `--fallback-reason` in `strict` with `tier_map` on non-`lightweight` `minTier` floors or `effort=fallback` without `--fallback-reason` in `strict` with `tier_map` on non-`low` `minEffort` floors, while emitting non-blocking advisory `warnings` when advisory-omitted or `fallback`), cross-verifies observed `spawn_log.json` spawns against stamped `model_tier`/`effort` claims (failing closed on contradictions), enforces Hard Ban #2 (any non-exempt post-sweep edit changes `non_exempt_tree_hash` and invalidates the receipt while exempt-only ledger/nit commits preserve it), and enforces Hard Ban #3 (non-empty `agent_id` values required on both `triage` and every stamped reviewer pass—`code-review`, `security-audit`, `performance-audit`, `refactoring`, `verifier`, `release-manager`—with `triage`'s `agent_id` differing from every reviewer pass, whenever `orchestration_mode != "single-agent"` and `profile != "light"`). Returns `ok: true` cleanly in `excluded` mode, on Global Mode non-git directories, and on zero-change exits (exempt-only diffs).

| Flag | Default | Description |
| --- | --- | --- |
| `repo` / `--repo <dir>` | `.` | Target repository directory (walks upward to nearest `.stewardkit.toml`; positional `[repo]` and `--repo` are mutually exclusive). |
| `--home <dir>` | current home | Override user home directory for user-config and external receipt store resolution. |
| `--base <ref>` | configured `git.default_branch` | Base git ref to diff against (inferred in Global Mode). |
| `--head <ref>` | `HEAD` | Git commit SHA or ref to verify instead of `HEAD` (used by `stewardkit hooks run pre-push` to verify each pushed ref's local commit SHA). |
| `--json` | `false` | Emit structured JSON output with guaranteed non-nil slices and defense-in-depth secret redaction. |

#### Exit Codes

- **`0`**: Verification passed (`ok: true`, including `excluded` mode and zero-change exits).
- **`1`**: Verification failed (`ok: false` — missing receipt, unstamped/failing required passes including `refactoring`, `verifier`, or `release-manager`, non-zero findings or severity tally, explicit below-floor `model_tier`/`effort`, or Hard Ban #3 violation) or fatal store/containment error (symlink/junction or oversized receipt file).
- **`2`**: CLI usage error (combining positional `[repo]` with `--repo` or unknown flag).

#### JSON Output Fields (`--json`)

`ok`, `mode`, `base_ref`, `head_sha`, `non_exempt_tree_hash`, `zero_change_exit`, `receipt_path`, `required_review_passes`, `completed_passes`, `missing_passes`, `failed_passes`, `issues`, `warnings`.

### 17. `stewardkit hooks {install, uninstall, status, run, guard, compact-reminder, harness, allow-once}`

Manage and run StewardKit's native zero-dependency Git hooks (`pre-commit`, `pre-push`, `commit-msg`), pure-Go `<10ms` runtime tool-call guard (`PreToolUse`/`PostToolUse`/`Stop`), Hard Ban #4 post-compaction workflow reminder (`PreCompact`/`SessionStart`), 19-harness lifecycle hook registry and installer (`stewardkit hooks harness {install, check, list}` across all 13 native shell-command hook harnesses plus 6 explicit `not_applicable` rationales), and single-use time-bounded escape-hatch tokens.

#### `stewardkit hooks install [repo]`

Install StewardKit-managed Git hook shims (`pre-commit`, `pre-push`, `commit-msg`, or a subset via `--hooks`) into the repository's resolved hooks directory (honoring `git config core.hooksPath` with containment validation, or `git rev-parse --git-path hooks`). Pre-validates all target hooks inside `os.Root` before writing and refuses to overwrite existing custom non-StewardKit hooks unless `--force` is passed. Rejects `excluded` mode fail-closed.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` / `--repo <dir>` | `.` | Target repository directory (walks upward; positional `[repo]` and `--repo` are mutually exclusive). |
| `--hooks <names>` | all (`pre-commit,pre-push,commit-msg`) | Comma-separated or repeated subset of managed Git hooks to install. |
| `--force` | `false` | Overwrite existing custom non-StewardKit Git hooks. |
| `--home <dir>` | current home | Override user home directory for user-config resolution. |
| `--json` | `false` | Emit structured JSON (`ok`, `mode`, `hooks_dir`, `installed`, `skipped`, `uninstalled`, `warnings`). |

#### `stewardkit hooks uninstall [repo]`

Remove **only** StewardKit-managed Git hook shims (identified by `# stewardkit-managed-hook:`), leaving custom user hooks intact in `skipped` with warnings. Rejects `excluded` mode fail-closed.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` / `--repo <dir>` | `.` | Target repository directory (walks upward; positional `[repo]` and `--repo` are mutually exclusive). |
| `--hooks <names>` | all (`pre-commit,pre-push,commit-msg`) | Comma-separated or repeated subset of managed Git hooks to remove. |
| `--home <dir>` | current home | Override user home directory for user-config resolution. |
| `--json` | `false` | Emit structured JSON (`ok`, `mode`, `hooks_dir`, `installed`, `skipped`, `uninstalled`, `warnings`). |

#### `stewardkit hooks status [repo]`

Inspect each managed Git hook (`pre-commit`, `pre-push`, `commit-msg`) and classify it as `installed`, `custom_existing`, or `missing`. Honors `excluded` mode cleanly without touching disk.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` / `--repo <dir>` | `.` | Target repository directory (walks upward; positional `[repo]` and `--repo` are mutually exclusive). |
| `--home <dir>` | current home | Override user home directory for user-config resolution. |
| `--json` | `false` | Emit structured JSON (`ok`, `mode`, `hooks_dir`, `entries` `[{name, status, path}]`). |

#### `stewardkit hooks run <pre-commit|pre-push|commit-msg> [hook-args...]`

Execute a StewardKit Git hook gate deterministically (returns `ok: true` cleanly in `excluded` mode):

- **`pre-commit`** (8 checks): `default_branch`, `blocked_staged_globs`, `protected_files`, `secret_scan`, `repo_sync`, `check_bar` (invoked in staged-only mode with `StagedOnly: true`, scoping diff-based gates strictly to `git diff --cached`), `tests_parity`, and automatic `fix_verify_receipt` (when non-exempt files are staged and `HEAD`'s sweep receipt records any pass with `Findings > 0` or non-zero `SeverityTally`—enforcing `VerifyPreCommitFixVerify` including Hard Ban #3 distinct-triager validation and profile-scaled `--siblings-checked` / `--sibling-scope-note` sibling coverage fail-closed in `strict` unless `STEWARDKIT_SKIP_FIX_VERIFY=1`, advisory warning in `standard` unless `STEWARDKIT_REQUIRE_FIX_VERIFY=1`, and skipped in `light`). `default_branch`, `protected_files`, and `check_bar` defer only on a **truly initial zero-commit unborn-`HEAD` commit** (`refs/heads/...` with zero existing commits in the repository), while `blocked_staged_globs`, `secret_scan`, `repo_sync`, and `tests_parity` remain enforced — and `--orphan` branches in repositories that already have commits remain blocked fail-closed.
- **`pre-push`** (6 checks; reads git pre-push refspecs on stdin up to `1 MiB`, supports `PRE_COMMIT_FROM_REF`/`PRE_COMMIT_TO_REF`/`PRE_COMMIT_LOCAL_BRANCH`/`PRE_COMMIT_REMOTE_BRANCH`, and fails closed against `HEAD` on empty stdin): `no_force_push`, `default_branch_push`, `sweep_receipt` (enforces Hard Ban #2 via `sweepreceipt.VerifyReceipt` on each pushed branch ref's `LocalSHA` under default `git.push_policy = "on-delivery"`; deferred under `every-commit`), `check_bar` (auditing the full branch diff with `CheckCommittedHead: true` so uncommitted working-tree reverts or deletions cannot mask committed `HEAD` `blocked_new_globs` or `ratchet_no_growth_globs` violations), `tests_parity`, `findings_hygiene` (enforces structural findings hygiene and committed-`Dropped`-row retention alongside completed, zero-open, cleared-active gates under `git.push_policy = "on-delivery"` so merged branches cannot break post-merge `doctor` / `check-bar` on the base branch; on exempt-only `zero_change_exit` branch pushes, structural findings hygiene and committed-`Dropped`-row retention remain enforced while only the strict completed / zero-open / cleared-active gates are waived; skipped cleanly only in `light` profile, `excluded`, Global `chat`, disabled `docs.findings = ""`, or under `every-commit`).
- **`commit-msg`** (3 checks; takes the commit message file path as the first hook arg, bounded at `256 KiB`): `no_conflict_markers`, `no_machine_paths`, `fix_verify_receipt` (enforced when `STEWARDKIT_REQUIRE_FIX_VERIFY=1` and `profile != "light"`).

| Flag | Default | Description |
| --- | --- | --- |
| `--repo <dir>` | `.` | Target repository directory (walks upward). |
| `--base <ref>` | `STEWARDKIT_BASE_REF` or configured `git.default_branch` | Base git ref to diff and verify sweep receipts against (falls back to `STEWARDKIT_BASE_REF`, then configured `git.default_branch` or inferred in Global Mode). Explicit base refs must resolve to a genuine branch ref under `refs/heads/` or `refs/remotes/`; never weakens `default_branch` / `default_branch_push` protection against `git.default_branch`, and fails closed on revspecs, raw commit OIDs, tags, `HEAD`/`@`, or the current/pushed branch. |
| `--home <dir>` | current home | Override user home directory for user-config and external sweep receipt resolution. |
| `--json` | `false` | Emit structured JSON (`ok`, `mode`, `hook`, `blocked`, `checks`, `summary`). |

#### `stewardkit hooks guard [repo]`

Pure-Go `<10ms` runtime tool-call guard evaluating hook JSON payloads on stdin (bounded at `1 MiB`; zero subprocess spawns on the `PreToolUse` fast path) across all **13 native shell-command lifecycle-hook wire formats** (`antigravity`, `claude`, `codex`, `copilot`, `junie`, `qwen`, `hermes`, `cursor`, `windsurf`, `gemini`, `cline`, `kiro`, `factory`, auto-detecting envelope structure and harness-specific event names when `--format` is omitted, with Claude snake_case always winning over mixed Antigravity fields so enforcement cannot be downgraded) using `mvdan.cc/sh/v3/syntax` (`LangBash`) static POSIX/Bash AST parsing (with bounded direct wrapper/subshell unwrapping, `O(N)` fail-closed `shell_parse_limit` checks on `env -S`, hex/octal/NUL ANSI-C `$'...'` escapes, and non-Bash inline subshells (`cmd`/`pwsh`/`fish`) or Zsh-only syntax, exact Git long/short flag matching, built-in `git stage` synonym parity alongside `git add`, and bounded distinct path resolution via `maxGuardResolvedPaths` and the `2 MiB` cumulative candidate-path byte cap `maxGuardResolvedPathBytes`). **`mvdan.cc/sh/v3/syntax` (`LangBash`) fails closed with `shell_parse_limit` on any parse error or raw NUL byte (zero hand-rolled fallback shell lexer).** Emits each target harness's native wire protocol: Claude-compatible formats (`claude`, `codex`, `junie`, `qwen`, `kiro`, `factory`) emit `GuardDecision` + `hookSpecificOutput` and exit **`2`** on deny (`0` on allow, `1` on operational/parse error); `windsurf` and `hermes` emit native deny/continue JSON with exit **`2`** on block; and `antigravity` (strict protojson `{}` / `{"decision":"deny","reason":"..."}`), `copilot` (`permissionDecision`), `cursor` (`permission`), `gemini` (`decision`), and `cline` (`{"cancel":true,"errorMessage":"..."}`) emit structured wire JSON on exit **`0`** so each host blocks cleanly rather than failing open. Supports `--event Stop` active-freeze continuation reminders and honors `excluded` mode silently.

- **`PreToolUse` ordered rules:** (1) `force_push` (all sessions: `-f`/`--force`/`--force-with-lease`/`--force-if-includes`, combined short `-f` flags, and `+` forced refspecs), (2) `git_hook_bypass` (blocking `--no-verify`, `commit -n`, `-c`/`--config-env` `core.hooksPath` overrides, mutating `git config core.hooksPath` / `core` section removal or rename, `GIT_CONFIG_PARAMETERS`/`GIT_CONFIG_KEY_*` environment overrides, `hooks uninstall`, `user-config init`/`backfill` (whereas `user-config set-tier` remains allowed outside active freezes and read-only/`git-workflow`/`docs-only`/`specialist-author` subagent write-authority checks for `steward-init`'s guided `tier_map` flow), and direct agent file writes to `.stewardkit.local.toml` or resolved user `config.toml` across all sessions, plus `agent_allow_once_blocked` blocking agent `stewardkit hooks allow-once` in `standard`/`strict` unless personal/local `hygiene.allow_agent_allow_once = true`), (3) `blocked_staged_globs` on `git add` / `git stage` (all sessions), (4) `active_freeze` while `active_freeze.json` is active (all sessions, covering file writes, mutating `git`/`gh pr`, repo-writing `stewardkit check-tests --scaffold --write` without `--dry-run`, repo-writing `stewardkit scaffold-ci` without `--check`/`--dry-run`, and mutating `stewardkit user-config set-tier` without `--dry-run`), (5) `protected_files` and Project Mode `bar.blocked_new_globs` (`bar.protected_files` on file writes, plus `bar.blocked_new_globs` on both file-write tools and subagent-spawn prompts *before* launch, with inline `os.Root` existence inspection capped at `512` inspections, case-insensitive deduplication, memoized parent-directory canonicalization up to `256` lookups, and a fail-closed `1 MiB` combined prompt/task scan cap; `bar.ratchet_no_growth_globs` is enforced deterministically via `git diff --numstat` in `check-bar`, `sweep-prep`, and native `pre-commit`/`pre-push` Git hooks to keep `PreToolUse` `<10ms` and zero-subprocess; overridable via single-use `allow-once` token for `protected-file` or `all`), (6) Hard Ban #1 (`hard_ban_1_lead_edit` / `hard_ban_1_lead_git`) on lead sessions (`agent_type == ""`, or matching `STEWARDKIT_LEAD_CONVERSATION_ID` in Antigravity) whenever subagents are active (`orchestration_mode = "subagents"`, or `"auto"` with `--assume-subagents` / `STEWARDKIT_SUBAGENTS_ACTIVE=1`; covers repo file writes, mutating `git` / `gh pr`—including `sweepreceipt.VerifyReceipt` enforcement on `gh pr {create,ready,merge}` in `standard`/`strict` under `git.push_policy = "every-commit"`—repo-writing `stewardkit check-tests --scaffold --write` without `--dry-run`, and repo-writing `stewardkit scaffold-ci` without `--check`/`--dry-run`; overridable via single-use `allow-once` token for `lead-edit`, `git-mutate`, or `all`), and (7) **`unbound_subagent_spawn`** on subagent-spawning tool calls (`Agent`, `Task`, `invoke_subagent`, `swarm(action="add")`, `spawn_agent`, `new_task`, `runSubagent`, `use_subagent`, `delegate_task`) strictly when `orchestration_mode != "single-agent"` and `require_specialist_skills = true` (falling back to profile defaults: `strict = true`, `standard = false`, `light = false`; including built-in read-only/exploration/planning subagents `research`, `Explore`, `Plan`), requiring a concrete, real non-symlink regular-file `SKILL.md` path and `Loaded skill:` citation instruction in the spawn prompt (overridable via single-use `allow-once --action all`), followed by (8) **`invalid_specialist_skill`** (running in-memory Gate A–E validation on explicitly referenced repo/cache/tailored `SKILL.md` files across all profiles), **`subagent_domain_mismatch`** (in Project Mode when `profile != "light"` on explicit `SKILL.md` references, or whenever `require_specialist_skills = true`: rejecting `0` or `>= 2` resolved domains on `Loaded skill:` lines, bundled `skills/steward-*/SKILL.md` binding, `hooks install` / non-`--user` `hooks harness install` on `git-workflow`, and `git-workflow` content-mutating `stewardkit` commands; plus in `strict` or `require_specialist_skills = true`: enforcing structural `subagent_type` compatibility for `Plan`/`research`/`Explore`), and **`subagent_write_authority`** (in `strict` or `require_specialist_skills = true`: enforcing execution-time `WriteAuthority` on domain-typed/read-only `AgentType`s), and (9) **`model_inherit_blocked` & `model_below_floor`** (`internal/hooks/guard_subagent.go`, when `specialists.model_routing = "recommended"` on `model`-capable tools `invoke_subagent`, `swarm` incl. nested worker objects, `Agent`, `Task`, `spawn_agent`, exempting tools without a `model` parameter): `model_inherit_blocked` blocks omitted `model`/`Model` or `"inherit"` always in `strict`, only when the active harness has `tier_map` configured in `standard` (advisory otherwise), and never in `light` (overridable via `allow-once --action model-inherit` or personal/local `model_routing = "inherit"`); `model_below_floor` verifies mapped explicit concrete models against configured `tier_map` in `standard`/`strict` (enforcing `minEffort` alongside `minTier` including `.domains` overrides, relaxing unmapped concrete models to a non-blocking advisory warning when `tier_map` is configured, falling back cleanly to blueprint defaults when `tier_map` is unconfigured, keeping `model_below_floor` advisory in `light`, and requiring single-use `allow-once --action all` when overridden), emits below-recommended advisories when a spawn meets the floor but falls below `recommended_model_tier`/`recommended_effort`, and injects verified spawn-binding `additionalContext` (`domain`, `baseline`, `floor`, launched `model`/`tier`/`effort`/`source`) on every allowed spawn. `stewardkit hooks guard` registers `stewardkitSubcmdClassifiers["spec"]` inside `internal/hooks/guard_subagent.go` (**0 lines added to ratcheted `internal/hooks/guard.go`**), permitting external-state `stewardkit spec {save,validate,show,clear}` cleanly for Lead sessions (under Hard Ban #1), during `active_freeze`, and for `AgentType: "architect"` (under `subagent_write_authority`) while still catching `--home ./in-repo` tampering. On subagent/`swarm` coding stack spawns (`DomainKindStack` except `testing`/`prompt-engineering`) and Lead `send_message`/`SendMessage` dispatches (across all 8 tool-matcher harnesses in `PreToolUse`/`BeforeTool` only; `send_message` skips spawn-only checks and worker replies) when `specialists.architect_handoff != "off"`, `profile != "light"`, `orchestration_mode != "single-agent"`, and `!nonGitGlobal` with no saved branch spec (`!sweepreceipt.HasBranchSpec`), `hooks guard` enforces a conditional hard-blocking spec gate (`architect_spec_missing`, overridable via single-use `allow-once --action architect-spec`): `"always"` hard-blocks coding spawns and code/config `send_message` dispatches, `"auto"` hard-blocks multi-file (`>= 2` non-doc code/config files) or boundary/hub/security/protected/blocked/ratchet targets while keeping trivial 1-file fixes as non-blocking `additionalContext` advisories, and `HasBranchSpec` integrity/symlink errors fail closed under blocking policy. In enforced mode (`strict` / `require_specialist_skills = true`), genuine read-only runtime subagents (`subagent_type` / `TypeName` / `SubagentName` exclusively `research` or `Explore`, never display labels such as `name` or `Role`) are exempt so pre-spec single-subsystem exploration does not deadlock. In non-enforced mode (`standard` / Global Mode with `require_specialist_skills = false`), the gate covers bound coding stack spawns, multi-domain Global Mode spawns containing any coding domain, unbound coding-typed spawns, unbound generic/untyped spawns targeting code/config files (`"always"` blocks any code/config file; `"auto"` blocks multi-file/boundary targets and emits advisory on 1-file fixes; pure prose/docs stays silent allow), and Lead `send_message`/`SendMessage` dispatches, while skipping genuine read-only runtime `research`/`Explore` spawns and (when no coding domain is loaded) non-coding runtime types (`Plan`, non-coding canonical domains). Also enforces `coordinator_pause_required` via external `coordinator_ack_pending.json` (written when `compact-reminder` requires pause-and-verify under the active profile on the 8 lead-`Stop`-capable harnesses—`antigravity`, `codex`, `copilot`, `junie`, `qwen`, `cursor`, `windsurf`, `factory`—and cleared automatically on `Stop` or after a short TTL). Fail-closed guards also deny with **`invalid_target_path`** on unresolvable file targets and file-write (`Write`/`Edit`/`MultiEdit`) `maxGuardResolvedPaths` / `maxGuardResolvedPathBytes` (`2 MiB`) cap overflows, and with **`shell_parse_limit`** on `git add` / `git stage` `maxGuardResolvedPaths` / `maxGuardResolvedPathBytes` (`2 MiB`) cap overflows, any `LangBash` parse error, raw NUL byte, `env -S` or non-Bash inline subshell (`cmd`/`pwsh`/`fish`) and Zsh-only syntax fail-closed rejection, hex/octal/NUL ANSI-C `$'...'` escapes, or static AST/nesting/recursion/command cap overflow (`PostToolUse` truncates cleanly at `maxGuardResolvedPaths` / `maxGuardResolvedPathBytes` with an advisory note). **Both `invalid_target_path` and `shell_parse_limit` run before `allow-once` and are NEVER bypassed by `allow-once --action all`**; workarounds are splitting oversized edits/commands into smaller batches, quoting/rewriting commands as valid POSIX/Bash syntax (e.g., `git add ':(literal)file'`), or running rare exotic non-Bash commands directly in the owner's terminal outside the agent hook.
- **Non-git & Global Mode runtime scoping:** In a **non-git directory without `.stewardkit.toml`**, `stewardkit hooks guard` (subagent binding, Lead edit/git-mutate Hard Ban #1, and `PostToolUse` advisories) acts as a **silent pass-through** (empty `{}` output, zero workflow noise or subagent blocking during non-coding sessions). In a **git repository without `.stewardkit.toml` (Global Mode)**, safety hard bans (`force_push`, `git_hook_bypass`, `blocked_staged_globs`, `active_freeze`) stay active while physical `unbound_subagent_spawn` enforcement activates strictly when `require_specialist_skills = true` is explicitly configured in `~/.config/stewardkit/config.toml` (and `orchestration_mode != "single-agent"`), and `subagent_domain_mismatch` applies in Project Mode non-`light` on explicit `SKILL.md` references or whenever `require_specialist_skills = true`. Paths matching `projectless.exclude_paths` (`excluded` mode) remain a complete silent no-op.
- **Threat-model boundary (`docs/intent.md` 1.28):** `hooks guard` is a `<10ms` static `LangBash` AST defense-in-depth guardrail against ordinary/accidental agent workflow violations (NOT an adversarial OS jailbreak sandbox). All five of the following are **explicitly blocked non-goals** enforced at the native Git hook (`pre-commit`/`pre-push`/`commit-msg`), `os.Root`/sink refusal, branch-protection/CI, and human/PR review boundaries: (1) reintroducing a hand-rolled fallback shell scanner/lexer for `LangBash` parse errors; (2) emulating non-Bash shell dialects (`cmd.exe`, PowerShell, Fish, Zsh-only syntax/options such as `rcquotes`/`=(...)`, and GNU-vs-FreeBSD `env -S` quoting/flag parity beyond simple `O(N)` structural fail-closed checks); (3) symbolic evaluation of runtime indirection (variable/parameter/array expansion, command-output synthesis, base64/hex decoding pipelines, external rc aliases/functions, opaque scripts, or arbitrary language interpreters such as `python -c`, `perl -e`, PowerShell `-EncodedCommand`); (4) shell control-flow, scoping, clobbering, or cwd emulation (uses strictly monotonic fail-closed structural invariants rather than emulating `if`/`case`/`for`/`while`/`break`/`continue`/`eval`/builtin-flag state machines or shell cwd tracking); and (5) adversarial CLI flag-smuggling and wrapper-obfuscation arms races (obscure GNU/Git `getopt_long` prefix tricks, arbitrary wrapper flag matrices, adversarial command-smuggling tricks, adversarial subagent/swarm JSON payload splitting, multi-field prompt-smuggling across `brief`/`prompt`/`tasks`/`workers`, and synthetic multi-thousand-element task-array DoS fuzzing—`hooks guard` enforces bounded structural caps against ordinary/accidental workflow violations, while adversarial payload smuggling is governed at `skills validate`, native Git hooks, CI, and human/PR review). Round 2+ fixes must not invent new parsers or command unwrappers mid-sweep, and on the very first `non_convergence` check-in the coordinator must not merely request rubber-stamp `--ack-non-convergence` approval—it must diagnose converging vs. oscillating findings and present early-exit options upfront: (1) clarify the threat-model/scope boundary in `docs.intent` + `AGENTS.md` and remove unnecessary out-of-boundary complexity, (2) replace fragile branching with a simpler monotonic invariant or vetted dependency, or (3) a bounded final patch with an explicit hard-stop ceiling.
- **`PostToolUse` & `Stop` checks:** On `PostToolUse` file writes, appends advisory `additionalContext` when edited `docs.tests` leaks concrete test figures (`no_test_figures_in_docs`), an edited Project Mode repo specialist (`<repo_dir>/<domain>/SKILL.md`) fails 5-gate validation, or an edited `.stewardkit.toml` fails validation or introduces managed-shim sync drift; on subagent tool responses (`Agent`, `Task`, `invoke_subagent`, `swarm(action="add")`) when `orchestration_mode != "single-agent"` and `require_specialist_skills = true` (falling back to profile defaults: `strict = true`, `standard = false`, `light = false`), verifies that the returned subagent response includes a `Loaded skill:` citation (matching bundled Claude Code `hooks/hooks.json` matchers `Write|Edit|MultiEdit|NotebookEdit|Bash|Agent|Task|invoke_subagent|SendMessage|send_message` on `PreToolUse` and `Write|Edit|MultiEdit|NotebookEdit|Agent|Task|invoke_subagent` on `PostToolUse`); and on `--event Stop` (bundled in native Antigravity root `hooks.json`), emits an active-freeze continuation reminder if `active_freeze.json` is still active.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` / `--repo <dir>` | stdin `cwd` or `.` | Target repository directory (walks upward; positional `[repo]` and `--repo` are mutually exclusive). |
| `--event <PreToolUse\|PostToolUse\|Stop>` | stdin `hook_event_name` or `PreToolUse` | Hook event name to evaluate (`Stop` checks for an active sweep freeze lockfile and emits a continuation reminder). |
| `--format <harness>` | auto-detected (`claude`) | Hook wire format across all 13 supported lifecycle-hook harnesses (`antigravity`, `claude`, `codex`, `copilot`, `junie`, `qwen`, `hermes`, `cursor`, `windsurf`, `gemini`, `cline`, `kiro`, `factory`). Auto-detects stdin payload envelopes when omitted; emits each harness's native wire protocol and exit-code convention (`2` on deny for `claude`/`codex`/`junie`/`qwen`/`kiro`/`factory`/`windsurf`/`hermes`; `0` with structured deny JSON for `antigravity`/`copilot`/`cursor`/`gemini`/`cline`). |
| `--assume-subagents` | `false` | Treat `orchestration_mode = "auto"` as having subagents active (equivalent to `STEWARDKIT_SUBAGENTS_ACTIVE=1`). |
| `--home <dir>` | current home | Override user home directory for user-config, freeze lockfile, and allow-once token resolution. |
| `--json` | `false` | Output guard decision JSON cleanly without stderr summary lines on deny. |

#### `stewardkit hooks compact-reminder [repo]`

Build a concise Hard Ban #4 workflow reminder for `PreCompact` or `SessionStart` (Turn 0 `startup`/`resume`/`clear`/`compact` — using empty `""` matchers on `claude` and `factory` and passing `--harness <id>` across all 8 `SessionStart` harnesses; `gemini` and `kiro` `BeforeTool`/`PreToolUse` matchers also include subagent spawn tools) hooks containing live config policy, git branch/HEAD, freeze lockfile state, sweep receipt status (`verified`, `zero_change`, `pending`, `missing`), open findings count, all five Hard Bans plus Standing Guardrails (including mandatory specialist binding when `require_specialist_skills = true`), the whole-class sibling coverage reminder, mandatory `steward-orchestrate` / `steward-sweep` / `coordinator` `SKILL.md` re-read paths, active `architect_handoff` mode and branch Architect Spec path/revision/`updated_at`/`owner_checkin_required` status (or a concise 1-line hint when absent and `!= "off"`), and live model-routing state (`model_routing`, `coordinator_model_routing`, `coordinator_skill_path`, `coordinator_recommendation`, and `tier_map`, filterable via `--harness` -> `STEWARDKIT_HARNESS` -> explicit `--format` -> unambiguous auto-detected non-Claude stdin format (`antigravity`, `cursor`, `copilot`, `windsurf`, `gemini`, `hermes`, `cline`) -> all configured harnesses). When `[repo]`/`--repo` is omitted, extracts piped stdin JSON `cwd` (and fallback `hook_event_name` when `--event` is omitted). Acts as a silent `{}` pass-through in non-git directories without `.stewardkit.toml` (zero workflow noise in non-coding sessions), stays active in Global Mode git repositories without `.stewardkit.toml`, and honors `excluded` mode cleanly without disk I/O.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` / `--repo <dir>` | stdin `cwd` or `.` | Target repository directory (walks upward; positional `[repo]` and `--repo` are mutually exclusive). |
| `--event <PreCompact\|SessionStart>` | stdin `hook_event_name` or `PreCompact` | Compaction/session hook event name. |
| `--format <harness>` | auto-detected (`claude`) | Hook wire format across all 13 supported lifecycle-hook harnesses (`antigravity`, `claude`, `codex`, `copilot`, `junie`, `qwen`, `hermes`, `cursor`, `windsurf`, `gemini`, `cline`, `kiro`, `factory`); `--format antigravity` emits strict protojson `{"injectSteps":[{"systemMessage":{"systemMessage":"..."}}]}` on `SessionStart` (or `{}` cleanly in `excluded` mode or non-git directories without `.stewardkit.toml`). |
| `--harness <id>` | `STEWARDKIT_HARNESS`, `--format`, auto-detected non-Claude stdin format, or all configured | Filter rendered `tier_map` entries in the compaction reminder to specific canonical harness ID(s) (repeatable or comma-separated; fails closed on blank/unknown tokens). Fallback order when omitted: `STEWARDKIT_HARNESS` -> explicit `--format` -> unambiguous auto-detected non-Claude stdin format (`antigravity`, `cursor`, `copilot`, `windsurf`, `gemini`, `hermes`, `cline`) -> all configured harnesses. |
| `--base <ref>` | configured `git.default_branch` | Base git ref used to check sweep receipt status. |
| `--home <dir>` | current home | Override user home directory for user-config and external state resolution. |
| `--json` | `false` | Emit structured JSON (`ok`, `mode`, `event`, `profile`, `orchestration_mode`, `push_policy`, `delivery_mode`, `model_routing?`, `coordinator_model_routing?`, `coordinator_skill_path?`, `coordinator_recommendation?`, `tier_map?`, `architect_handoff?`, `architect_spec?`, `branch`, `head_sha`, `freeze_active`, `receipt_status`, `open_findings_count`, `required_reads`, `reminder_markdown`, `additionalContext`, and `hookSpecificOutput` `{hookEventName, additionalContext}`). |

#### `stewardkit hooks harness {install, check, list} [repo]`

Inspect all 19 canonical harnesses' lifecycle-hook capabilities (`list`), or idempotently merge (`install`) / verify (`check`) StewardKit's canonical lifecycle hooks across all **13 native shell-command hook harnesses** (`antigravity`, `claude`, `codex`, `copilot`, `junie`, `qwen`, `hermes`, `cursor`, `windsurf`, `gemini`, `cline`, `kiro`, `factory`) while preserving all existing user settings, comments (via `go.yaml.in/yaml/v4` `yaml.Node` surgical merging for Hermes), and non-StewardKit hook entries verbatim (`# stewardkit:managed-hook` sentinel verification for Cline executable scripts). The **6 `not_applicable` harnesses** (`opencode`, `pi`, `deepseek`, `goose`, `roo`, `amp`) fail closed on `install` and `check` with their verified upstream rationale. `install` rejects `excluded` mode fail-closed; `check` returns `action = "excluded"` cleanly in `excluded` mode and exits `1` when hooks are `missing` or `drifted`.

- **`stewardkit hooks harness list [--json]`:** Emits the complete 19-harness lifecycle hook capability registry (`ok`, `total`, `supported_count`, `not_applicable_count`, `harnesses` `[{id, display_name, status, wire_format?, config_kind?, repo_path_rel?, user_path_rel?, events, rationale?}]`).

| Flag (`install` / `check`) | Default | Description |
| --- | --- | --- |
| `repo` / `--repo <dir>` | `.` | Target repository directory (walks upward; positional `[repo]` and `--repo` are mutually exclusive). |
| `--harness <id>` | `claude` | Target canonical coding harness (`antigravity`, `claude`, `codex`, `copilot`, `junie`, `qwen`, `hermes`, `cursor`, `windsurf`, `gemini`, `cline`, `kiro`, or `factory`; `opencode`, `pi`, `deepseek`, `goose`, `roo`, and `amp` fail closed as `not_applicable` with rationale). |
| `--user` | `false` | Target user-level config (`0700`/`0600`) instead of repo-level (`0755`/`0644`); rejected for repo-only `copilot` unless `--settings <path>` is supplied. Default `--user` hook paths (including via `stewardkit install-global`) preserve dotfiles-symlinked parent directories under `$HOME` and `$HERMES_HOME` (e.g., GNU Stow, chezmoi, Nix, or external-volume `~/.gemini`/`~/.claude`/`$HERMES_HOME` links) via `fsutil.ResolveDirStrictCycles` (matching `installer.InstallGlobal`), while still failing closed on broken/cyclic symlinks, `symlink/..` traversals, non-directory targets, leaf symlinks on settings files or Cline hook scripts, and all intermediate/leaf symlinks on repo-level and custom `--settings` paths. |
| `--settings <path>` | harness default path | Explicit override path to the target hook config file or Cline hooks directory (rejects symlinks/junctions; enforces repository containment for repo-relative targets). |
| `--home <dir>` | current home | Override user home directory for `--user` settings (including `$HERMES_HOME` containment) and user-config resolution. |
| `--json` | `false` | Emit structured JSON (`ok`, `mode`, `harness`, `settings_path`, `action` in `installed\|up_to_date\|drifted\|missing\|excluded`, `events`, `issues`). |

##### 19-Harness Lifecycle Hook Capability Matrix (`hooks.HarnessHookRegistry`)

| Harness ID | Status | Wire Format / Kind | Repo Path | User Path (`--user`) | Events / Upstream Rationale |
| --- | --- | --- | --- | --- | --- |
| `antigravity` | `supported` | `antigravity` (`json`) | `.agents/hooks.json` | `~/.gemini/config/hooks.json` | `PreToolUse`, `SessionStart`, `Stop` *(matches bundled root `hooks.json`)* |
| `claude` | `supported` | `claude` (`json`) | `.claude/settings.json` | `~/.claude/settings.json` | `PreToolUse`, `PostToolUse`, `PreCompact`, `SessionStart` *(matches bundled `hooks/hooks.json`)* |
| `codex` | `supported` | `codex` (`json`) | `.codex/hooks.json` | `~/.codex/hooks.json` | `PreToolUse`, `PostToolUse`, `SessionStart`, `Stop` |
| `copilot` | `supported` | `copilot` (`json`) | `.github/hooks/stewardkit.json` | — *(repo-only)* | `preToolUse`, `postToolUse`, `sessionStart`, `agentStop`, `subagentStop` |
| `junie` | `supported` | `junie` (`json`) | `.junie/config.json` | `~/.junie/config.json` | `PreToolUse`, `PostToolUse`, `Stop` |
| `opencode` | `not_applicable` | — | — | — | TypeScript/JS plugin API only (`.opencode/plugin/*.ts`); no declarative shell-command hook config. |
| `pi` | `not_applicable` | — | — | — | TypeScript extension API only (`.pi/extensions/*.ts` / `~/.pi/agent/extensions/`); no declarative shell-command hook config. |
| `qwen` | `supported` | `qwen` (`json`) | `.qwen/settings.json` | `~/.qwen/settings.json` | `PreToolUse`, `PostToolUse`, `PreCompact`, `SessionStart`, `Stop` |
| `deepseek` | `not_applicable` | — | — | — | Requires `@deepseek-ai/dsh-hooks-claude-code` compatibility bridge (install `--harness claude`) or native Cordis TS plugins. |
| `goose` | `not_applicable` | — | — | — | Hooks live inside extension manifests (`hooks/hooks.json`), not a standalone repo/user settings file. |
| `hermes` | `supported` | `hermes` (`yaml`) | `.hermes/config.yaml` | `~/.hermes/config.yaml` *(`$HERMES_HOME`)* | `pre_tool_call`, `post_tool_call`, `on_session_start`, `subagent_stop` *(surgical `go.yaml.in/yaml/v4` merge)* |
| `cursor` | `supported` | `cursor` (`json`) | `.cursor/hooks.json` | `~/.cursor/hooks.json` | `beforeShellExecution`, `beforeMCPExecution`, `afterFileEdit`, `stop` |
| `windsurf` | `supported` | `windsurf` (`json`) | `.windsurf/hooks.json` | `~/.codeium/windsurf/hooks.json` | `pre_run_command`, `pre_write_code`, `post_write_code`, `pre_mcp_tool_use`, `post_cascade_response` |
| `gemini` | `supported` | `gemini` (`json`) | `.gemini/settings.json` | `~/.gemini/settings.json` | `BeforeTool`, `AfterTool`, `PreCompress`, `SessionStart` |
| `cline` | `supported` | `cline` (`script`) | `.clinerules/hooks` | `~/Documents/Cline/Hooks` | `PreToolUse`, `PostToolUse` *(`# stewardkit:managed-hook` executable scripts)* |
| `roo` | `not_applicable` | — | — | — | No native upstream `PreToolUse`/`PostToolUse` lifecycle hook system yet (static auto-approval and denied commands only). |
| `amp` | `not_applicable` | — | — | — | Static `amp.permissions` glob rules and TypeScript plugins (`.amp/plugins/*.ts`); no declarative shell-command hook config. |
| `kiro` | `supported` | `kiro` (`json`) | `.kiro/hooks/stewardkit.json` | `~/.kiro/hooks/stewardkit.json` | `PreToolUse`, `PostToolUse` |
| `factory` | `supported` | `factory` (`json`) | `.factory/settings.json` | `~/.factory/settings.json` | `PreToolUse`, `PostToolUse`, `PreCompact`, `SessionStart`, `Stop` |

#### `stewardkit hooks allow-once [repo]`

Grant a single-use, time-bounded escape-hatch token (`allow_once.json`, `0600`) in the external zero-footprint sweep store (`$XDG_STATE_HOME/stewardkit/repos/<repo-id>/sweeps/` or Windows `%LOCALAPPDATA%`) for an explicit owner-approved exception. Grant and consume operations are serialized inside `os.Root` via an exclusive `allow_once.lock` lockfile (with automatic stale-lock recovery). On its first matching `stewardkit hooks guard` check, the token is atomically bound to the call's canonical SHA-256 `CallFingerprint` (incorporating `cwd` and `effectiveCwd` so relative-path edits in another directory cannot replay it) and `consumed_action` (`consumed_call_hash`, `consumed_action`, `consumed_at`, preventing `--action all` cross-action replay) for a short 5-second duplicate-hook grace window so concurrent user-level and repo-level harness hooks firing on the exact same tool call succeed cleanly, while any distinct second call, wrong or mismatched action, or expired/clock-skewed reuse immediately purges the token and denies (tokens without a `CallFingerprint` are deleted immediately on first use, and expired tokens are auto-cleaned). Rejects `excluded` mode fail-closed.

| Flag | Default | Description |
| --- | --- | --- |
| `repo` / `--repo <dir>` | `.` | Target repository directory (walks upward; positional `[repo]` and `--repo` are mutually exclusive). |
| `--action <name>` | `all` | Exception scope: `lead-edit`, `git-mutate`, `protected-file`, `model-inherit`, `architect-spec`, or `all` (owner-terminal-only by default in `standard`/`strict` via `hygiene.allow_agent_allow_once = false`; permitted for agents in `light` or when `hygiene.allow_agent_allow_once = true` in personal/local config). |
| `--reason <text>` | *(required)* | Mandatory non-empty human-readable reason for the owner-approved exception. |
| `--ttl <duration>` | `10m` | Token time-to-live as a Go duration string (`> 0`, maximum `60m`). |
| `--home <dir>` | current home | Override user home directory for user-config and external store resolution. |
| `--json` | `false` | Emit structured JSON (`ok`, `mode`, `granted`, `consumed`, `token_path`, `token` `{schema_version, action, reason, created_at, expires_at}`). |

#### Hook Environment Overrides

| Environment Variable | Applies To | Behavior |
| --- | --- | --- |
| `STEWARDKIT_BASE_REF` | `hooks run pre-commit`, `hooks run pre-push`, `hooks run commit-msg` | Overrides the diff/receipt base ref (e.g., `release/next` for rolling-release branches) when `--base` is not passed; must resolve to a genuine branch ref under `refs/heads/` or `refs/remotes/`, never weakens `default_branch` / `default_branch_push` checks against `git.default_branch`, and fails closed on revspecs, raw commit OIDs, tags, `HEAD`/`@`, or the current/pushed branch. |
| `STEWARDKIT_ALLOW_DEFAULT_BRANCH` | `hooks run pre-commit`, `hooks run pre-push` | When set to `1`, allows committing directly on `git.default_branch` (`pre-commit`) or pushing directly to `git.default_branch` under `git.delivery_mode = "pull-request"` (`pre-push`). |
| `STEWARDKIT_ALLOW_PROTECTED` | `hooks run pre-commit`, `hooks run pre-push` | When set to `1`, allows staged edits to `bar.protected_files` (`pre-commit`) and downgrades folded `check-bar` `protected_files` violations after explicit owner approval. |
| `STEWARDKIT_REQUIRE_FIX_VERIFY` | `hooks run commit-msg`, `hooks run pre-commit` | When set to `1`, activates `fix_verify_receipt` in `commit-msg` and promotes `standard` profile's advisory `pre-commit` warning to fail-closed when `profile != "light"`, requiring a clean `--pre-commit --pass fix-verify` stamp (with distinct triager `--agent-id`) before committing Round 2+ fixes (`STEWARDKIT_SKIP_FIX_VERIFY=1` overrides `strict` auto-enforcement). |
| `STEWARDKIT_SUBAGENTS_ACTIVE` | `hooks guard` | When set to `1`, treats `orchestration_mode = "auto"` as having subagents active, enforcing Hard Ban #1 (`hard_ban_1_lead_edit` / `hard_ban_1_lead_git`) on lead sessions (equivalent to `--assume-subagents`). |
| `STEWARDKIT_LEAD_CONVERSATION_ID` | `hooks guard` | Optional Lead conversation ID used to identify the Lead session for Hard Ban #1 and `send_message` worker-reply disambiguation in Antigravity `PreToolUse` hooks. |
| `STEWARDKIT_HARNESS` | `hooks compact-reminder`, `sweep-prep`, `skills match` | Optional canonical harness ID override filtering rendered `tier_map` entries when `--harness` is omitted. |
| `STEWARDKIT_SKIP_FIX_VERIFY` | `hooks run pre-commit` | When set to `1`, overrides `strict` profile's automatic `fix_verify_receipt` enforcement on `pre-commit` after explicit owner approval. |

#### Profile-Calibrated Enforcement Matrix (`light` vs. `standard` vs. `strict`)

| Capability / Gate | `light` | `standard` | `strict` |
| --- | --- | --- | --- |
| `hygiene.allow_agent_allow_once` *(personal/local overridable)* | `true` (agent may invoke `allow-once --reason`) | `false` (owner-terminal-only) | `false` (owner-terminal-only) |
| Coordinator Pause-and-Verify (`coordinator_model_routing = "advisory"`) | Non-blocking 1-line note only | Pause & verify on phase escalation (1-line note on routine Turn 0) | Pause & verify on both Turn-0 mismatch & phase escalation |
| `model_inherit_blocked` (`model`-capable tools) | Advisory only | Blocks only when `tier_map` is configured for active harness | Always blocks (even when `tier_map` is unconfigured) |
| `model_below_floor` (explicit model) | Advisory only | Blocks vs. configured `tier_map` (incl. explicit effort floor), or below-floor literal tier *(unmapped concrete models emit non-blocking advisory when `tier_map` is configured; overridable via `allow-once --action all`)* | Blocks vs. configured `tier_map` (incl. explicit effort floor), or below-floor literal tier *(unmapped concrete models emit non-blocking advisory when `tier_map` is configured; overridable via `allow-once --action all`)* |
| `unbound_subagent_spawn` | Skipped unless `require_specialist_skills = true` | Skipped unless `require_specialist_skills = true` | Active (profile default `require_specialist_skills = true`; override via `require_specialist_skills = false`) |
| `architect_spec_missing` (`specialists.architect_handoff`) | Skipped (unconditionally skipped in `light` profile and `single-agent` mode; profile default `architect_handoff = "off"`) | `"auto"` (blocks multi-file/boundary coding spawns, unbound generic code/config & multi-domain Global Mode spawns, & Lead `send_message` dispatches; trivial 1-file fixes advisory; skips runtime-only `research`/`Explore` & unbound non-coding `Plan`; overridable via `allow-once --action architect-spec`) | `"auto"` (blocks multi-file/boundary coding spawns & Lead `send_message` dispatches; trivial 1-file fixes advisory; exempts runtime-only `research`/`Explore` for pre-spec exploration; overridable via `allow-once --action architect-spec`) |
| `invalid_specialist_skill` (Gate A–E) | Active when repo/cache/tailored `SKILL.md` referenced | Active | Active |
| `subagent_domain_mismatch` | Skipped unless `require_specialist_skills = true` | Active on explicit `SKILL.md` references in Project Mode *(structural `subagent_type` gated to `strict`/`require_specialist_skills`)* | Active |
| `subagent_write_authority` (execution-time `WriteAuthority`) | Off unless `require_specialist_skills = true` | Off unless `require_specialist_skills = true` | Active |
| Round 2+ `fix_verify_receipt` (`pre-commit`) | Skipped | Advisory warning (`STEWARDKIT_REQUIRE_FIX_VERIFY=1` to enforce) | Auto-enforced fail-closed (`STEWARDKIT_SKIP_FIX_VERIFY=1` to skip) |
| `every-commit` PR receipt gate (`gh pr {create,ready,merge}`) | Skipped | Active | Active |
| Anti-tamper lock (`.stewardkit.local.toml` & user `config.toml` writes) | Active | Active | Active |

#### Exit Codes (`stewardkit hooks`)

- **`0`**: Hook install/uninstall/status, hook run (unblocked), `hooks guard` allow (or exit-`0` wire-protocol deny for `antigravity`, `copilot`, `cursor`, `gemini`, and `cline`, which emit structured deny JSON on exit `0` so the host blocks rather than failing open), `compact-reminder`, `harness list`, `harness install`/`check` (up-to-date/excluded), or `allow-once` grant succeeded cleanly.
- **`1`**: Operational, validation, policy, containment, or hook-gate block failure (`hooks run` blocked, `harness check` missing/drifted, `not_applicable` harness on `harness install`/`check`, custom hook conflict without `--force`, `excluded` mode on mutating subcommands, missing `--reason`, invalid `--action`/`--ttl`, or I/O error).
- **`2`**: `hooks guard` explicit policy `deny` (or `Stop` freeze-continuation block) for exit-`2` wire formats (`claude`, `codex`, `junie`, `qwen`, `kiro`, `factory`, `windsurf`, `hermes`) or CLI usage error (combining positional `[repo]` with `--repo`, invalid arguments).

### 18. `stewardkit spec {save, validate, show, clear}`

Manage zero-footprint, per-branch **Architect Spec** contracts stored exclusively outside the repository (`$XDG_STATE_HOME/stewardkit/repos/<repo-id>/specs/` on POSIX or `%LOCALAPPDATA%\stewardkit\repos\<repo-id>\specs\` on Windows, owner-only `0o700` dirs / `0o600` files, `os.Root`-contained, symlink/junction-rejected, serialized with `spec.lock`). Walks upward to `.stewardkit.toml` (stopping at `.git`), works in both Project Mode and Global Mode (`chat` and `external`), and fails closed (exit `1`) on `ModeExcluded` across all four CLI subcommands (`save`, `validate`, `show`, `clear`; library read helpers `sweepreceipt.LoadBranchSpec` / `HasBranchSpec` return absent with zero disk I/O), and on non-git directories or detached `HEAD` whenever `--branch <name>` is omitted (except `spec validate --file <path>`, which validates standalone without a branch and rejects combining `--file` with `--branch` at exit `2`). Permitted for the Coordinator (Lead) and `architect` even under Hard Ban #1 (`lead-edit`) and `active_freeze` (while `hooks guard` catches `--home ./in-repo` tampering).

Every spec is validated deterministically via `internal/mdutil` (Goldmark `ParseGFM`, `Document.Headings()`, and `ExtractInlineCodeSpans` — zero hand-rolled Markdown parsing) for exact ordered 6 H2 sections (`## Component & File Map`, `## Interface & Invariant Contracts`, `## Statechart & Failure Modes`, `## Sibling-Sink Inventory`, `## Hard-Blocker & Trust-Boundary Check`, `## Work Slices & Test Matrix`), non-empty section bodies outside HTML comments, `<= 64 KiB`, NUL-free valid UTF-8, and zero embedded secrets.

- **`stewardkit spec save [repo] --file <path> [--branch <name>] [--reason "<why>"] [--agent-id <id>] [--model-tier <tier|fallback>] [--effort <effort|fallback>] [--home <dir>] [--dry-run] [--json]`:** Safely reads `--file` (rejecting symlinks, junctions, FIFOs, directories, `> 64 KiB`, NUL bytes, and invalid UTF-8), validates all 6 H2 sections and secrets, extracts/normalizes backticked paths in `## Component & File Map` (filtering out pure-numeric dotted tokens, `<tier>/<effort>` pairs, and internal lockfiles via `looksLikeRepoRelativePath`; checking `bar.protected_files`, `bar.blocked_new_globs`, `bar.ratchet_no_growth_globs`, new package/subsystem directories across 10 canonical container roots `internal`/`pkg`/`cmd`/`src`/`lib`/`packages`/`crates`/`apps`/`services`/`modules` when that root already exists in the repo, and `Open Decisions / Unvetted Dependencies` to compute `owner_checkin_required` and `owner_checkin_reasons`), validates optional `--model-tier` / `--effort` against `architect`'s minimum floor (`flagship` / `high`), enforces observed `architect` spawn provenance in `spawn_log.json` under `strict` profile when `orchestration_mode != "single-agent"`, `model_routing != "inherit"`, and `architect_handoff != "off"` (`v1`: `>= 1` qualifying `>= flagship/high` `architect` entry; `v2+`: `>= 1` qualifying `architect` entry with `RFC3339Nano` timestamp after `existing.UpdatedAt`; entries qualify when non-`model`-capable with `source = "inherit_exempt"`, mapped on the active harness's `tier_map` at `>= flagship/high`, or carrying an unmapped concrete model when `resolved_tier` is absent; when `spawn_log.json` exists or any subagent-spawn-capable StewardKit hook is installed across the 11 supported harnesses, missing provenance may be overridden via single-use `allow-once --action architect-spec` without consuming the token on `--dry-run`; when no subagent-spawn hook is installed and `spawn_log.json` does not exist, hookless fallback requires non-empty `--agent-id` plus non-empty `--reason` on `v2+` and emits a non-blocking warning), persists sanitized `--agent-id` as `author_agent_id`, increments monotonic `revision` (`v1` → `v2` → ..., capping stored `revisions` history at the most recent 32 entries) with `RFC3339Nano` timestamps, redacts secrets, and writes `<slug>-<hash>.{md,json}` atomically via `os.Root` (`--dry-run` validates and previews without writing).
- **`stewardkit spec validate [repo] [--file <path>] [--branch <name>] [--home <dir>] [--json]`:** Read-only validation of an unsaved `--file <path>` or the active saved branch spec (`--file` and `--branch` are mutually exclusive, exit code `2`); exits `1` on validation errors.
- **`stewardkit spec show [repo] [--branch <name>] [--meta-only] [--home <dir>] [--json]`:** Prints metadata (including `author_agent_id` when recorded), revision history, and Markdown body (or `--meta-only` / `--json`) of the active branch spec; exits `0` with `exists: false` when absent.
- **`stewardkit spec clear [repo] [--branch <name>] [--all] [--home <dir>] [--dry-run] [--json]`:** Removes external spec files for the current/named branch or `--all` for the repo (`--branch` and `--all` are mutually exclusive, exit code `2`) safely via `removeRegularFileInOpenRoot` (idempotent when already absent).

#### Exit Codes (`stewardkit spec`)

- **`0`**: Operation succeeded (including `spec show` when absent and idempotent `spec clear`).
- **`1`**: Operational, validation, policy, provenance, or `ModeExcluded` error.
- **`2`**: CLI usage error (missing `--file`, empty `--file`/`--branch`, combining `--file` and `--branch` on `spec validate`, or combining `--branch` and `--all` on `spec clear`).

#### JSON Output Fields (`--json`)

| Subcommand | Fields |
| --- | --- |
| `save` | `ok`, `mode`, `dry_run`, `branch`, `branch_key`, `spec_path`, `meta_path`, `revision`, `owner_checkin_required`, `owner_checkin_reasons`, `proposed_paths`, `has_open_decisions`, `warnings`, `metadata` |
| `validate` | `ok`, `spec_sha256`, `owner_checkin_required`, `owner_checkin_reasons`, `proposed_paths`, `has_open_decisions`, `errors`, `warnings` |
| `show` | `ok`, `mode`, `exists`, `branch`, `branch_key`, `spec_path`, `meta_path`, `metadata`, `content` |
| `clear` | `ok`, `mode`, `dry_run`, `clear_all`, `branch`, `removed_count`, `removed_paths` |

### 19. `stewardkit completion {bash, zsh, fish, powershell}`

Generate native shell autocompletion scripts directly from Cobra for `bash`, `zsh`, `fish`, or `powershell` (run `stewardkit completion <shell> --help` for per-shell installation instructions).
