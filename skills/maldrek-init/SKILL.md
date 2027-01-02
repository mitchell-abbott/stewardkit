---
name: maldrek-init
description: >-
  Onboards a new or existing repo onto Maldrek: selects a profile,
  configures .maldrek.toml and optional gitignored .maldrek.local.toml,
  runs maldrek init around existing rules, pre-populates docs, and verifies
  maldrek doctor. Use when setting up workflow config, rules, or docs.
---

# Workflow Onboarding & Initialization

## When to use

Onboard a **new repo (Mode A)** or an **existing repo (Mode B)** (branch first, e.g. `chore/init-maldrek`, never `git.default_branch`).

Related: `maldrek-orchestrate`, `maldrek-intent-bar`, `maldrek-sweep`, `maldrek-simplify`, `maldrek-audit`.
Reference: [`maldrek init` flags, TOML schemas, & config lifecycle](references/flags-and-config-lifecycle.md).

## Procedure

### Profile Defaults (`--profile`)

Explicit CLI flags or `.maldrek.toml` keys override profile defaults (`profile` is strictly a preset bundle in `config.ProfileDefaults`, never a hardcoded wall):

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
| `bar.docs_clarity_audit_mode` | `off` | `auto` | `auto` |
| `bar.protected_files_mode` | `off` | `advisory` | `enforce` |
| `hygiene.max_followups_before_checkin` | `0` | `0` | `2` |
| `hygiene.allow_agent_allow_once` | `true` | `true` | `false` |
| `hygiene.config_anti_tamper` | `off` | `advisory` | `enforce` |
| `specialists.architect_handoff` | `off` | `auto` | `auto` |
| `specialists.require_explicit_model` | `off` | `off` | `always` |
| `specialists.model_floor_enforcement` | `off` | `advisory` | `enforce` |
| `specialists.architect_provenance` | `off` | `advisory` | `enforce` |
| `specialists.coordinator_ack_pause` | `off` | `off` | `escalated` |
| `specialists.subagent_authority_enforcement` | `off` | `advisory` | `enforce` |
| `workflow.state_machine` | `off` | `advisory` | `enforce` |
| `workflow.plan_confirmation` | `off` | `off` | `always` |
| `workflow.sweep_gate` | `off` | `advisory` | `enforce` |
| `workflow.independent_triage` | `false` | `true` | `true` |
| `workflow.fix_verify_mode` | `off` | `advisory` | `enforce` |
| `workflow.siblings_checked_mode` | `off` | `advisory` | `enforce` |
| `workflow.findings_hygiene_mode` | `off` | `advisory` | `enforce` |
| `workflow.non_convergence_mode` | `off` | `advisory` | `enforce` |
| `workflow.lead_delegation_mode` | `off` | `advisory` | `enforce` |
| `workflow.triage_architect_trigger` | `off` | `auto` | `auto` |
| `workflow.multi_lane_partition` | `false` | `true` | `true` |
| `workflow.context_window_tokens` | `0` | `0` | `0` |
| `simplify.auto_sweep` | `false` | `true` | `true` |
| `simplify.dedup_prescreen` | `false` | `true` | `true` |

- `standard` defaults to **zero halts and zero user prompts** (passing warnings only; auto-inherited on upgrade with zero manual edits); strict blocking enforcement applies to `strict` (or explicit overrides).
- Solo owners on `strict` wanting direct merges pass `--delivery-mode direct-merge`; `hygiene.min_free_disk_gb` defaults to `5.0` (CI-safe; raise to `20–50 GB` in `.maldrek.local.toml`; `0` disables; `disk_check_path = ""` = repo root).

### CLI Surface, 3-Tier Config, & 50-Key Local Override Allowlist

See [references/flags-and-config-lifecycle.md](references/flags-and-config-lifecycle.md) for the full `maldrek init` flag catalog, minimal-vs-`--full` TOML dump rules, JSON Schema headers, team/directory docs, `user-config` / backfill / uninstall lifecycle, and `doctor` diagnostics.

- **All 21 CLI commands (support `--json` and optional repo path `.`):** `config`, `sync` (`--strict-canonical`, `--backfill-config`, `--backfill-harnesses`), `uninstall-repo`, `check-tests` (`--scaffold --write [--prune-extra] [--dry-run]`), `check-bar`, `scaffold-ci` (`--check`, `--pin-version`), `doctor`, `sweep-prep`, `sweep-stamp`, `sweep-verify`, `audit` (`prep`/`stamp`/`status`/`clear`), `spec` (`save`/`validate`/`show`/`clear`), `workflow` (`init`/`plan`/`confirm`/`status`/`advance`/`task`/`reset`), `clean`, `hooks` (`install`/`uninstall`/`status`/`run`/`guard`/`compact-reminder`/`harness`/`allow-once`), and `skills` (`list`/`blueprints`/`match`/`tailor-brief`/`validate`/`promote`/`cache`/`sync-metadata`) walk up to `.maldrek.toml` (stopping at `.git`); `init`, `nits` (`add`/`resolve`/`lint`/`archive`/`list`), and `findings` (`record`/`drop`/`complete`/`archive`/`list`) target the exact directory; `install-global` and `user-config` (`init`/`path`/`show`/`backfill`/`set-tier`) manage user-level global installs/config (never copy third-party skills into repos).
- **Precedence (`profile -> user -> shared -> local`, zero 4th config tier):** Project Mode uses `~/.config/maldrek/config.toml` (`$XDG_CONFIG_HOME` / `%APPDATA%`) for the exact **50-key** allowlist; Global Mode applies all **61** user-level keys (**83** total schema keys, **79** shared) with zero repo files; `projectless.exclude_paths` (without `.maldrek.toml`) enters `excluded`.
- **`.maldrek.local.toml` (gitignored via `--update-gitignore`, in default `git.blocked_staged_globs`) — exact 50 allowlisted keys:** `orchestration_mode`, `require_specialist_skills`, `git.push_policy`, `docs.{timezone,clock_format}`, `hygiene.{min_free_disk_gb,disk_check_path,max_followups_before_checkin,allow_agent_allow_once,auto_clean_on_delivery,receipt_ttl_days,update_check,update_check_ttl_hours}`, `workflow.{state_machine,plan_confirmation,sweep_gate,independent_triage,fix_verify_mode,siblings_checked_mode,findings_hygiene_mode,non_convergence_mode,lead_delegation_mode,triage_architect_trigger,multi_lane_partition,context_window_tokens}`, `specialists.{tailor_missing,min_match_score,ttl_days,installed_stale_days,model_routing,coordinator_model_routing,tier_map,architect_handoff,require_explicit_model,model_floor_enforcement,architect_provenance,coordinator_ack_pause,subagent_authority_enforcement}`, `simplify.{auto_sweep,dedup_prescreen,min_lines,test_min_lines,min_tokens,ignore_globs}`, and `bar.{security_audit_mode,performance_audit_mode,verifier_audit_mode,release_audit_mode,docs_clarity_audit_mode,protected_files_mode}`.
- **31 repo-locked keys & personal-only restrictions:** all remaining 31 keys (`[maldrek.tests]`, `profile`, `harnesses`, `junie_legacy_guidelines`, `copilot_apply_to`, `git.{default_branch,delivery_mode,merge_strategy,blocked_staged_globs}`, `docs.{intent,how_it_works,tests,findings,nits_dir}`, `hygiene.config_anti_tamper`, `specialists.{storage,repo_dir}`, and 11 `bar.*` keys incl. `*_audit_paths`) stay shared-only in `.maldrek.toml` (raising config errors in `.maldrek.local.toml` and ignored from Project-Mode user config). `hygiene.allow_agent_allow_once` and `specialists.tier_map` are strictly personal/local-only and rejected in shared `.maldrek.toml`.
- **Anti-tamper (`hygiene.config_anti_tamper`, repo-locked):** non-`--dry-run` `user-config {init,backfill,set-tier}`, `workflow reset`, `uninstall-repo --remove-config`, `init` on existing `.maldrek.toml`, `hooks uninstall`, `install-global --uninstall`, and raw writes to `.maldrek.toml`/`.maldrek.local.toml`/`config.toml` are governed by `hygiene.config_anti_tamper` (`enforce` = owner-terminal-only before `allow-once` in `strict`; passing `advisory` in `standard`; `off` in `light`). First-time `init`, additive `sync --backfill-config`, and read-only `--detect`/`--dry-run`/`--check`/`show`/`path` stay agent-allowed.

### Mode A — New Project

1. **Interview concisely** (1 question at a time if ambiguous): goal, safety invariants, non-goals, profile, **solo/small vs. active team** (`--team --update-gitattributes`, or `--docs-findings docs/findings` for per-branch logs cleaned up post-merge), harnesses, delivery mode, test layout (ask `bar.real_cases_only` only for real-data domains).
2. **Run `maldrek init ... --scaffold-docs --update-gitignore`** (add `--team --update-gitattributes` for multi-person teams; `init` installs native Git hooks and repo-level harness hooks by default unless `--no-hooks` is passed), tune any non-CLI keys (e.g., `tests.ignore_globs`), inspect `maldrek config`, and run `maldrek sync`.
3. **Draft starter docs** (via `documentation` specialist when delegating): `docs.intent` tagged `(Owner)`, `docs.how_it_works` tagged `(Owner, intent N.M)` / `(Default)`, plus `docs.tests` (only if parity enabled) and `docs.findings` / `<nits_dir>/README.md` (when non-empty and `workflow.findings_hygiene_mode != "off"`, `"off"` by default in `light`).
4. **Optional guided model-routing & `coordinator` setup:** Ask if the owner wants personal per-harness model tier mappings configured (`specialists.tier_map` in `~/.config/maldrek/config.toml`, never written to shared `.maldrek.toml`): ask active harness(es), available vendors/models, and reasoning budget, preview proposed tier (`lightweight`/`standard`/`flagship`/`frontier`) and optional `.domains` assignments, and ask the owner to run `maldrek user-config init` and `maldrek user-config set-tier --harness <id> (--tier <t> | --domain <d>) --model <m>...` in their own terminal (governed by `hygiene.config_anti_tamper`; `--dry-run`, `show`, and `path` stay agent-allowed). Note that `coordinator` is a first-class tailored lead skill when delegating (when `workflow.independent_triage = true`, `workflow.state_machine != "off"`, or `specialists.coordinator_ack_pause != "off"`), and can be tailored up front via `maldrek skills tailor-brief --domain coordinator` (`storage = "repo"` or `"cache"`).
5. **Verify** via `## Verification`. On-demand hand-tailored specialists are active by default (`tailor_missing = "auto"`).

### Mode B — Existing Project

Never overwrite existing docs unapproved; never leave blank placeholder stubs.

1. **Discover (`how` / `why`, read-only, single call first):** Run **`maldrek init --detect --json`** first to inspect git context (default branch, commits, authors, `CODEOWNERS`, workflows, `.gitattributes`), existing rule files (`AGENTS.md`, `CLAUDE.md`, Copilot, Junie) and managed markers, `README.md`/existing docs, `.gitignore`, installed harnesses & specialist count, universal 27-language test roots/languages, and `detected_companion_formats` — yielding `recommended_flags` and `recommended_command` with zero repo writes. *(Fallback if CLI unavailable: manually inspect `README.md`, existing rule files, `.gitignore`, `git log`, and tests.)* Trace **`how`** the system executes end-to-end (entry points, data flow, invariants) and **`why`** key constraints/non-goals exist from real code, docs, and history before drafting starter docs; confirm **solo/small vs. active team** (`--team --update-gitattributes`, or `--docs-findings docs/findings` for per-branch logs cleaned up post-merge).
2. **Run `maldrek init` first** using the confirmed `recommended_flags` (e.g., `--update-gitignore`, `--team --update-gitattributes`, `--default-branch`, `--test-roots`; keep parity off for unsupported test languages).
3. **Tune & sync:** adjust `tests.ignore_globs`/`bar.*` (align `bar.exempt_review_files` if editing `docs.nits_dir`/`docs.findings`), run `maldrek config` and `maldrek sync`, and confirm `git diff` kept unmanaged rules byte-identical. Optionally offer the guided **`tier_map`** interview (asking the owner to run `maldrek user-config init` / `set-tier` in their terminal under `hygiene.config_anti_tamper = "enforce"`; `--dry-run` stays agent-allowed) and `coordinator` specialist setup (`maldrek skills tailor-brief --domain coordinator`).
4. **Pre-populate drafts:** `docs.intent` (`(Owner)` vs `(Inferred — confirm)`), `docs.how_it_works`, categorized `docs.tests` via `check-tests` (if parity on), and `docs.findings`/`<nits_dir>/README.md` (if enabled).
5. **Confirm inferred intent** with the owner before locking `docs.intent`.
6. **Suggest optional Baseline Sweep:** after checks pass and inferred intent is confirmed, ask whether to run an initial **Baseline Sweep** (`maldrek-sweep`, runnable anytime later too) on a separate branch (e.g., `chore/baseline-sweep`) — noting higher token/time cost than diff-scoped sweeps and offering subsystem scoping or deferral.

## Pitfalls

- **`init --force` after manual edits:** overwrites custom settings; edit `.maldrek.toml` and run `maldrek sync` instead.
- **Locked keys, vendor lock-in, or git-tracked `.maldrek.local.toml`:** fails `doctor` (`local_config`/`git_hygiene`); keep the 31 repo-locked keys in `.maldrek.toml`, keep personal overrides within the 50-key allowlist, never commit `specialists.tier_map` or `hygiene.allow_agent_allow_once` to shared `.maldrek.toml`, and ignore `.maldrek.local.toml` via `--update-gitignore`.
- **Chaining shell commands or hand-patching dependency lockfiles:** run every `git`, `gh`, `maldrek`, build, and test command as a standalone single-command invocation (never `&&`, `;`, `||`, multi-line scripts, or `$(...)`) so harness prefix auto-approval keeps working without re-prompting. Never hand-edit, patch, or fabricate hashes in dependency lockfiles (`go.sum`, `package-lock.json`, `Cargo.lock`, `uv.lock`, etc.) — always regenerate via the canonical package manager.
- **Parity on unsupported languages:** keep `bar.require_tests_doc_parity = false` unless supported by `check-tests`.
- **Confusing `init` vs. `install-global` or copying third-party skills into repos:** third-party workflow/specialist skills stay global; only opt-in `skills validate`-verified team specialists live in `repo_dir` under `storage = "repo"`.
- **Onboarding on `git.default_branch` or leaving stubs:** branch first on existing repos; backfill from real code/history.

## Verification

Run each check as a standalone command:

```bash
maldrek config
```

```bash
maldrek sync --check
```

```bash
maldrek check-tests
```

```bash
maldrek doctor
```

*(Run `maldrek check-tests` when `bar.require_tests_doc_parity = true`; see [references/flags-and-config-lifecycle.md](references/flags-and-config-lifecycle.md) for `doctor` Check #5 `specialists` and `config_backfill` behavior.)*

Confirm: (1) `git diff` keeps unmanaged rules outside markers byte-identical; (2) `.maldrek.local.toml` is gitignored and untracked; (3) all `(Inferred — confirm)` intent items are surfaced to the owner; (4) existing-repo onboarding is on a feature branch ready for `maldrek-sweep`.
