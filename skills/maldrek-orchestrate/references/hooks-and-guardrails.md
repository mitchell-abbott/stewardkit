# Hooks, Guardrails, Anti-Tamper, & Workflow State Machine

Deep reference for [`skills/maldrek-orchestrate/SKILL.md`](../SKILL.md). Read when installing/debugging `maldrek hooks`, checking `hooks guard` rules or `allow-once` actions, handling anti-tamper boundaries, or advancing `maldrek workflow`.

## Hook Installation & 15-Harness Coverage

- `maldrek install-global` installs user-level harness hooks by default (`--no-hooks` to opt out).
- `maldrek init` installs native Git hooks (`pre-commit`, `commit-msg`, `pre-push`, preserving custom Git hooks) and repo-level harness hooks by default (`--no-hooks` to opt out).
- Manage directly via `maldrek hooks install`, `maldrek hooks harness install --harness <id>`, and `maldrek hooks harness list` (full 17-harness capability table):
  - **15 hook-capable harnesses:** 12 declarative JSON/YAML/script harnesses plus 3 zero-dependency TypeScript plugins (OpenCode, Pi, Amp), alongside bundled root `hooks.json` (Antigravity) and `hooks/hooks.json` (Claude Code).
  - **Turn-0 & compaction hooks:** `maldrek hooks compact-reminder [--harness <id>]` enforces Hard Ban #4 across `PreCompact` and `SessionStart` Turn 0 across all 11 `SessionStart` harnesses (plus Antigravity `PreInvocation` `maldrek hooks check-compaction`). On harnesses without native `SessionStart`, run `maldrek hooks compact-reminder` on Turn 0.

## `maldrek hooks guard` Rule & Error Catalog

| Rule / Error Code | Governance & Behavior |
| --- | --- |
| `hard_ban_1_lead_edit` / `git_mutate` | Governed by `workflow.lead_delegation_mode` (`enforce` in `strict`, passing `advisory` in `standard`, `off` in `light`) when `orchestration_mode = subagents`, or `auto` with `--assume-subagents` / `MALDREK_SUBAGENTS_ACTIVE=1`. |
| `unbound_subagent_spawn` | Enforced on `Agent`/`Task`/`invoke_subagent`/`swarm(action="add")` strictly when `require_specialist_skills = true` (profile defaults: `strict = true`, `standard = false`, `light = false`). Bundled `skills/maldrek-*` fails closed here when binding is required. |
| `invalid_specialist_skill` | Unconditional in-memory Gate A–E validation on explicitly referenced repo/cache/tailored `SKILL.md` files across all profiles. |
| `subagent_domain_mismatch` | Skill-path cap overflows fail closed unconditionally across all modes; `0` or `>= 2` resolved domains fail closed when `require_specialist_skills = true` (Project & Global Mode). Controlled by tri-state `specialists.subagent_authority_enforcement` (`enforce` / `advisory` / `off`) for: (a) Project Mode explicit-skill mismatches (incl. bundled `skills/maldrek-*` and `git-workflow` mutating commands) when `require_specialist_skills = false`, (b) `git-workflow`-bound subagents running content-mutating `maldrek` or `hooks install` commands across Project/Global Mode when `require_specialist_skills = true`, and (c) structural `subagent_type` compatibility for `Plan`/`research`/`Explore` across Project/Global Mode whenever a domain is bound. |
| `subagent_write_authority` | Controlled strictly by tri-state `specialists.subagent_authority_enforcement` (`enforce` blocks, `advisory` emits non-blocking `additionalContext` warnings, `off` skips). Enforces read-only (`scratchpad-propose`), `git-workflow` repo-edit/user-config, docs-only/`specialist-author` git/PR/user-config, and Global Mode `specialist-author` boundaries (without per-extension `docs-only` or Project-Mode `specialist-author` path policing). |
| `model_inherit_blocked` & `model_below_floor` | Controlled by `specialists.require_explicit_model` and `specialists.model_floor_enforcement` on `model`-capable tools when `model_routing = "recommended"`: enforces `minEffort` alongside `minTier` (honoring explicit `.domains.<domain>` overrides via `ResolveEffectiveDomainFloor`), relaxes unmapped concrete models to non-blocking advisories when `tier_map` is configured, emits below-recommended advisories, and injects verified spawn-binding `additionalContext` on every allowed spawn. |
| `user_config_masked` / `user_config_inaccessible` | Warnings emitted when `XDG_CONFIG_HOME` masks `~/.config/maldrek/config.toml` or hits `EPERM`. |
| `agent_allow_once_blocked` | When `hygiene.allow_agent_allow_once = false` (`strict` default), blocks ALL agent `maldrek hooks allow-once` calls pre-`allow-once`. When `true` (`light`/`standard` default), permits omitted `--action`, `--action all`, and non-owner-only actions while still blocking `--action workflow-override` unconditionally (`--action all` tokens never unlock `workflow-override`). |
| `git_hook_bypass` / `force_push` / `default_branch` / `active_freeze` / `secret_scan` / `shell_parse_limit` | Unconditional safety rails enforced across all profiles (`--no-verify`/`-n`/`core.hooksPath`, force-pushes, `.git/`, default branch commits/pushes, edits during active sweep freeze, secrets, parse limits). `git.blocked_staged_globs` is enforced natively by `pre-commit` / `check-bar`; `evaluateStopHook` checks `active_freeze` only. |
| `protected_file` / `blocked_new_globs` | `bar.protected_files` and shared-only `bar.blocked_new_globs` governed uniformly by `bar.protected_files_mode` (`enforce` in `strict`, `advisory` in `standard`, `off` in `light`) across file-write tools, `check-bar`, `sweep-prep`, and native `pre-commit`/`pre-push` Git hooks. |

## 3-TOML Anti-Tamper Command Split (`hygiene.config_anti_tamper`)

`hygiene.config_anti_tamper` is repo-locked in `.maldrek.toml` (`enforce` = blocked before `allow-once` / owner-terminal-only in `strict`; passing non-halting `advisory` warning in `standard`; `off` in `light`):

- **Governed (blocked under `enforce`):** direct raw writes to `.maldrek.toml`, `.maldrek.local.toml`, or `~/.config/maldrek/config.toml`; non-`--dry-run` `maldrek user-config {init,backfill,set-tier}`; `maldrek workflow reset`; `maldrek uninstall-repo --remove-config`; `maldrek init` when `.maldrek.toml` already exists; `maldrek hooks uninstall`; `maldrek install-global --uninstall`.
- **Always agent-allowed:** first-time `maldrek init` (no existing `.maldrek.toml`), additive `maldrek sync --backfill-config`, and read-only `--detect`, `--dry-run`, `--check`, `show`, and `path`.

## `maldrek hooks allow-once` & Pure-FS Gitignored Exemption

- **Command shape (always include `--repo <repo-path>` when giving owner-terminal commands so they work from any working directory):**
  ```bash
  maldrek hooks allow-once --repo <repo-path> --action <lead-edit|git-mutate|protected-file|model-inherit|architect-spec|workflow-override|all> --reason "<reason>"
  ```
- **Branch-scoped vs. single-use:** `--action protected-file` and `--action all` persist **branch-scoped** in `<stateDir>/protected/<branchKey>.json` on named branches across repeated edits, `check-bar`, `sweep-prep`, `pre-commit`, and `pre-push` until cleaned by `maldrek clean` (falling back to single-use on detached HEAD or non-git dirs; `--allow-protected` / `MALDREK_ALLOW_PROTECTED=1` also opt in on Bar/Git gates). `model-inherit` grants single-use `model` inheritance. `workflow-override` is always owner-terminal-only and never unlocked by `--action all`.
- **Pure-FS gitignored local-file exemption:** files matched by `.gitignore` or `.git/info/exclude` (e.g., `notes.local.md`) are exempted from `S0`–`S10` workflow gating, `hard_ban_1_lead_edit`, and `active_freeze`, while `.maldrek.toml`, `.maldrek.local.toml`, `.git`, `bar.protected_files`, and `bar.blocked_new_globs` remain strictly enforced.
- **Non-git & Global Mode behavior:**
  - Non-git directory without `.maldrek.toml`: `hooks guard` and `compact-reminder` act as a silent `{}` pass-through.
  - Global Mode git repo without `.maldrek.toml`: safety hard bans and `compact-reminder` stay active; physical `unbound_subagent_spawn` activates strictly when `require_specialist_skills = true` in `~/.config/maldrek/config.toml`.
  - Excluded paths (`projectless.exclude_paths`): silent no-op.

## `maldrek workflow` State Machine (`S0`–`S10`, `S7A`/`S7B`, `S8`, `S8B`)

Controlled by `[maldrek.workflow].state_machine` (`enforce` / `advisory` / `off`). External per-branch state is unified across linked Git worktrees and `/swarm share` workers (zero 4th config tier):

- **Commands:** `maldrek workflow {init,plan,confirm,status,advance,task,reset}`.
- **Plan confirmation:** initialize `S1` with `maldrek workflow init --mode detailed` (or `discovery`). Once the user approves the plan/spec in chat, Lead runs `maldrek workflow confirm --owner-approved` directly — it is agent-runnable; never ask the user to run it in their terminal.
- **Phase guards:** `S2`/`S9` forbid code edits; `S8` tracks post-sweep-clean (`SWEPT_CLEAN`) spawn-verified audit tasks; `S8B` protects `OwnerConfirmed`/failed tasks (override only via owner-terminal `allow-once --action workflow-override`); `workflow reset` is governed by `hygiene.config_anti_tamper`.
- **`maldrek clean`:** permitted for Lead and `git-workflow` outside `active_freeze` in `hooks guard`; freeze-blocked with defense-in-depth `skipped_active_freeze` unless `--dry-run`.

## Real-Scenario Scope, Anti-Adversarial Safety, & Grammar-Parser Boundary

- **Trusted-workspace scope:** Maldrek is a developer-workflow tool — never a hostile-repo or OS-jailbreak sandbox. Drop hostile-repo red-hat theater (local symlink-swap TOCTOU, committed FIFOs, trojan `PATH`, untrusted git config, UNC/ADS fuzzing, cross-repo evasion, git-flag smuggling).
- **Never add or re-add self-defense code:** shell-mutator argv scanners, git-flag-smuggling short-flag loops, execution-time agent write-authority policing, external state-file tamper hashing, dangling-symlink checks, `--settings` path containment walls, or per-segment `Lstat`/TOCTOU walkers. Treat intentional removals and resulting `removed_safety_guard` triggers as out-of-bar cleanup, never findings.
- **Proactive self-detection:** immediately stop and flag to the owner whenever chasing loops, fragile heuristics, English/language semantics, synthetic edge-case arms races, or adversarial scenarios without forcing "20 questions".
- **User Config Sovereignty:** `profile` is strictly a preset bundle; zero hardcoded enforcement walls and zero unnecessary friction on normal workflows (`cd subdir && git ...`, external `hygiene.disk_check_path`).
- **Grammar-parser boundary:** never hand-roll custom lexers/parsers for complex standard grammars (POSIX/Bash shell, SQL, HTML, YAML, TOML, etc.) when a vetted library exists — ask the owner first to vet the dependency before adding it to project manifests, declare the static-vs-runtime threat-model boundary upfront in `docs.intent`, and never invent new parsers or command unwrappers mid-sweep on Round 2+ fixes.
