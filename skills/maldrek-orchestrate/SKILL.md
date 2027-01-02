---
name: maldrek-orchestrate
description: >-
  Guides adaptive orchestration (4-tier installed/tailored specialist subagents
  or single-agent fallback), profile pacing, canonical repo rules, branching,
  coherence checks, monitoring, anti-loop guardrails, and hygiene. Use for
  multi-step repo work.
---

# Workflow Orchestration

## When to use

Use when planning, delegating, or coordinating repo work. Read `.maldrek.toml` (plus valid user/local overrides; see `maldrek-init` for precedence, profiles, config-driven `[maldrek.workflow]` gates, and the 50-key allowlist).
- **Global Mode (no `.maldrek.toml`):** Zero-footprint (never create kit files in-repo), honor repo rules first, skip git in non-git folders, and stay silent when `mode = "excluded"`.

Related: `maldrek-init`, `maldrek-intent-bar`, `maldrek-sweep`, `maldrek-simplify`, `maldrek-audit`.
References: [Hooks, guardrails, anti-tamper, & workflow state machine](references/hooks-and-guardrails.md) | [Architect-First handoff, `/swarm` presets, & tailoring](references/architect-handoff-and-presets.md).

## Procedure

> **Hard Bans (Always Active — Even After Context Compaction)**
> - **Lead never edits or mutates git when subagents are active (`subagents`, or `auto` with subagents):** NEVER edit repo files (including 1-line fixes and `docs.findings`) or run mutating git/PR commands — delegate to matched specialists (state rare exceptions to the owner before acting).
> - **No un-swept post-sweep pushes:** NEVER push any post-sweep code or test edit without a fresh re-sweep.
> - **Mandatory independent triage & Round 2+ fix verification:** ALWAYS run independent triage (distinct triager specialist, or separate Triage hat under `single-agent`; skipped when `workflow.independent_triage = false`, `light` profile default) and pre-commit fix-verification triage on Round 2+ fixes before re-sweeping.
> - **Turn-0, branch, & post-compaction re-read:** Re-read `maldrek-orchestrate`, `maldrek-sweep`, AND the active `coordinator` `SKILL.md` (repo or external cache, re-citing `Loaded skill:`) on session start (Turn 0, including existing branches), before starting a new branch, and after context compaction, re-apply `specialists.model_routing`, `specialists.coordinator_model_routing`, and configured `tier_map` from the latest CLI output (`sweep-prep` / `skills match` / `hooks compact-reminder`), and re-anchor immediately from any injected or external compaction ledger (`maldrek hooks persist-task` for Coordinators; passive spawn ledger for subagents) before continuing work. On harnesses without native `SessionStart`, run `maldrek hooks compact-reminder` on Turn 0.
> - **Whole-class sibling sweep:** Never patch or report a single hunk site of a multi-site failure class; sweep BOTH uncommitted touched packages AND all `<base>..HEAD` cross-package sibling sinks/callers, require a package/surface-wide `Sibling-Class Coverage Table` (`Sink / File:Line | Fixed / Already Covered / N/A + proof`) in every fix brief, and fail closed in Round 2+ pre-commit fix-verify (`--siblings-checked <N>`).
> - **Comprehensive, Complete, and Exhaustive Within Scope (Hard Rule):** Every audit, review, and triage pass MUST be 100% comprehensive, complete, and exhaustive within the branch/task scope (`<base>..HEAD` + direct affected callers/wire formats/config combinations) — zero sampling, zero representative-only checks, and zero early stopping — while never blanket-hunting unrelated untouched legacy code outside scope.

### 1. Adaptive Orchestration & Profile Pacing

Check effective `profile` and `orchestration_mode` (`auto` | `subagents` | `single-agent`):
- **Profiles:** `light` (fast solo); `standard` (balanced, zero-halt warnings); `strict` (subagents, parity, enforced gates) — see `maldrek-init`.
- **`auto` (default):** use **Subagent Delegation** if available, else **Single-Agent Mode & Auto Fallback** (never fabricate delegation).
- **`subagents`:** require delegation; if unavailable, ask owner to switch harnesses or override `orchestration_mode` in `.maldrek.local.toml`.
- **`single-agent`:** run phases sequentially in one session without spawning subagents.

#### Subagent Delegation (when active)

See [references/architect-handoff-and-presets.md](references/architect-handoff-and-presets.md) for full tailoring, built-in subagent, `/swarm` preset, and `arena` bakeoff details.

- **`coordinator` lead role & pause-and-verify:** Active when delegating (`orchestration_mode != "single-agent"` and any of `workflow.independent_triage`, `workflow.state_machine != "off"`, or `specialists.coordinator_ack_pause != "off"`). Resolve via 4-tier precedence and cite `Loaded skill: <name> (<path>) [tailored]` (or installed) on **Turn 0**, **branch start**, and **after compaction**. `coordinator` (`role = "lead"`) never enters `required_review_passes`. Honor `specialists.coordinator_model_routing` (`"advisory"` + `coordinator_ack_pause`, `"auto"` lossless self-switch where supported, or `"off"`).
- **Playbooks & `/swarm` presets:** Run **`maldrek skills blueprints [--kind role|stack|sdlc] [--presets]`** and **`maldrek skills match --preset <name>`** across the **8 canonical presets**: `discovery`, `design-to-build`, `launch-readiness`, `compliance-review`, `incident-response`, `audit`, **`arena`** (opt-in 2-worker `workspace: "share"` bakeoff judged by `verifier` + `triage` and landed via `git-workflow`), and `full-sdlc`.
- **4-tier precedence & zero-memory delegation:** Run **`maldrek skills match`** pre-diff and bind every delegated task via **(1)** repo specialist (`storage = "repo"`, Project Mode) > **(2)** installed global (`score >= min_match_score`, default `5.0`) > **(3)** external cache (`storage = "cache"`, Global default) > **(4)** tailor on demand. ALWAYS read `SKILL.md` path, `Model Tier`, `Effort`, and `tier_map` from latest CLI output (never memory), pass explicit `model`/`Model` on `model`-capable tools, and report each launched worker's domain/role and model/effort/tier (or `inherit`/`fallback`) in chat. Models listed in `specialists.tier_map.<harness>.domains.<domain>` are unconditionally user-authorized. **Built-in subagents (`research`/`Explore` -> `researcher`, `Plan` -> `architect`, single-subsystem -> stack domain) are never exempt when binding is required.** For `/swarm` helpers: bind `@monitor` to built-in `swarm_monitor/SKILL.md` (`lightweight`) and in-flight `@verifier` to the matching stack/`testing` specialist. Never stretch skills, silently fall back, or copy third-party skills into repos.
- **On-Demand Tailoring (`specialists.tailor_missing = "auto" | "prompt" | "off"`):**
  1. Run **`maldrek skills tailor-brief --domain <domain> [--base <ref>] [--task "<desc>"] [--out <file>]`**.
  2. Delegate authoring to **`specialist-author`** (bootstrapping from its embedded `flagship/high` blueprint when absent). Update `generated_at` ONLY on creation or body edits; mirror every `(Hard Blocker)` heading in `AGENTS.md` across all 20 core specialists (`missing_hard_blocker`); use **`maldrek skills sync-metadata`** for metadata-only `storage = "repo"` refreshes. Never mutate `.maldrek/specialists/` during frozen sweeps or Global Mode.
  3. Run **`maldrek skills validate --domain <domain> -- <path>`** (all 5 gates must pass before binding).
  4. Bind & cite `Loaded skill: <name> (<path>) [tailored]` (or installed).
- **Policy modes & handoffs:** `tailor_missing = "prompt"` pauses for owner approval; `tailor_missing = "off"` warns/pauses per `require_specialist_skills`; **`invalid_repo_skill`** ALWAYS pauses when delegating. Pass exact `SKILL.md` path and require `Loaded skill:` citation. For shell-less reviewers, pass `git diff --stat` + full diff, needed greps/file lists, and `"Do not attempt to read .git/; the complete frozen diff is provided below."` upfront.
- **Lead orchestration, chunked dispatch, & whole-class fix briefs:** Lead picks specialists, enforces freezes/hygiene, talks to owner, and runs quick read-only checks; delegate all repo edits and mutating git/PR commands. **Zero-Compaction Chunked Dispatch & Exact `tier_map` Primary Model:** shard large work into small disjoint lanes with exact owned files and each domain's exact primary `tier_map` model/effort. Require upfront sibling-sink sweeps + **`Sibling-Class Coverage Table`** in every fix brief and fail-closed Fix-Verification Triage (`--siblings-checked <N>`).

#### Single-Agent Mode & Auto Fallback

- **Never fabricate delegation.** Under `single-agent` or `auto` fallback, `require_specialist_skills` and `tailor_missing = "prompt"` pauses do not apply. Switch hats sequentially: (1) Architect coherence -> (2) Implementer/Tests -> (3) Documentation -> (4) Checkpoint + isolated read-only Reviewer (`maldrek-sweep` + triggered passes) + separate Triage (and Round 2+ Fix-Verification Triage) -> (5) Git delivery & cleanup.

### 2. Canonical Unmanaged Repo Rules

Keep project rules (outside `` `<!-- maldrek:start/end -->` ``) in **one canonical file** (`AGENTS.md`) and point secondary harness files (`CLAUDE.md`, Copilot, `.junie/guidelines.md`, `.cursor/rules/maldrek.mdc`) to it. Verify with `maldrek doctor` (`canonical_rules`) or `maldrek sync --check --strict-canonical`.

### 3. Branch-First & Coherence

1. **Drift check (Project Mode):** check `maldrek config` (`sync_drift`) or `maldrek sync --check` at start; warn owner to run `maldrek sync` on drift.
2. **Branch first:** confirm clean `git.default_branch`, then branch (delegate to `git-workflow` when subagents are active): **`git switch --no-track -c <branch> <default_branch>`**; commit checkpoints with plain **`git commit -m "<msg>"`** (native hooks, never `--no-verify`). Never commit work on `git.default_branch`.
   - **Workflow state & anti-tamper:** run **`maldrek workflow init --mode detailed|discovery`** for `S1`; once the user approves the plan/spec in chat, Lead runs **`maldrek workflow confirm --owner-approved`** directly (agent-runnable; never ask the user to run it). Honor repo-locked `hygiene.config_anti_tamper` (see [references/hooks-and-guardrails.md](references/hooks-and-guardrails.md)).
3. **Architect-First Spec Handoff (`specialists.architect_handoff = "auto" | "always" | "off"`):** Follow **`Researcher -> Architect -> Unified Conditional Owner Sign-Off Gate -> Coders`** (see [references/architect-handoff-and-presets.md](references/architect-handoff-and-presets.md) for triggers, provenance, hookless fallback, and `architect_spec_missing`):
   - **Step A (`researcher`, `standard / medium`):** gather cheap `how`/`why` traces (`file:line`, constraints, non-goals) on unfamiliar/multi-subsystem tasks.
   - **Step B (`architect`, `frontier / high`, floor `flagship / high`):** write a decision-complete **6-section Architect Spec** (`<= 64 KiB`, Zero Downstream Decision Delegation — verbatim symbols/schemas/wording, zero `TBD`/`TODO`/`FIXME`) with exact H2s (`## Component & File Map`, `## Interface & Invariant Contracts`, `## Statechart & Failure Modes`, `## Sibling-Sink Inventory`, `## Hard-Blocker & Trust-Boundary Check`, `## Work Slices & Test Matrix`) and persist via **`maldrek spec save --file <scratchpad> --agent-id <id>`** (external state; Lead/`architect` may run `maldrek spec *` cleanly even under Hard Ban #1 and `active_freeze`).
   - **Step C (Unified Conditional Owner Sign-Off Gate):** pause **if and only if** `owner_checkin_required = true` (`bar.protected_files`/`bar.blocked_new_globs` under `"enforce"` or new package/subsystem dir) OR `has_open_decisions = true` (open choices / unvetted deps); otherwise proceed to Step D.
   - **Step D (Spec-Driven Coders & Deviation Escalation):** assign disjoint **Work Slices** (`standard / medium`), serializing hub files. Coders MUST NOT silently redesign interfaces/schemas/boundaries — stop and report `file:line` so Coordinator re-engages `architect` for a `v2` spec (`maldrek spec save --reason "<why>"`).
4. **Pre-Write Gate:** Before spawning write subagents that create any new package/subsystem or touch Hard-Blocker territory, pause for an owner check-in listing proposed new packages/paths plus a pass/fail check against every `(Hard Blocker)` in `AGENTS.md`. **Handoff prompts and older audit reports NEVER override Hard Blockers.**
5. **Disjoint ownership & coherence:** assign non-overlapping files to concurrent writers; map changes upfront, require sibling-sink sweeps + `Sibling-Class Coverage Table` on fix rounds, settle same-spot conflicts via architecture specialist (or Architect phase), pass both test sets, and log under **"Same-spot choices"** in `docs.how_it_works`.

### 4. Monitoring, Guardrails, & Hygiene

See [references/hooks-and-guardrails.md](references/hooks-and-guardrails.md) for the full `maldrek hooks guard` rule catalog across all 15 hook harnesses, `allow-once` actions, pure-FS gitignored exemption, and workflow state details.

- **Physical hooks (`maldrek hooks`):** `install-global` and `init` install hooks by default (`--no-hooks` to opt out; `maldrek hooks harness list` lists all 17 harnesses). `hooks guard` enforces `lead_delegation_mode`, `unbound_subagent_spawn`, unconditional `invalid_specialist_skill`, `subagent_domain_mismatch`/`subagent_write_authority`, `model_inherit_blocked`/`model_below_floor`, `agent_allow_once_blocked`, `hygiene.config_anti_tamper`, `bar.protected_files`/`bar.blocked_new_globs`, and unconditional rails (`force_push`, `.git/`, `git_hook_bypass`, `active_freeze`, `secret_scan`, `default_branch`, `shell_parse_limit`), while exempting `.gitignore`/`.git/info/exclude` local files from workflow/lead-edit/freeze checks. Rare owner-approved overrides use **`maldrek hooks allow-once --repo <repo-path> --action <action> --reason "<reason>"`** (always include `--repo <repo-path>`; `protected-file` is branch-scoped until `maldrek clean`; `workflow-override` is always owner-terminal-only).
- **Standalone commands & lockfile hygiene:** Execute every shell command standalone — NEVER chain with `&&`, `;`, `||`, multi-line scripts, or `$(...)`. NEVER hand-edit, patch, or fabricate hashes in dependency lockfiles (`go.sum`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `Cargo.lock`, `uv.lock`, `poetry.lock`, `Pipfile.lock`, `Gemfile.lock`, `composer.lock`, `Package.resolved`, `pubspec.lock`, `mix.lock`, `flake.lock`, `packages.lock.json`, `gradle.lockfile`, etc.) — regenerate via the canonical package manager.
- **Real-Scenario Scope, Anti-Adversarial Safety, & User Config Sovereignty:** Scope to real developer-workflow threats (drop hostile-repo red-hat theater); NEVER add/re-add self-defense bloat (drop intentional removals/`removed_safety_guard` hits); proactively stop/flag loops, fragile heuristics, language-semantics, or adversarial arms races without forcing "20 questions"; honor user config sovereignty (`profile` is a preset bundle; zero unnecessary friction).
- **Active monitoring, anti-loop, & grammar-parser boundary:** Stop scope creep, freeze violations, partial patches, forbidden actions, and low disk immediately. Pause on repeats, `2+`-round `non_convergence` (`workflow.non_convergence_mode`), > `hygiene.max_followups_before_checkin` (`> 0`), or `2+` rounds of grammar/heuristic churn. On the **very first** `non_convergence` check-in (before `--ack-non-convergence`), diagnose convergence vs. oscillation/edge-case creep and proactively present 3 early-exit options: **(1)** clarify boundary in `docs.intent` + `AGENTS.md` and prune complexity, **(2)** simpler monotonic invariant or vetted dependency, or **(3)** bounded final patch with a hard-stop ceiling. Never invent parsers/unwrappers mid-sweep on Round 2+, and never hand-roll standard grammar parsers (ask owner first to vet a library; declare the static-vs-runtime boundary in `docs.intent`).
- **Disk, secret, & scratchpad hygiene:** Check free disk at `hygiene.disk_check_path` >= `hygiene.min_free_disk_gb` (`> 0`) before each round; use `--basetemp <scratchpad>/<temp>` and run **`maldrek clean`** before reporting; never force-push; verify staged files against `git.blocked_staged_globs` (ordered `!` negations, `"!.env.example"` default).

## Pitfalls

- **Unbound, stretched, unvalidated, or below-floor subagents:** never spawn `research`/`Explore`/`Plan` or `/swarm` helpers (`@monitor`, `@verifier`) without valid `SKILL.md` binding + `Loaded skill:` citation when required; never downgrade below floors or delegate from memory (report verified spawn bindings in chat; heed `user_config_masked`); never stretch skills, bind unvalidated skills, bypass `invalid_repo_skill` / `tailor_missing = "prompt"`, mutate `.maldrek/specialists/` during frozen sweeps/Global Mode, or omit `Loaded skill:` (incl. `coordinator`).
- **Multi-domain bundling or content mutations in `git-workflow` (`subagent_domain_mismatch`):** never bind multiple domains in one spawn, and never instruct `git-workflow` to edit repo content or run content-mutating `maldrek` commands (`nits`, `findings`, `check-tests --write`, `sync`, `skills sync-metadata/promote`, `init`, `scaffold-ci`, `uninstall-repo`).
- **Shell-less handoffs, fabricated delegation, or lead edits:** always pass frozen diff/stat + greps + `.git/` banner upfront; never claim subagent reviews in single-agent mode or make "quick" lead edits / mutating git commands when subagents are active.
- **Rule duplication, Pre-Write Gate, coherence, sibling sweeps, or overlapping writers:** keep unmanaged rules in `AGENTS.md` only; never skip the Pre-Write Gate for new packages or Hard-Blocker territory; never narrow class fix briefs to 1 function or commit partial patches without a `Sibling-Class Coverage Table` + Fix-Verification Triage (`--siblings-checked <N>`); never overlap writers.
- **Chained commands, lockfiles, runaway loops, parsers, or hygiene:** never chain shell commands (`&&`, `;`, `||`, multi-line, `$(...)`) or hand-patch dependency lockfiles; never ignore stalls, `non_convergence` (present the 3 upfront early-exit options), grammar churn, blocked staged files, or leftover temps; never invent parsers mid-sweep or hand-roll standard grammar parsers without owner vetting.

## Verification

1. Work lives on a feature branch (not `git.default_branch`).
2. Execution matched `profile`, `orchestration_mode`, `require_specialist_skills`, and `[maldrek.specialists]` without fabricated delegation: delegated tasks loaded/cited matched skills per 4-tier precedence (honoring fail-closed pauses), chat reported each worker's domain/role and model/effort/tier, Coordinator honored `coordinator_model_routing` & `coordinator_ack_pause`, Lead made zero unapproved edits or mutating git commands, and shell-less subagents received upfront handoffs with zero `.git/`/git/grep asks.
3. Free disk at `hygiene.disk_check_path` meets `hygiene.min_free_disk_gb` (`> 0`).
4. Any same-spot choice passes both test sets and is logged under **"Same-spot choices"** in `docs.how_it_works`; every fix round included an upfront sibling-sink sweep (`Sibling-Class Coverage Table`) and cleared Fix-Verification Triage (`--siblings-checked <N>` / `--sibling-scope-note`).
5. Zero files blocked by `git.blocked_staged_globs` (ordered `!` negations) are staged; all temp copies/`--basetemp` dirs are deleted.
