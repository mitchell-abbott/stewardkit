# Architect-First Spec Handoff, Swarm Presets, & On-Demand Tailoring

Deep reference for [`skills/maldrek-orchestrate/SKILL.md`](../SKILL.md). Read when running the Architect-First handoff, saving/validating branch specs, dispatching `/swarm` presets or `arena` bakeoffs, or tailoring/binding specialists.

## Architect-First Spec Handoff (`specialists.architect_handoff`)

Default `"off"` in `light`, `"auto"` in `standard`/`strict` (in the 50-key `.maldrek.local.toml` / Project-Mode user allowlist; `profile` acts strictly as a preset bundle). Flow: **`Researcher -> Architect -> Unified Conditional Owner Sign-Off Gate -> Coders`**.

### Triggers & Skips

- **`"auto"` triggers:** new features or multi-file changes (`>= 2` non-doc code/config files), multi-subsystem changes (`>= 2` stack domains), new exported types/APIs/CLI subcommands/flags/config keys, hub/schema/config/API/auth/security/stateful files, or Pre-Write Gate / Hard-Blocker territory.
- **Skips:** `"off"` (`light` default), trivial 1-file bug fixes with zero interface/schema/state/security boundary changes, pure doc/wording edits, or nit-clearing sweeps.

### Steps A–D & `maldrek spec` Provenance

- **Step A (`researcher`, `standard / medium`):** On unfamiliar or multi-subsystem tasks, gather cheap `how`/`why` traces (`file:line` call-graphs, constraints, non-goals) so `architect` does not burn `frontier` tokens file-hunting.
- **Step B (`architect`, `frontier / high`, floor `flagship / high`):** Draft a concrete, decision-complete, file-and-symbol-exact **6-section Architect Spec** (`<= 64 KiB`, **Zero Downstream Decision Delegation**: specify every finding, exact protected-file `Before:`/`After:` wording or fenced `diff` block, explicit `bar.blocked_new_globs` naming, symbol signature, config key/default/count, rename target, JSON/Markdown schema, and error string verbatim with zero `TBD`/`TODO`/`FIXME` placeholders outside code spans so `standard`/`medium` coders and reviewers never invent wording or behavior; never artificially compress specs under `16 KiB` — `sweep-prep` renders validated specs in full with zero inline truncation) directly to scratchpad (strictly repo-read-only; may consult `api-design`, `database`, `ux-designer`, `security-audit`, or `compliance-privacy`).
  - **Exact 6 ordered H2 headings:**
    1. `## Component & File Map`
    2. `## Interface & Invariant Contracts`
    3. `## Statechart & Failure Modes`
    4. `## Sibling-Sink Inventory`
    5. `## Hard-Blocker & Trust-Boundary Check`
    6. `## Work Slices & Test Matrix`
  - **Persist & validate in external zero-footprint per-branch state:**
    ```bash
    maldrek spec save --file <scratchpad> --agent-id <id> --model-tier <t> --effort <e>
    ```
    Optional flags: `--branch <name>`, `--reason "<why>"`, `--dry-run`, `--json`. Companion commands: `maldrek spec validate`, `maldrek spec show [--meta-only]`, `maldrek spec clear [--branch|--all]`. Lead and `architect` may run external-state `maldrek spec *` cleanly even under Hard Ban #1 (`lead-edit`) and `active_freeze`.
  - **Observed spawn provenance (`specialists.architect_provenance`):** whenever `architect_provenance != "off"` (`"enforce"` blocks, `"advisory"` warns; when `orchestration_mode != "single-agent"`, `model_routing != "inherit"`, and `architect_handoff != "off"`), `spec save` checks `spawn_log.json` via `skills.ResolveEffectiveDomainFloor` (default `flagship / high`, honoring explicit `.domains.architect` overrides and `specialists.model_floor_enforcement`) for `v1` and a fresh `RFC3339Nano` `architect` spawn after `existing.UpdatedAt` for `v2+`. Non-`model`-capable spawns qualify as `inherit_exempt`; mapped models check the active harness's `tier_map`; unmapped concrete models qualify when `resolved_tier` is absent; missing provenance accepts single-use `allow-once --action architect-spec` without consuming the token on `--dry-run`; when no subagent-spawn hook is installed and `spawn_log.json` is absent, hookless fallback requires `--agent-id` plus `v2+` `--reason` with a non-blocking warning and records `author_agent_id`.
- **Step C (Unified Conditional Owner Sign-Off Gate):** Pause for owner sign-off **if and only if** `maldrek spec save`/`validate` reports `owner_checkin_required = true` (proposed paths match `bar.protected_files`/`bar.blocked_new_globs` under `bar.protected_files_mode = "enforce"`, or create a new package/subsystem directory) OR `has_open_decisions = true` (open design choices / unvetted dependencies) — unifying the Pre-Write Gate with spec approval. Otherwise proceed directly to Step D.
- **Step D (Spec-Driven Coders & Deviation Escalation):** Assign disjoint **Work Slices** to coders (`standard / medium`), serializing hub files. **Coder Spec-Deviation Escalation Rule:** coders MUST NOT silently redesign interfaces, schemas, config keys, package boundaries, or state transitions on unexpected constraints — stop, report the exact `file:line` constraint and impact, and Coordinator re-engages `architect` to save a `v2` spec revision (`maldrek spec save --file <scratchpad> --reason "<why>" --agent-id <id>`) before coding resumes.

### Compaction Re-Injection & `architect_spec_missing` Guard Matrix

- `maldrek hooks compact-reminder` automatically re-injects the active branch's `architect_handoff` mode, spec path, revision (`v1`, `v2`, ...), `updated_at`, and `owner_checkin_required` status.
- `maldrek hooks guard` governs `architect_spec_missing` via `specialists.architect_provenance` (`off` in `light`, passing `advisory` warning in `standard`, hard-blocked behind single-use `allow-once --action architect-spec` in `strict`, when `architect_handoff != "off"` and `orchestration_mode != "single-agent"`):
  - Triggers for coding stack spawns without a branch spec when `architect_handoff = "always"`, or when `architect_handoff = "auto"` detects multi-file (`>= 2` non-doc code/config files) or boundary/hub/security/protected/blocked triggers.
  - Exempts genuine read-only runtime `research`/`Explore` subagents (runtime keys only — never display labels like `name` or `Role`) in enforced mode for pre-spec exploration.
  - In non-enforced `standard`/Global Mode, also covers unbound generic code/config and multi-domain Global Mode spawns containing any coding domain (skipping runtime-only `research`/`Explore` and unbound non-coding runtime types). Trivial 1-file fixes under `"auto"` remain non-blocking advisories.

## `/swarm` Canonical Presets & Opt-In `arena` Bakeoff

- **Discovery & crew dispatch:**
  ```bash
  maldrek skills blueprints --presets
  maldrek skills match --preset <name>
  ```
  Optional flags: `--kind role|stack|sdlc`, `--domain <d>...`, `--harness <id>...`.
- **8 Canonical Presets:** `discovery`, `design-to-build`, `launch-readiness`, `compliance-review`, `incident-response`, `audit`, `arena`, and `full-sdlc`.
  - Mutating presets auto-append `git-workflow` when delegating and omit it under `single-agent`.
  - The 8 `sdlc` domains are strictly on-demand / `/swarm` / query-routed and never auto-routed from code diffs.
- **Opt-in `arena` `/swarm` protocol (multi-approach / multi-model bakeoff):**
  - Strictly opt-in (never auto-triggered on routine PRs).
  - When delegating, Coordinator spawns 2 competing implementers on separate `workspace: "share"` working copies (optionally pinned to different vendors/models from `tier_map`, or 2 competing `architect` designs).
  - `verifier` + `triage` evaluate both strictly on objective proof (tests, invariants, diff clarity).
  - `git-workflow` (`workspace: "inherit"`) lands ONLY the winner onto the feature branch, `kill`s both `share` workers (discarding the loser cleanly), and runs the normal frozen `maldrek-sweep` before delivery.
  - Under `single-agent`, degrade cleanly to sequential A/B design/prototype comparison without fabricating parallel delegation.

## On-Demand Tailoring Loop & Built-In / Swarm Binding Rules

### 4-Step On-Demand Tailoring (`specialists.tailor_missing = "auto" | "prompt" | "off"`)

1. Run `maldrek skills tailor-brief --domain <domain> [--base <ref>] [--task "<desc>"] [--out <file>]` — Go builds the deterministic stack/rules/fingerprint packet and embedded domain blueprint.
2. Delegate authoring to a dedicated **Specialist Author** (`specialist-author`, bootstrapping from its embedded `flagship/high` blueprint when absent without recursing into `tailor_required_domains`, or dedicated authoring hat under `single-agent`) to write the deep 6-section `SKILL.md` (with `recommended_model_tier` and `recommended_effort`) to the target `cache` or `repo` path.
   - **`generated_at` body-only rule:** set or update `generated_at` ONLY when creating a new specialist or editing its Markdown body; never modify `generated_at` on version-only or frontmatter-only refreshes (enforced by `check-bar`, `sweep-prep`, and native `pre-commit`/`pre-push` Git hooks).
   - **`(Hard Blocker)` sync:** all **20 core specialist bodies** (all 18 repo-tailored domains plus `specialist-author` and `debugger`) MUST mirror every `(Hard Blocker)` heading in unmanaged `AGENTS.md` (enforced via Gate D `missing_hard_blocker`, causing `repo_specialists_fresh` and `maldrek skills sync-metadata` to fail closed on body drift).
   - **Metadata-only refreshes:** run deterministic `maldrek skills sync-metadata` for fingerprint/version/tier-backfill refreshes on `storage = "repo"` specialists (preserves `generated_at` and Markdown bodies verbatim). Never mutate repo files during frozen read-only sweeps; never write `.maldrek/specialists/` in Global Mode.
3. Run `maldrek skills validate --domain <domain> -- <path>` — MUST pass all 5 gates (strict frontmatter/fingerprint, 6 required H2 sections, depth/anti-stub & size cap, secrets/stack-grounding, anti-weakening/anti-poisoning) before any worker or read-only reviewer binds it (retry authoring on failure).
4. Bind and cite `Loaded skill: <name> (<path>) [tailored]` (or `Loaded skill: <name> (<path>)` for installed global skills).

### Policy Modes, Built-In Subagents, & `/swarm` Runtime Helpers

- **Policy modes:** `tailor_missing = "prompt"` pauses for owner approval before tailoring/binding when delegating; `tailor_missing = "off"` warns naming the domain (pausing if `require_specialist_skills = true`, warning explicitly before fallback if `false`). Fail-closed `invalid_repo_skill` ALWAYS pauses for owner review when delegating — even under `standard` profile — and never silently falls back to lower tiers.
- **Built-in read-only/exploration/planning subagents (never exempt when binding is required):** bind `researcher` for general/cross-cutting `research`/`Explore` (`how`/`why` walkthrough), `architect` for `Plan` (`statechart` invariants & interfaces), or the matching **stack domain** for single-subsystem exploration (via `maldrek skills match` pre-diff) and require `Loaded skill:` citation.
- **Native `/swarm` runtime helpers:** bind `@monitor` directly to built-in `swarm_monitor/SKILL.md` (`Loaded skill: swarm_monitor (<path>)`, `lightweight` tier, never tailored as a repo skill or added to `required_review_passes`), and bind each in-flight `@verifier` to the matching stack/`testing` specialist `SKILL.md` (distinct from Maldrek's post-checkpoint frozen `maldrek-sweep` `verifier`).
- **`coordinator` lead role & pause-and-verify:** active when delegating (`orchestration_mode != "single-agent"`) and at least one of `workflow.independent_triage = true`, `workflow.state_machine != "off"`, or `specialists.coordinator_ack_pause != "off"` (all off by default in `light`). `coordinator` is `role = "lead"` and NEVER enters `required_review_passes` or `sweep-verify`. Honor `specialists.coordinator_model_routing`: `"advisory"` (default — follows `specialists.coordinator_ack_pause`: `"escalated"` default in `strict`, `"off"` in `light`/`standard`, opt-in `"always"` for Turn 0 + escalation), opt-in `"auto"` (lossless self-switch where natively supported, e.g., Antigravity `/swarm` `model`; degrades to `"advisory"` elsewhere), or `"off"`.
