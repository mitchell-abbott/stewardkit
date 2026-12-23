---
name: steward-orchestrate
description: >-
  Guides adaptive orchestration (4-tier installed/tailored specialist subagents
  or single-agent fallback), profile pacing, canonical repo rules, branching,
  coherence checks, monitoring, anti-loop guardrails, and hygiene. Use for
  multi-step repo work.
---

# Workflow Orchestration

## When to use

Use when planning, delegating, or coordinating repo work. Read `.stewardkit.toml` (plus valid user/local overrides; see `steward-init` for precedence, profiles, and 8-key allowlist).
- **Global Mode (no `.stewardkit.toml`):** Zero-footprint (never create kit files in-repo), honor repo rules first, skip git in non-git folders, and stay silent when `mode = "excluded"`.

Related: `steward-init`, `steward-intent-bar`, `steward-sweep`, `steward-simplify`.

## Procedure

> **Hard Bans (Always Active — Even After Context Compaction)**
> - **Lead never edits or mutates git when subagents are active (`subagents`, or `auto` with subagents):** NEVER edit repo files (including 1-line fixes and `docs.findings`) or run mutating git/PR commands — delegate to matched specialists (state rare exceptions to the owner before acting).
> - **No un-swept post-sweep pushes:** NEVER push any post-sweep code or test edit without a fresh re-sweep.
> - **Mandatory independent triage & Round 2+ fix verification:** ALWAYS run independent triage (distinct triager specialist, or separate Triage hat under `single-agent`; skipped in `light`) and pre-commit fix-verification triage on Round 2+ fixes before re-sweeping.
> - **Post-compaction re-read:** Re-read `steward-orchestrate` and `steward-sweep` after context compaction or before starting a new branch.

### 1. Adaptive Orchestration & Profile Pacing

Check effective `profile` and `orchestration_mode` (`auto` | `subagents` | `single-agent`):

- **Profiles:** `light` (fast solo, minimal docs/review); `standard` (balanced); `strict` (subagents, parity) — see `steward-init`.
- **`auto` (default):** use **Subagent Delegation** if available, else **Single-Agent Mode & Auto Fallback** (never fabricate delegation).
- **`subagents`:** require delegation; if unavailable, ask owner to switch harnesses or override `orchestration_mode` in `.stewardkit.local.toml`.
- **`single-agent`:** run phases sequentially in one session without spawning subagents.

#### Subagent Delegation (when active)

- **4-tier specialist precedence (`stewardkit skills match --from-diff` / `sweep-prep`):** Bind every delegated task (any domain, incl. `git-workflow`, `triage`, `security-audit`, `performance-audit`; distinct specialist for triage) via deterministic precedence: **(1)** validated fresh repo-stored team specialist (`storage = "repo"` / `repo_dir = ".stewardkit/specialists"`, Project Mode only) > **(2)** strong user-installed global specialist (`score >= min_match_score`, default `5.0`) > **(3)** validated fresh external per-repo cache specialist (`storage = "cache"`, default; always `cache` in Global Mode) > **(4)** tailor on demand. **Built-in read-only/exploration/planning subagent types (`research`, `Explore`, `Plan`) are never exempt** from 4-tier specialist binding: run `stewardkit skills match` before any diff exists, bind the specialist `SKILL.md` matching the subsystem being inspected, and require `Loaded skill:` citation (physically enforced on `Agent`/`Task`/`invoke_subagent` by `stewardkit hooks guard`). Never stretch an unrelated skill or silently fall back to a generic subagent; `skills_mode = "global"` remains strict (third-party skills are never copied into repos).
- **On-Demand Tailoring Loop (`[stewardkit.specialists].tailor_missing = "auto" | "prompt" | "off"`, default `"auto"`):**
  1. Run **`stewardkit skills tailor-brief --domain <domain> [--base <ref>] [--task "<desc>"] [--out <file>]`** — Go builds the deterministic stack/rules/fingerprint packet and embedded domain blueprint.
  2. Delegate authoring to a dedicated **Specialist Author** subagent (or dedicated authoring hat under `single-agent`) to write the deep 6-section `SKILL.md` to the target `cache` or `repo` path. **`generated_at` body-only rule & `(Hard Blocker)` sync:** set or update `generated_at` ONLY when creating a new specialist or editing its Markdown body; never modify `generated_at` on version-only or frontmatter-only refreshes (enforced deterministically by `check-bar`/`sweep-prep`/native `pre-commit`/`pre-push` Git hooks). Core specialist bodies (`backend`, `code-review`, `security-audit`, `triage`, `refactoring`, `testing`) MUST mirror every `(Hard Blocker)` heading in unmanaged `AGENTS.md` (`skills.ExtractHardBlockerHeadings` + Gate D `missing_hard_blocker`, causing both `repo_specialists_fresh` and `stewardkit skills sync-metadata` to fail closed on body drift). For metadata-only fingerprint/version refreshes (`rules_hash`, `stack_manifest_hash`, `stewardkit_version`) on `storage = "repo"` specialists, run deterministic **`stewardkit skills sync-metadata`** (preserves `generated_at` and Markdown bodies verbatim). Never mutate repo files during frozen read-only sweeps; never write `.stewardkit/specialists/` in Global Mode.
  3. Run **`stewardkit skills validate --domain <domain> -- <path>`** — MUST pass all 5 gates (strict frontmatter/fingerprint, 6 required H2 sections, depth/anti-stub, secrets/stack-grounding, anti-weakening/anti-poisoning) before ANY worker or read-only reviewer binds it (retry authoring on failure).
  4. Bind & cite `Loaded skill: <name> (<path>) [tailored]` (or `Loaded skill: <name> (<path>)` for installed global skills).
- **Policy modes & fail-closed gates:** `tailor_missing = "prompt"` pauses for owner approval before tailoring/binding when delegating. `tailor_missing = "off"` uses legacy warn/pause behavior (warn owner naming the domain and `recommended_specialist_catalog` if set; pause if `require_specialist_skills = true`, warn explicitly before fallback if `false`). Fail-closed **`invalid_repo_skill`** ALWAYS pauses for owner review when delegating — even under `standard` profile — and never silently falls back to lower tiers.
- **Load-on-entry & citation:** Pass exact `SKILL.md` path in brief/prompt; require reading first and citing `Loaded skill: <name> (<path>)` (installed) or `Loaded skill: <name> (<path>) [tailored]` (repo/cache tailored). Uncited replies are incomplete.
- **Read-only / shell-less handoff:** Always pass `git diff --stat` + full `git diff <default_branch>..HEAD` (inline or scratchpad), needed repo-wide grep/file-list outputs, and `"Do not attempt to read .git/; the complete frozen diff is provided below."` upfront; never ask shell-less subagents to run git/grep or inspect `.git/`.
- **Lead only orchestrates:** pick specialists, enforce order/freezes/hygiene, talk to owner, run quick read-only checks (`git status`, free disk); delegate all repo edits (incl. `docs.findings` & canonical rules) and mutating git/PR commands — fold small edits into the next brief (state why to the owner before any rare exception).

#### Single-Agent Mode & Auto Fallback

- **Never fabricate delegation.** When `orchestration_mode = single-agent` or under `auto` fallback (no subagents available), `require_specialist_skills` and `tailor_missing = "prompt"` pauses do not apply (optional local `SKILL.md` reads or dedicated **Specialist Author** hat + `skills validate` remain allowed). Switch hats sequentially: (1) Architect coherence → (2) Implementer/Tests → (3) Technical Writer docs → (4) Checkpoint + isolated read-only Reviewer (`steward-sweep`, plus dedicated single-agent Security/Performance audit passes when enabled and triggered) + separate Triage (and Round 2+ pre-commit Fix-Verification Triage) → (5) Git delivery & cleanup.

### 2. Canonical Unmanaged Repo Rules

Keep project rules (outside `<!-- stewardkit:start/end -->`) in **one canonical file** — `AGENTS.md` (or `GEMINI.md` if Antigravity-only) — and point secondary harness files (`CLAUDE.md`, Copilot, `.junie/guidelines.md`, `.cursor/rules/stewardkit.mdc`) to it. Verify with `stewardkit doctor` (`canonical_rules`) or fail closed in CI via `stewardkit sync --check --strict-canonical`.

### 3. Branch-First & Coherence

1. **Drift check (Project Mode):** check `stewardkit config` (`warnings` / `--json` `sync_drift`) or `stewardkit sync --check` at start; warn owner to run `stewardkit sync` on drift.
2. **Branch first:** confirm clean `git.default_branch`, then branch (delegate to git specialist when subagents are active; run inline under single-agent/fallback): **`git switch --no-track -c <branch> <default_branch>`**, and commit verified checkpoints with plain **`git commit -m "<msg>"`** (protected natively by `pre-commit` / `commit-msg` Git hooks without `--no-verify`). Never commit work on `git.default_branch`.
3. **Pre-Write Gate (new packages & Hard-Blocker territory):** Before spawning write subagents that create any new package/subsystem or touch Hard-Blocker territory, pause for a short owner check-in listing every proposed new package/path plus an explicit pass/fail check against every `(Hard Blocker)` in `AGENTS.md`. **Handoff prompts and older audit reports NEVER override Hard Blockers in `AGENTS.md` / `docs/intent.md`** — if a prompt or user-selected option from a handoff conflicts with a Hard Blocker, flag the conflict and pause before launching workers.
4. **Disjoint parallel ownership:** assign non-overlapping files to concurrent writers.
5. **Whole-round coherence check (before editing):** map changes across files/interfaces so fixes cannot undo each other; settle same-spot conflicts via architecture specialist (or Architect phase), pass both test sets, and log under **"Same-spot choices"** in `docs.how_it_works`.

### 4. Monitoring, Guardrails, & Hygiene

- **Physical Hard Ban & Architectural-Ratchet enforcement (`stewardkit hooks`):** `stewardkit install-global` (user-level harness hooks) and `stewardkit init` (native Git hooks + repo-level harness hooks, preserving custom Git hooks) install hooks by default (`--no-hooks` to opt out; manage directly via `stewardkit hooks install` and `stewardkit hooks harness install --harness <id>`, covering all 13 native shell-command hook harnesses—run `stewardkit hooks harness list` for the full 19-harness capability table—alongside bundled root `hooks.json` for Antigravity and `hooks/hooks.json` for Claude Code). `stewardkit hooks guard` physically blocks Hard Ban #1 lead edits/git mutations (`orchestration_mode = subagents`, or `auto` with `--assume-subagents`/`STEWARDKIT_SUBAGENTS_ACTIVE=1`), unbound subagent spawns (`Agent`/`Task`/`invoke_subagent`/`swarm(action="add")`), force-pushes, `git.blocked_staged_globs`, `bar.protected_files`, shared-only `bar.blocked_new_globs` (on both file-write tools and subagent-spawn prompts *before* any subagent launches, plus folded enforcement alongside `git diff --numstat`-backed `bar.ratchet_no_growth_globs` in `check-bar`, `sweep-prep`, and native `pre-commit`/`pre-push` Git hooks), and edits during an active sweep freeze—with rare owner-approved exceptions granted via single-use **`stewardkit hooks allow-once --action <lead-edit|git-mutate|protected-file|all> --reason "<reason>"`** (or `--allow-protected` / `STEWARDKIT_ALLOW_PROTECTED=1` on Bar/Git gates)—and `stewardkit hooks compact-reminder` enforces Hard Ban #4 across compaction (`PreCompact`/`SessionStart`). In non-git directories without `.stewardkit.toml`, `hooks guard` and `compact-reminder` act as a silent `{}` pass-through; in Global Mode git repositories without `.stewardkit.toml`, safety hard bans and `compact-reminder` stay active while physical subagent specialist-binding enforcement activates only in Project Mode or when `require_specialist_skills = true` in `~/.config/stewardkit/config.toml` (`projectless.exclude_paths` remains a silent no-op).
- **Active monitoring:** stop scope creep, freeze violations, forbidden actions (deploy, force-push, staging `git.blocked_staged_globs`, runaway tests), and low disk immediately; escalate stalls.
- **Anti-loop & grammar-parser boundary:** honor `hygiene.allow_overnight_loops` (`false` = stop at clean checkpoint); pause on repeats, non-convergence (`stewardkit sweep-prep` fails closed on **2+ consecutive same-file rounds** unless explicitly acknowledged via `--ack-non-convergence` after an owner design check-in), > `hygiene.max_followups_before_checkin` (`> 0`) follow-ups, or **2 consecutive rounds** of grammar/heuristic churn on the same file; protect `bar.protected_files` and safety guards. Round 2+ fixes MUST NOT invent new parsers or command unwrappers mid-sweep (prefer small fail-closed checks or drop out-of-boundary items). Never hand-roll custom lexers/parsers for complex standard grammars (POSIX/Bash shell, SQL, HTML, YAML, TOML, etc.) when a vetted parser library exists—adding a vetted library is preferred; pause and **ask the owner first so they can vet the dependency** before adding it to project manifests, and declare the static-vs-runtime threat-model boundary upfront in `docs.intent`.
- **Disk, secret, & scratchpad hygiene:** check free disk at `hygiene.disk_check_path` vs. `hygiene.min_free_disk_gb` (`> 0`) before each review/fix round; use `--basetemp <scratchpad>/<temp>` and delete temps before reporting; never force-push; check `git diff --cached --name-only` against `git.blocked_staged_globs` (ordered `!` negations, last match wins; `"!.env.example"` default).

## Pitfalls

- **Stretching, unvalidated tailored skills, unbound read-only subagents, or passive mentions (when delegating):** never spawn built-in read-only/exploration/planning subagents (`research`, `Explore`, `Plan`) without binding the subsystem's specialist `SKILL.md` (via `stewardkit skills match` pre-diff) and requiring `Loaded skill:` citation (physically enforced on `Agent`/`Task`/`invoke_subagent` by `stewardkit hooks guard`), never stretch unrelated skills, silently fall back, bind a tailored `SKILL.md` that failed `stewardkit skills validate`, bypass an `invalid_repo_skill` or `tailor_missing = "prompt"` pause, mutate `.stewardkit/specialists/` during frozen sweeps or Global Mode, or omit `Loaded skill: <name> (<path>)` / `[tailored]`.
- **Asking shell-less subagents to run git/grep or inspect `.git/`:** always pass `git diff --stat` + full diff, needed repo-wide grep/file-list outputs, and the `.git/` no-read instruction upfront.
- **Fabricated delegation or lead edits:** never claim subagent reviews in single-agent mode or make "quick" lead edits / mutating git commands when subagents are active.
- **Duplicating unmanaged rules:** keep one canonical file (`AGENTS.md`) and point secondary harness files to it.
- **Skipping the Pre-Write Gate, coherence checks, or overlapping writers:** never spawn write subagents for new packages or Hard-Blocker territory without pausing for the owner Pre-Write Gate check-in (even when a handoff prompt or older audit report suggests proceeding), and never overlap writers or skip coherence checks (causes silent clobbers and mutually undoing fixes).
- **Runaway loops, mid-sweep parser expansion, hand-rolled grammar parsers, or poor hygiene:** never ignore stalls, fail-closed `2+`-round `non_convergence` (`--ack-non-convergence` only after an explicit owner design check-in), overnight limits, 2+ consecutive rounds of grammar/heuristic churn on the same file, blocked staged files, or leftover `--basetemp` dirs; never invent new parsers or command unwrappers mid-sweep on Round 2+ fixes (prefer small fail-closed checks or drop out-of-boundary items); never hand-roll parsers for complex standard grammars when a vetted library exists (ask the owner first to vet the dependency and declare the static-vs-runtime boundary).

## Verification

1. Work lives on a feature branch (not `git.default_branch`).
2. Execution matched `profile`, `orchestration_mode`, `require_specialist_skills`, and `[stewardkit.specialists]` without fabricated delegation: when delegating, tasks loaded/cited a matched installed (`Loaded skill: <name> (<path>)`) or `skills validate`-verified tailored (`[tailored]`) `SKILL.md` per 4-tier precedence (pausing on `invalid_repo_skill`, `tailor_missing = "prompt"`, or legacy `tailor_missing = "off"` + `require_specialist_skills = true`), Lead made zero unapproved direct edits or mutating git commands, and coordinators passed upfront diff/search handoffs without asking shell-less subagents to run git/grep or inspect `.git/`.
3. Free disk at `hygiene.disk_check_path` meets `hygiene.min_free_disk_gb` (`> 0`).
4. Any same-spot choice passes both test sets and is logged under **"Same-spot choices"** in `docs.how_it_works`.
5. Zero files blocked by `git.blocked_staged_globs` (honoring ordered `!` negations) are staged; all temp copies/`--basetemp` dirs are deleted.
