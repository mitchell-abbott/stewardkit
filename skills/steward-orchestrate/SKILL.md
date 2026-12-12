---
name: steward-orchestrate
description: >-
  Guides adaptive orchestration (installed-skill subagents or single-agent
  fallback), profile pacing, canonical repo rules, branching, coherence checks,
  monitoring, anti-loop guardrails, and hygiene. Use for multi-step repo work.
---

# Workflow Orchestration

## When to use

Use when planning, delegating, or coordinating repo work. Read `.stewardkit.toml` (plus valid user/local overrides; see `steward-init` for precedence, profiles, and 7-key allowlist).
- **Global Mode (no `.stewardkit.toml`):** Zero-footprint (never create kit files in-repo), honor repo rules first, skip git in non-git folders, and stay silent when `mode = "excluded"`.

Related: `steward-init`, `steward-intent-bar`, `steward-sweep`.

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

- **Installed-skill binding (`require_specialist_skills`):** Bind every delegated task (any domain, incl. `git-workflow`, `triage`, `security-audit`, `performance-audit`) to a matched user-installed specialist `SKILL.md` (`stewardkit skills list` / `match` / `match --from-diff`; see `stewardkit skills --help` and `docs/configuration.md`; distinct specialist for triage; never copy to repos); never stretch an unrelated skill or silently fall back to a generic subagent.
- **Missing domain specialist:** Always warn owner (name domain; suggest `recommended_specialist_catalog` if set): pause for approval if `require_specialist_skills = true` (`strict` default); warn explicitly before fallback if `false` (`light`/`standard`, never silent).
- **Load-on-entry & citation:** Pass exact `SKILL.md` path in brief/prompt; require reading first and citing `Loaded skill: <name> (<path>)`. Uncited replies are incomplete.
- **Read-only / shell-less handoff:** Always pass `git diff --stat` + full `git diff <default_branch>..HEAD` (inline or scratchpad), needed repo-wide grep/file-list outputs, and `"Do not attempt to read .git/; the complete frozen diff is provided below."` upfront; never ask shell-less subagents to run git/grep or inspect `.git/`.
- **Lead only orchestrates:** pick specialists, enforce order/freezes/hygiene, talk to owner, run quick read-only checks (`git status`, free disk); delegate all repo edits (incl. `docs.findings` & canonical rules) and mutating git/PR commands — fold small edits into the next brief (state why to the owner before any rare exception).

#### Single-Agent Mode & Auto Fallback

- **Never fabricate delegation.** When `orchestration_mode = single-agent` or under `auto` fallback (no subagents available), `require_specialist_skills` pauses do not apply (optional local `SKILL.md` reads remain allowed). Switch hats sequentially: (1) Architect coherence → (2) Implementer/Tests → (3) Technical Writer docs → (4) Checkpoint + isolated read-only Reviewer (`steward-sweep`, plus dedicated single-agent Security/Performance audit passes when enabled and triggered) + separate Triage (and Round 2+ pre-commit Fix-Verification Triage) → (5) Git delivery & cleanup.

### 2. Canonical Unmanaged Repo Rules

Keep project rules (outside `<!-- stewardkit:start/end -->`) in **one canonical file** — `AGENTS.md` (or `GEMINI.md` if Antigravity-only) — and point secondary harness files (`CLAUDE.md`, Copilot, `.junie/guidelines.md`) to it.

### 3. Branch-First & Coherence

1. **Drift check (Project Mode):** check `stewardkit config` (`warnings` / `--json` `sync_drift`) or `stewardkit sync --check` at start; warn owner to run `stewardkit sync` on drift.
2. **Branch first:** confirm clean `git.default_branch`, then branch (delegate to git specialist when subagents are active; run inline under single-agent/fallback): `git switch --no-track -c <branch> <default_branch>`. Never commit work on `git.default_branch`.
3. **Disjoint parallel ownership:** assign non-overlapping files to concurrent writers.
4. **Whole-round coherence check (before editing):** map changes across files/interfaces so fixes cannot undo each other; settle same-spot conflicts via architecture specialist (or Architect phase), pass both test sets, and log under **"Same-spot choices"** in `docs.how_it_works`.

### 4. Monitoring, Guardrails, & Hygiene

- **Active monitoring:** stop scope creep, freeze violations, forbidden actions (deploy, force-push, staging `git.blocked_staged_globs`, runaway tests), and low disk immediately; escalate stalls.
- **Anti-loop:** honor `hygiene.allow_overnight_loops` (`false` = stop at clean checkpoint); pause on repeats, non-convergence, or > `hygiene.max_followups_before_checkin` (`> 0`) follow-ups; protect `bar.protected_files` and safety guards.
- **Disk, secret, & scratchpad hygiene:** check free disk at `hygiene.disk_check_path` vs. `hygiene.min_free_disk_gb` (`> 0`) before each review/fix round; use `--basetemp <scratchpad>/<temp>` and delete temps before reporting; never force-push; check `git diff --cached --name-only` against `git.blocked_staged_globs` (ordered `!` negations, last match wins; `"!.env.example"` default).

## Pitfalls

- **Stretching, silent fallbacks, or passive mentions (when delegating):** never stretch unrelated skills, silently fall back, skip unmatched-domain warnings (or `require_specialist_skills = true` pause), or omit load-on-entry + `Loaded skill: <name> (<path>)`.
- **Asking shell-less subagents to run git/grep or inspect `.git/`:** always pass `git diff --stat` + full diff, needed repo-wide grep/file-list outputs, and the `.git/` no-read instruction upfront.
- **Fabricated delegation or lead edits:** never claim subagent reviews in single-agent mode or make "quick" lead edits / mutating git commands when subagents are active.
- **Duplicating unmanaged rules:** keep one canonical file (`AGENTS.md`) and point secondary harness files to it.
- **Skipping coherence checks or overlapping writers:** causes silent clobbers and mutually undoing fixes.
- **Runaway loops or poor hygiene:** never ignore stalls, non-convergence, overnight limits, blocked staged files, or leftover `--basetemp` dirs.

## Verification

1. Work lives on a feature branch (not `git.default_branch`).
2. Execution matched `profile`, `orchestration_mode`, and `require_specialist_skills` without fabricated delegation: when delegating, tasks loaded/cited a matched installed specialist `SKILL.md` (or warned owner, pausing if `true`), Lead made zero unapproved direct edits or mutating git commands, and coordinators passed upfront diff/search handoffs without asking shell-less subagents to run git/grep or inspect `.git/`.
3. Free disk at `hygiene.disk_check_path` meets `hygiene.min_free_disk_gb` (`> 0`).
4. Any same-spot choice passes both test sets and is logged under **"Same-spot choices"** in `docs.how_it_works`.
5. Zero files blocked by `git.blocked_staged_globs` (honoring ordered `!` negations) are staged; all temp copies/`--basetemp` dirs are deleted.
