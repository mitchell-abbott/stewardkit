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

### 1. Adaptive Orchestration & Profile Pacing

Check effective `profile` and `orchestration_mode` (`auto` | `subagents` | `single-agent`):

- **Profiles:** `light` (fast solo, minimal docs/review); `standard` (balanced); `strict` (subagents, parity) — see `steward-init`.
- **`auto` (default):** use **Subagent Delegation** if available, else **Phased Single-Agent Fallback** (never fabricate delegation).
- **`subagents`:** require delegation; if unavailable, ask owner to switch harnesses or override `orchestration_mode` in `.stewardkit.local.toml`.
- **`single-agent`:** run phases sequentially in one session.

#### Subagent Delegation (when active)

- **Installed-skill binding (`require_specialist_skills`):** Bind every delegated task (any domain) to a matched user-installed specialist `SKILL.md` (discover via `stewardkit skills list`, `stewardkit skills match "<query>"`, or automatic diff-scoped routing via `stewardkit skills match --from-diff [--base <ref>]`, which classifies all 27 supported languages + companion UI/game/mobile/desktop/notebook/container formats and routes `security-audit` and `performance-audit` alongside engineering/review domains while honoring `[stewardkit.bar].security_audit` and `[stewardkit.bar].performance_audit`, reporting `unmatched_domains` and `pause_required`; distinct specialist for triage; never copy to repos); never stretch an unrelated skill or silently fall back to a generic subagent.
- **Missing domain specialist:** Always warn owner (name domain; suggest `recommended_specialist_catalog` if set): pause for approval if `require_specialist_skills = true` (`strict` default); warn explicitly before any fallback if `false` (`light`/`standard`, never silent).
- **Load-on-entry & citation:** Pass exact `SKILL.md` path in brief/prompt; require reading first and citing `Loaded skill: <name> (<path>)`. Lead verifies replies; uncited replies are incomplete.
- **Read-only / shell-less subagent handoff:** Always pass `git diff --stat` + full `git diff <default_branch>..HEAD` (inline or scratchpad), any needed repo-wide grep/file-list outputs, and `"Do not attempt to read .git/; the complete frozen diff is provided below."` upfront; never ask a shell-less subagent to run git/grep commands or inspect `.git/`.
- **Lead only orchestrates:** pick specialists, enforce order/freezes/hygiene, talk to owner, run quick read-only checks (`git status`, free disk), update canonical rules; fold small edits into the next brief (state why on rare exceptions).

#### Phased Single-Agent Fallback

- **Never fabricate delegation.** Switch hats: (1) Architect coherence → (2) Implementer/Tests → (3) Technical Writer docs → (4) Checkpoint + isolated read-only Reviewer (`steward-sweep`) + separate Triage → (5) Git delivery & cleanup.

### 2. Canonical Unmanaged Repo Rules

Keep project rules (outside `<!-- stewardkit:start/end -->`) in **one canonical file** — `AGENTS.md` (or `GEMINI.md` if Antigravity-only) — and point secondary harness files (`CLAUDE.md`, Copilot, `.junie/guidelines.md`) to it.

### 3. Branch-First & Coherence

1. **Drift check (Project Mode):** check `stewardkit config` (`warnings` / `--json` `sync_drift`) or `stewardkit sync --check` at start; warn owner to run `stewardkit sync` on drift.
2. **Branch first:** confirm clean `git.default_branch`, then branch (git specialist): `git switch --no-track -c <branch> <default_branch>`. Never commit work on `git.default_branch`.
3. **Disjoint parallel ownership:** assign non-overlapping files to concurrent writers.
4. **Whole-round coherence check (before editing):** map changes across files/interfaces so fixes cannot undo each other; settle same-spot conflicts via architecture specialist (or Architect phase), pass both test sets, and log under **"Same-spot choices"** in `docs.how_it_works`.

### 4. Monitoring, Guardrails, & Hygiene

- **Active monitoring:** stop scope creep, freeze violations, forbidden actions (deploy, force-push, staging `git.blocked_staged_globs`, runaway tests), and low disk immediately; escalate stalls.
- **Anti-loop:** honor `hygiene.allow_overnight_loops` (`false` = stop at clean checkpoint); pause on repeats, non-convergence, or > `hygiene.max_followups_before_checkin` (`> 0`) follow-ups; protect `bar.protected_files` and safety guards.
- **Disk, secret, & scratchpad hygiene:** check free disk at `hygiene.disk_check_path` vs. `hygiene.min_free_disk_gb` (`> 0`) before each review/fix round; use `--basetemp <scratchpad>/<temp>` and delete temps before reporting; never force-push; check `git diff --cached --name-only` against `git.blocked_staged_globs` (`.stewardkit.local.toml`; ordered `!` negations, last match wins, `"!.env.example"` default).

## Pitfalls

- **Stretching, silent fallbacks, or passive mentions:** never stretch unrelated skills, silently fall back, skip unmatched-domain warnings (or `require_specialist_skills = true` pause), or omit load-on-entry + `Loaded skill: <name> (<path>)`.
- **Asking shell-less subagents to run git/grep or inspect `.git/`:** always pass `git diff --stat` + full diff, needed repo-wide grep/file-list outputs, and the `.git/` no-read instruction upfront.
- **Fabricated delegation or lead edits:** never claim subagent reviews in single-agent mode or make "quick" lead edits when subagents are active.
- **Duplicating unmanaged rules:** keep one canonical file (`AGENTS.md`) and point secondary harness files to it.
- **Skipping coherence checks or overlapping writers:** causes silent clobbers and mutually undoing fixes.
- **Runaway loops or poor hygiene:** never ignore stalls, non-convergence, overnight limits, blocked staged files, or leftover `--basetemp` dirs.

## Verification

1. Work lives on a feature branch (not `git.default_branch`).
2. Execution matched `profile`, `orchestration_mode`, and `require_specialist_skills` without fabricated delegation: delegated tasks loaded/cited a matched installed specialist `SKILL.md` (or warned owner, pausing if `true`), and coordinators passed upfront diff/search handoffs and never asked a shell-less subagent to run git/grep commands or inspect `.git/`.
3. Free disk at `hygiene.disk_check_path` meets `hygiene.min_free_disk_gb` (`> 0`).
4. Any same-spot choice passes both test sets and is logged under **"Same-spot choices"** in `docs.how_it_works`.
5. Zero files blocked by `git.blocked_staged_globs` (honoring ordered `!` negations) are staged; all temp copies/`--basetemp` dirs are deleted.
