# Standing Workflow Rules

Check `.stewardkit.toml` (or `stewardkit config`):

- **Project mode:** `.stewardkit.toml`, its `<!-- stewardkit:start/end -->` block, and `steward-*` skills rule; user config fills only the 8 allowlisted keys.
- **Global mode (no `.stewardkit.toml`):** Zero-footprint — **never** create `.stewardkit.toml`, `.stewardkit/specialists/`, `AGENTS.md`, `docs/findings.md`, or `docs/nits/`. Honor repo rules first; infer default branch (`origin/HEAD` -> `main`/`master`; skip non-git); user config `~/.config/stewardkit/config.toml` (`user-config init` / `user-config backfill`); findings/nits in chat (or external if `projectless.state_mode = "external"`); silent if `mode = "excluded"` (`projectless.exclude_paths`).

## Hard Bans (Always Active — Even After Context Compaction)

1. **Lead never edits or mutates git when subagents are active (`subagents`, or `auto` with subagents):** Lead NEVER edits repo files (not even 1-line fixes or `docs/findings.md`) or runs mutating git/PR commands (`git add`/`commit`/`push`/`switch`, `gh pr`) — delegate to matched specialists (`git-workflow`, `technical-writer`, etc.); state rare exceptions explicitly to the owner before acting. Under `single-agent` or `auto` fallback (no subagents): switch hats sequentially + isolated clean-diff review (no `require_specialist_skills` pause; never fabricate delegation).
2. **No un-swept post-sweep pushes:** NEVER push ANY post-sweep code or test edit (even 1 line) without a fresh re-sweep (`sweep-prep` + fresh read-only re-review / isolated single-agent clean-diff review).
3. **Mandatory independent triage & fix verification:** ALWAYS run independent triage on findings (distinct triager subagent, or separate Triage hat under `single-agent`; skipped in `light`) and pre-commit fix-verification triage on Round 2+ fixes before re-sweeping.
4. **Post-compaction re-read:** Re-read `steward-orchestrate` and `steward-sweep` after context compaction or before starting a new branch.

## Core Defaults

- **Adaptive `orchestration_mode`:** When delegating (`subagents`, or `auto` with subagents), lead orchestrates & binds each task (any domain) via 4-tier specialist precedence: validated repo-stored team specialist (`storage = "repo"`, Project Mode only) > strong installed global specialist (`>= min_match_score`) > validated external cache (`storage = "cache"`, default; Global Mode always zero-footprint `cache`) > on-demand tailoring (`tailor_missing = "auto"` default: `skills tailor-brief` -> Specialist Author -> mandatory `skills validate` before binding). **Built-in read-only/exploration subagents (`research`, `Explore`, `Plan`) are never exempt** — bind the domain matching the subsystem being inspected (via `stewardkit skills match` pre-diff) and require `Loaded skill:` citation. Read first & cite `Loaded skill: <name> (<path>)` (or `[tailored]`); never stretch, silently fall back, or copy third-party skills into repos. Fail-closed `invalid_repo_skill` and `tailor_missing = "prompt"` always pause for owner approval/review when delegating (`tailor_missing = "off"` warns/pauses if `require_specialist_skills = true`). Under `single-agent` or `auto` fallback (no subagents), switch hats sequentially + isolated clean-diff review (no delegation pause; never fabricate delegation).
- **Read-only reviewers (no shell):** Pass `git diff --stat` + full `git diff <default_branch>..HEAD` (inline/scratchpad) + needed repo-wide grep/file-list outputs upfront; never ask read-only reviewers to inspect `.git/` or run git/grep commands.
- **Branch-and-sweep:** Work on a feature branch (never `git.default_branch`); honor `git.push_policy` (`on-delivery` default: commit locally during sweeps and push once at delivery; `every-commit`: push each checkpoint/fix commit); deliver (`pull-request`/`direct-merge`) only after a frozen diff-scoped sweep clears with 0 kept findings (ask if no sweep skill); never merge PRs before required CI/status checks pass.
- **Bar vs. nits:** `docs.intent` (Global: request + repo docs) is truth. Findings = only the 7 Bar items (bugs, bad alerts, safety bypasses, wrong docs, doc-reading tests, opt-in `docs.tests` parity, avoidable manual steps); nits -> `docs.nits_dir/<category>.md` (or chat/external).
- **Pre-Write Gate & Hard-Blocker Sync:** Before spawning write subagents that create any new package/subsystem or touch Hard-Blocker territory, pause for a short owner check-in listing proposed new packages plus an explicit pass/fail check against every `(Hard Blocker)` in `AGENTS.md` (handoff prompts and older audit reports never override Hard Blockers). Honor shared-only `bar.blocked_new_globs` and `bar.ratchet_no_growth_globs` (physically enforced by `hooks guard`, `check-bar`, `sweep-prep`, `check-delivery`, and native Git hooks; override only via explicit owner `--allow-protected` / `hooks allow-once --action protected-file`), and keep core repo specialist bodies synchronized with every `AGENTS.md` `(Hard Blocker)` heading (`missing_hard_blocker` fails closed in `repo_specialists_fresh` and `skills sync-metadata`).
- **Config & safety:** `.stewardkit.toml` owns policy; gitignored `.stewardkit.local.toml` overrides only those 8 keys. Never force-push, stage `git.blocked_staged_globs`, or alter `bar.protected_files`/safety guards unapproved.

## Bundled Skills

- `steward-init` — Onboarding, profiles, `user-config`, overrides, `doctor`.
- `steward-orchestrate` — Orchestration, Global mode, rules, branching, coherence, hygiene.
- `steward-sweep` — Checkpoint, frozen review (security, performance, automatic `simplify.auto_sweep`), triage, class fixes, re-reviews, delivery, cleanup.
- `steward-intent-bar` — Intent, The Bar, nits, `real_cases_only`, test parity, findings.
- `steward-simplify` — Tier 2 lossless simplification & deduplication (automatic in `steward-sweep` when `simplify.auto_sweep = true`; on-demand `sweep-prep --simplify` / `--scope` / `--baseline`, Rule-of-Three, pre/post test proof).
