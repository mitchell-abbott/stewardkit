# Standing Workflow Rules

Check `.stewardkit.toml` (or `stewardkit config`):

- **Project mode:** `.stewardkit.toml`, its `<!-- stewardkit:start/end -->` block, and `steward-*` skills rule; user config fills only the 7 allowlisted keys.
- **Global mode (no `.stewardkit.toml`):** Zero-footprint — **never** create `.stewardkit.toml`, `AGENTS.md`, `docs/findings.md`, or `docs/nits/`. Honor repo rules first; infer default branch (`origin/HEAD` -> `main`/`master`; skip non-git); user config `~/.config/stewardkit/config.toml` (`user-config init`); findings/nits in chat (or external if `projectless.state_mode = "external"`); silent if `mode = "excluded"` (`projectless.exclude_paths`).

## Core Defaults

- **Adaptive `orchestration_mode`:** Under `subagents`/`auto`, lead orchestrates & binds each task (any domain) to a matched specialist `SKILL.md` (read first, cite; no stretching/silent fallback; warn if unmatched, pause if `require_specialist_skills = true`); never copy to repos. Under `single-agent`/fallback, switch hats + clean-diff review; never fabricate delegation.
- **Read-only reviewers (no shell):** Pass `git diff --stat` + full `git diff <default_branch>..HEAD` (inline/scratchpad) + needed repo-wide grep/file-list outputs upfront; never ask read-only reviewers to inspect `.git/` or run git/grep commands.
- **Branch-and-sweep:** Work on a feature branch (never `git.default_branch`); deliver (`pull-request`/`direct-merge`) only after a frozen diff-scoped sweep clears with 0 kept findings (ask if no sweep skill); never merge PRs before required CI/status checks pass.
- **Bar vs. nits:** `docs.intent` (Global: request + repo docs) is truth. Findings = only the 7 Bar items (bugs, bad alerts, safety bypasses, wrong docs, doc-reading tests, opt-in `docs.tests` parity, avoidable manual steps); nits -> `docs.nits_dir/<category>.md` (or chat/external).
- **Config & safety:** `.stewardkit.toml` owns policy; gitignored `.stewardkit.local.toml` overrides only those 7 keys. Never force-push, stage `git.blocked_staged_globs`, or alter `bar.protected_files`/safety guards unapproved.

## Bundled Skills

- `steward-init` — Onboarding, profiles, `user-config`, overrides, `doctor`.
- `steward-orchestrate` — Orchestration, Global mode, rules, branching, coherence, hygiene.
- `steward-sweep` — Checkpoint, frozen review, triage, class fixes, re-reviews, delivery, cleanup.
- `steward-intent-bar` — Intent, The Bar, nits, `real_cases_only`, test parity, findings.
