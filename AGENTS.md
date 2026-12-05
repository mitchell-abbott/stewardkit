# StewardKit (`stewardkit`)

This repository dogfoods `stewardkit` itself: Python `>=3.11` stdlib-only on macOS/Linux (`tzdata` on Windows) and a dual-native Antigravity (`plugin.json`) + Claude Code (`.claude-plugin/plugin.json`) plugin root.

<!-- stewardkit:start -->
## Workflow Contract (`stewardkit`)

Read `.stewardkit.toml` (`profile`, `git`, `hygiene`, `bar`, `docs`, `tests`) first; honor gitignored `.stewardkit.local.toml` overrides (never shared rules). Light profile streamlines review/findings/nits ceremony. Keep unmanaged rules in one canonical file (e.g., `AGENTS.md`); point secondary harness files to it.

### Specialists Do the Work
- Per `orchestration_mode`: bind every delegated task/subagent (any domain) to a matching user-installed specialist `SKILL.md`; subagents must read that `SKILL.md` first and cite the loaded skill; never invent generic skill-less subagents when a match exists (lead orchestrates; state rare exceptions), or switch hats per phase with an isolated clean-diff review pass.
- `skills_mode`: global only (never copy into repos). If no installed specialist matches a task's domain, warn the owner (pause for approval when `require_specialist_skills = true`; suggest `recommended_specialist_catalog` if set).

### Branches & Clean Sweep Gate
- Code on a feature branch, never `git.default_branch`; after a clean sweep (ask owner if no sweep skill), deliver per `git.delivery_mode`/`git.merge_strategy`. Never merge a PR before all required CI/status checks pass.
- Reviews cover only the branch diff and interaction surface (callers, readers, UI, data, docs), never whole-repo re-reads.

### Intent First, The Bar & Real Cases
- `docs.intent` is truth (`steward-init` onboards). Gaps are findings; propagate owner decisions (`docs.intent`, `docs.how_it_works`, README) same turn. Timestamps: `docs.timezone` (`local`/UTC) + `docs.clock_format`.
- **Only findings:** bugs; noisy/wrong alerts; safety bypasses; wrong docs; doc-reading tests (`tests.check_doc_readers`); `docs.tests` parity gaps (if `bar.require_tests_doc_parity = true`); avoidable manual steps.
- Non-findings (wording, style, coverage edges, refactors): if `docs.nits_dir` set, log in `<nits_dir>/<category>.md` (sweep-exempt; owner's schedule).
- If `bar.real_cases_only = true`, handle domain edge cases only with a verified real instance (entity, dates, source) cited in `docs.tests` (or test docstring/comment if `bar.require_tests_doc_parity = false`); drop hypotheticals, never safety/intent guards.

### Fix by Class, Fresh Re-Reviewers & Coherence
- Reviewers/repeat checkers are read-only (no shell); never edit while one runs. Pass `git diff --stat` + full `git diff <default_branch>..HEAD` (inline or scratchpad) and needed repo-wide grep/file-list outputs upfront; never ask them to inspect `.git/` or run git commands.
- Enumerate each failure class as failing tests under `tests.roots` (`tests.ignore_globs`); fix the whole class in one round.
- Re-reviews use a fresh same-specialty reviewer with prior report and tests; fix re-review findings in the same round.
- On same-spot conflicts, run a coherence check, pass both test sets, and log under "Same-spot choices" in `docs.how_it_works`.

### Tests, Parity & Findings Hygiene
- When `bar.require_tests_doc_parity = true`, map `docs.tests` 1:1 by category and `### <file>` (`stewardkit check-tests`).
- When `bar.no_test_figures_in_docs = true`, keep test figures only in unit tests, never `.md`; never hand-validate figures.
- `docs.findings` tracks status, findings, follow-ups; `bar.exempt_review_files` never flagged; dropped stay `Dropped` + reason. Zero-code/test rounds never re-trigger sweeps.

### Anti-Loop, Owner Lock & Hygiene
- Follow `hygiene.allow_overnight_loops` (`false` = stop at clean checkpoint). Pause on non-convergence or > `hygiene.max_followups_before_checkin` new follow-ups (`> 0`).
- Owner lock: never narrow rules, edit `bar.protected_files` unapproved, or weaken safety guards.
- If `hygiene.min_free_disk_gb > 0`, check free disk at `hygiene.disk_check_path` (default: repo root) before sweeps/fixes; use scratchpad `--basetemp` and clean temps. Never force-push or stage `git.blocked_staged_globs`.
<!-- stewardkit:end -->
