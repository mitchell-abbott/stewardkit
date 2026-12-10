---
name: steward-sweep
description: >-
  Executes the pre-delivery review sweep: checkpoint, frozen read-only review,
  independent triage, class fixes, fresh re-reviews, guarded PR/direct-merge
  delivery, and cleanup. Use before delivering any branch.
---

# Workflow Review Sweep

## When to use

Run diff-scoped (`<default_branch>..HEAD`) before delivering **any** branch onto `git.default_branch` (0 kept findings, 0 open owner calls), or as an opt-in **Baseline Sweep** anytime on owner request (e.g., after onboarding an existing repo, before a release, or periodically). Read `.stewardkit.toml` (+ valid user/local overrides) first.
- **Global Mode (no `.stewardkit.toml`):** Infer default branch (`origin/HEAD` -> `main`/`master`), skip git steps in non-git folders, keep findings/nits in chat (or external dir if `projectless.state_mode = "external"`) without creating repo docs, run `stewardkit check-tests --doc-readers-only`, and stay silent when `mode = "excluded"`.

Related: `steward-orchestrate`, `steward-intent-bar`, `steward-init`.

## Procedure

### 1. Pre-Sweep Gate & Checkpoint

Scale ceremony to `[stewardkit].profile`:
- **`light`:** single-pass diff review — skip `docs/findings.md`/`docs/nits/`, fix Bar issues, run tests, deliver per `git.delivery_mode`.
- **`standard`** (default): frozen review, triage, class fixes, fresh re-review, `docs.findings` + nits, `pull-request`, opt-in parity.
- **`strict`:** subagent review, independent triage, fresh re-reviewers, `stewardkit check-tests`, `pull-request`.

Pre-flight:
1. Check free disk (`hygiene.disk_check_path` vs. `hygiene.min_free_disk_gb > 0`).
2. Run `stewardkit sync --check` (Project Mode), tests (`tests.roots`/`tests.ignore_globs`), and `stewardkit check-tests` if `bar.require_tests_doc_parity = true`.
3. **Checkpoint commit & push** (git specialist if delegating): commit with zero `git.blocked_staged_globs` staged (ordered `!` negations, last match wins; `"!.env.example"` default); push `origin` only if `git remote` lists it (never force-push).

### 2. Frozen Diff-Scoped Read-Only Review

1. **Freeze tree:** zero edits (including `docs.findings`/`docs.nits_dir`) or commits until review ends.
2. **Scope & diff handoff:** inspect `<default_branch>..HEAD` + affected callers/readers/UI/data/config/docs (`README.md`, `docs.how_it_works`, `docs.tests`) — never whole-repo re-reads or `bar.exempt_review_files`. Every read-only reviewer brief **MUST** pass upfront: **(a)** frozen `git diff --stat` + full `git diff <default_branch>..HEAD` (inline/scratchpad), **(b)** needed greps/file lists, and **(c)** `"Do not attempt to read .git/; the complete frozen diff is provided below."` Never ask shell-less reviewers to inspect `.git/` or run git/grep.
3. **Read-only reviewers:** bind each to a matched installed `SKILL.md` loaded on entry & cited (`steward-orchestrate`; warn if unmatched, pause if `require_specialist_skills = true`); no edits (cite file:line). Single-agent: read-only **Reviewer** pass on committed diff (fresh session for high stakes; never fabricate delegation).
4. **Apply The Bar:** report only items clearing the 7 Bar rules (plus real-instance proof if `bar.real_cases_only = true`); out-of-bar notes go under **`Nits (non-blocking)`**.

### 3. Independent Triage

After review:
1. Bind a **distinct** triager to a matched `SKILL.md` loaded on entry & cited (warn if unmatched, pause if `require_specialist_skills = true`), or run a separate single-agent **Triage** pass verifying claims against code, tests, and `docs.intent`.
2. Classify: **Keep** (valid in-scope); **Open Follow-Up** (valid out-of-scope — log in `docs.findings` unless `light`; check in above `hygiene.max_followups_before_checkin > 0`); **Drop** (out-of-bar/false positive — keep **`Dropped`** + reason in `docs.findings`, never delete).
3. Update `docs.findings` (Technical Writer; skip on `light` or `docs.findings = ""`; if dir, write `<docs.findings>/<branch-slug>.md`) once unfrozen.

### 4. Fix-by-Class Round

If kept findings exist:
1. **Fix all kept findings in one round** (never one-by-one); check `docs.findings` for repeats and fix the full class across the diff.
2. **Coherence check** (`steward-orchestrate`): settle same-spot conflicts upfront; log under **"Same-spot choices"** in `docs.how_it_works`.
3. **Failing tests first** under `tests.roots` for the class, fix it, update `docs.tests` + run `stewardkit check-tests` if parity enabled.
4. **Never punt re-review findings** — fix same round; commit (push if `origin` exists) before re-review.

### 5. Fresh Re-Review & Exit

- **Zero-change exit:** 0 code/test lines changed (`bar.exempt_review_files` only) never triggers another sweep.
- **Fresh re-reviewers:** launch a **fresh** same-specialty reviewer (or single-agent pass) with prior report, triage notes, added tests, and new diff — never prior memory.
- **Stop:** repeat until frozen review reports **0 new kept findings** (pause on repeats, non-convergence, or `hygiene.allow_overnight_loops = false`).

### 6. Delivery & Final Cleanup

Once clean with 0 open owner calls:
1. **Findings & nits** *(skip findings if `light`/`""`)*: update `docs.findings` (`docs.timezone`/`docs.clock_format`; if dir, write `<docs.findings>/<branch-slug>.md` and delete/archive once merged), log nits in `<nits_dir>/<category>.md`, run `stewardkit nits archive` if resolved nits accumulate (optional `sync-nits.yml` syncs merged PRs), commit (push if `origin` exists).
2. **Deliver** (`git.delivery_mode`; git specialist if delegating):
   - **`pull-request`** (`standard`/`strict` default): verify `git remote` (else ask to add remote or use `direct-merge`), push `<branch>`, open/update PR -> `<default_branch>` via `--body-file <scratchpad>` (no `$(...)`) noting `git.merge_strategy`, delete `wip/<branch>`. **Never merge or bypass before required CI/status checks pass.**
   - **`direct-merge`** (`light` default or configured):
     - `git switch <default_branch>` (if `origin` in `git remote`: `git pull --ff-only origin <default_branch>`).
     - **`no-ff` / `ff-only`:** `git merge --<strategy> <branch> && git branch -d <branch>`
     - **`squash`:** `git merge --squash <branch> && git commit -m "<msg>" && git branch -D <branch>` (`-d` fails after squash)
     - **If `origin` exists:** `git push origin <default_branch> && git push origin --delete <branch>`.
3. **Cleanup:** delete scratchpads, temp DBs, `--basetemp`, `pytest-of-*` (keep shared caches); check free disk >= `hygiene.min_free_disk_gb` (`> 0`).

### 7. Baseline Sweep (On-Demand Opt-In)

On-demand repo-wide or subsystem audit (runnable anytime — e.g., after onboarding an existing repo, before a release, after major refactors, or periodically) to surface Bar issues untouched by diff-scoped sweeps:
1. **Separate branch & cost warning:** use a dedicated branch (e.g., `chore/baseline-sweep`, separate from onboarding or feature work); warn it costs much more tokens/time than diff-scoped sweeps.
2. **Subsystem chunking & handoff:** split medium/large repos by subsystem; pass explicit file lists + greps upfront to read-only matched specialists (never `.git/` or shell).
3. **Bar triage & fix vs. defer:** apply the 7-item Bar + `docs.intent` + distinct triage; let the owner pick immediate class fixes (failing tests first, focused PRs) vs. `Open Follow-Up` (if `docs.findings` enabled & non-`light`) / GitHub Issues; log nits in `<nits_dir>/<category>.md` (if `docs.nits_dir` enabled & non-`light`).
4. **Re-review, delivery, & return:** route immediate code/test fixes through Steps 4–6 (fresh diff-scoped re-review until 0 kept findings + guarded delivery per `git.delivery_mode`, never merging PRs before required CI/status checks pass); defer-only 0-code/test runs exit via Step 5's zero-change rule. Resume diff-scoped sweeps on future branches.

## Pitfalls

- **Freeze/handoff/scope violations:** never edit during review; pass `(a)`/`(b)`/`(c)` upfront (never ask shell-less subagents for `.git/` or git/grep); keep normal sweeps diff-scoped.
- **Skill-less reviewers/triagers, self-triage, piecemeal/punted fixes:** bind to matched installed `SKILL.md` loaded on entry, separate reviewer/triager, fix by class in one round, fix re-review findings immediately.
- **Exempt-only re-reviews / stale memory:** 0-code/test rounds exit; re-reviews use fresh reviewers + written context.
- **Early PR merge, `squash`, or unguarded `origin`:** never merge PRs before required CI/status checks pass; `squash` needs `git commit` + `git branch -D`; check `git remote` first.
- **Wrong delivery mode or skipped cleanup:** never direct-push under `pull-request`, force-push, or stage blocked files; always clean temps.

## Verification

1. Final frozen review (matched `SKILL.md` loaded on entry; `(a)`/`(b)`/`(c)` handed off upfront, zero `.git/` or git/grep asks) reports **0 new kept findings** and 0 open owner calls.
2. `stewardkit sync --check` (Project Mode), tests under `tests.roots`, and `stewardkit check-tests` (if parity enabled) pass.
3. `docs.findings` updated/committed (unless `light` or `""`; delete/archive `<branch-slug>.md` once merged); nits in `<nits_dir>/[archive/]<category>.md`.
4. Delivery matches `git.delivery_mode`/`git.merge_strategy` with `git remote` guards, zero force-pushes, and all required CI/status checks passing before PR merge.
5. Temps (`--basetemp`, `pytest-of-*`, scratchpad files) deleted; free disk >= `hygiene.min_free_disk_gb` (`> 0`).
