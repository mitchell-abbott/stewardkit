---
name: steward-sweep
description: >-
  Executes the pre-delivery review sweep: sweep-prep, checkpoint, frozen
  read-only code review, security audit, and performance audit, triage, class
  fixes, fresh re-reviews, pre-release security gate, guarded delivery, and
  cleanup.
---

# Workflow Review Sweep

## When to use

Run diff-scoped (`<default_branch>..HEAD`) before delivering **any** branch onto `git.default_branch` (0 kept findings, 0 open owner calls), or as an opt-in **Baseline Sweep** on owner request. Read `.stewardkit.toml` (+ valid user/local overrides) first.
- **Global Mode (no `.stewardkit.toml`):** Infer default branch (`origin/HEAD` -> `main`/`master`), skip git in non-git dirs, keep findings/nits in chat (or external dir if `projectless.state_mode = "external"`) without repo docs, run `stewardkit check-bar` / `check-tests --doc-readers-only`, stay silent if `mode = "excluded"`.

Related: `steward-orchestrate`, `steward-intent-bar`, `steward-init`.

## Procedure

### 1. Pre-Sweep Gate & Checkpoint

Scale ceremony to `[stewardkit].profile`:
- **`light`:** single-pass diff review — skip `docs/findings.md`/`docs/nits/`, fix Bar issues, run tests, deliver per `git.delivery_mode`.
- **`standard`** (default): frozen review, triage, class fixes, fresh re-review, `docs.findings` + nits, `pull-request`, opt-in parity.
- **`strict`:** subagent review, independent triage, fresh re-reviewers, `stewardkit check-tests`, `pull-request`.

Pre-flight:
1. **Checkpoint commit & push** (git specialist if delegating): commit with zero `git.blocked_staged_globs` staged (`!` negations, last match wins; `"!.env.example"` default); push `origin` only if `git remote` lists it (never force-push).
2. Run **`stewardkit sweep-prep [--base <ref>] [--prev-sha <sha>] [--allow-protected] [--grep <pattern> ...] [--no-auto-refs] [--no-skills] [--no-prescreens] [--run-tests [--test-cmd "<cmd>"] [--test-timeout <sec>]] --out <scratchpad>`** as the single-call pre-sweep gate on the clean tree:
   - Runs all pre-sweep checks including folded `check-bar` gates (`disk_space`, `repo_sync`, `tests_parity`, `git_hygiene`, `protected_files`, `no_test_figures_in_docs`, `working_tree`, `branch_target`) and automatic diff-scoped static pre-screens (`secret_scan`, `python_compat`, advisory `perf_prescreen`; also enforced in `check-bar` and `check-delivery`, opt-out via `--no-prescreens` on `sweep-prep`/`check-bar`).
   - Redacts any matched secrets from rendered handoff bundles (including diffs, interaction references, and test output excerpts) and embeds a `## Static Pre-Screens` section for read-only reviewers.
   - Auto-detects `security_audit_required` (`security_triggers`) and `performance_audit_required` (`performance_triggers`) from changed paths and added hunks (plus `perf_prescreen` advisory `WARN` escalation into `performance_audit_required`), honoring `[stewardkit.bar].security_audit` and `[stewardkit.bar].performance_audit`: both default `true` across all profiles, are locked out of `.stewardkit.local.toml`, and are configurable in `~/.config/stewardkit/config.toml` for Global Mode only (never weakening Project Mode). Setting `bar.security_audit = false` skips `security_audit_required` triggers and `security-audit` routing while keeping `secret_scan` active unless `--no-prescreens` is passed; setting `bar.performance_audit = false` skips `perf_prescreen`, `detect_performance_surfaces`, and `performance-audit` routing.
   - Bundles `(a)` frozen non-exempt diff/stat/files, `(b)` interaction-surface references (auto-extracted changed symbols + any explicit `--grep` queries), and `(c)` the `.git/` guardrail banner, plus embedded diff-scoped specialist `SKILL.md` recommendations (`Recommended Specialist Bindings`).
   - Pass `--prev-sha <prior-head>` on Round 2+ re-reviews to include the `## Incremental Fix Diff` alongside the full branch diff.
   - Pass `--run-tests` (opt-in only; uses `[stewardkit.tests].command` or `--test-cmd` with `shell=False`) to execute tests and embed bounded output—otherwise run the project's test suite explicitly before freezing.
   - **Fallback (if `stewardkit` CLI is unavailable):** run tests (`tests.roots`/`tests.ignore_globs`), inspect `bar.protected_files` and `bar.no_test_figures_in_docs` manually, assemble `git diff --stat` + `git diff <default_branch>..HEAD` excluding `bar.exempt_review_files` plus needed repo-wide greps into a scratchpad with the `.git/` guardrail banner, and check security-sensitive surfaces manually.

### 2. Frozen Diff-Scoped Read-Only Review

1. **Freeze tree:** zero edits (including `docs.findings`/`docs.nits_dir`) or commits until review ends.
2. **Scope & diff handoff:** inspect `<default_branch>..HEAD` + affected callers/readers/UI/data/config/docs (`README.md`, `docs.how_it_works`, `docs.tests`) — never whole-repo re-reads or `bar.exempt_review_files`. Pass upfront: **(a)** frozen `git diff --stat` + full `git diff <default_branch>..HEAD`, **(b)** interaction-surface greps/file lists, and **(c)** `"Do not attempt to read .git/; the complete frozen diff is provided below."` (all bundled by `stewardkit sweep-prep --out <scratchpad>`; add any extra coordinator greps/file lists if needed). Never ask shell-less reviewers for `.git/` or git/grep.
3. **Read-only reviewers:** bind each to a matched installed `SKILL.md` loaded on entry & cited (using `sweep-prep`'s `Recommended Specialist Bindings` or `stewardkit skills match --from-diff`; warn if unmatched, pause if `require_specialist_skills = true`); no edits (cite file:line). Single-agent: read-only **Reviewer** pass on committed diff (fresh session for high stakes; never fabricate delegation).
4. **Security Audit (parallel when active):** whenever `bar.security_audit = true` and `sweep-prep` flags `security_audit_required = true` (or, without the CLI, when a diff touches CI/workflows, auth/secrets/permissions, path/file I/O, shell/exec, network/API, crypto, or dependencies/build scripts), include a read-only security audit pass bound to a matched security specialist `SKILL.md` (or dedicated single-agent **Security Audit** pass).
5. **Performance Audit (parallel when active):** whenever `bar.performance_audit = true` and `sweep-prep` flags `performance_audit_required = true` (via `detect_performance_surfaces` across all 27 supported languages + 9 companion UI/engine/runtime formats, or `perf_prescreen` advisory `WARN` escalation; or, without the CLI, when a diff touches performance-sensitive paths or hunks), run a parallel fresh read-only performance audit bound to a matched performance specialist `SKILL.md` (e.g., `agency-performance-benchmarker`, loaded on entry and cited; or a dedicated single-agent **Performance Audit** pass under `single-agent`/fallback). Follow the handoff bundle's auto-generated **Audit Focus Areas** checklist inside `## Performance Audit Trigger` spanning the **8 Performance Audit Domains** (**Web & Core Web Vitals**, **Mobile UI & Runtime**, **Game Engines & Real-Time Graphics**, **Desktop & Cross-Platform IPC**, **AI / LLM & ML / Data Pipelines**, **Database, Cache & Search**, **API, Realtime, Async & Serverless**, and **Systems, Memory, Concurrency & Containers**). Report the exact severity tally `X Critical | X High | X Medium | X Low`. Apply the Bar vs. Nit boundary: genuine complexity, memory, I/O, frame-pacing, or scaling regressions are Bar findings; micro-optimization polish goes to `docs/nits/performance.md` via `stewardkit nits add --category performance`.
6. **Apply The Bar:** report only 7-Bar items (+ real-instance proof if `bar.real_cases_only = true`); out-of-bar notes go under **`Nits (non-blocking)`**.

### 3. Independent Triage

1. Bind a **distinct** triager to a matched `SKILL.md` (same load/cite/unmatched rules), or run a separate single-agent **Triage** pass checking claims against code, tests, and `docs.intent`.
2. Classify: **Keep** (valid in-scope); **Open Follow-Up** (valid out-of-scope — log in `docs.findings` unless `light`/`""`; check in above `hygiene.max_followups_before_checkin > 0`); **Drop** (out-of-bar/false positive — keep **`Dropped`** + reason via `stewardkit findings drop`, never delete).
3. Once unfrozen, update `docs.findings` via **`stewardkit findings record`** / **`stewardkit findings drop`** (skip if `light`/`""`; automatically routes single-file `docs/findings.md`, per-branch `<docs.findings>/<branch-slug>.md`, or Global `chat`/`external`; fallback if CLI is unavailable: Technical Writer edits manually). Log non-blocking nits via **`stewardkit nits add`** (pass **`--no-new-nits`** during a nit-clearing sweep so adding new nits fails closed).

### 4. Fix-by-Class Round

If kept findings exist:
1. **Fix all kept findings in one round** (never piecemeal); check `docs.findings` for repeats and fix the full class across the diff.
2. **Coherence check** (`steward-orchestrate`): settle same-spot conflicts upfront; log under **"Same-spot choices"** in `docs.how_it_works`.
3. **Failing tests first** under `tests.roots` for the class, fix it, run **`stewardkit check-tests --scaffold`** to stub new tests into `docs.tests` (replace placeholders with figure-free behavioral descriptions) and verify with `stewardkit check-tests` if parity enabled.
4. **Never punt re-review findings** — fix same round; commit (push if `origin` exists) before re-review.

### 5. Fresh Re-Review & Exit

- **Zero-change exit:** 0 code/test lines changed (`bar.exempt_review_files` only) never triggers another sweep.
- **Fresh re-reviewers:** launch a **fresh** same-specialty reviewer (including fresh security/performance re-auditors after security/performance fixes, or single-agent passes) with prior report, triage notes, added tests, and a regenerated `stewardkit sweep-prep --prev-sha <prior-head> --out <scratchpad>` bundle (full + incremental diff) — never prior memory.
- **Stop:** repeat until frozen review (including any active security/performance re-audits) reports **0 new kept findings** (pause on repeats, non-convergence, or `hygiene.allow_overnight_loops = false`).

### 6. Delivery & Final Cleanup

Once clean with 0 open owner calls:
1. **Findings & nits** *(skip findings if `light`/`""`)*: stamp completion via **`stewardkit findings complete --summary "<summary>" [--merge-commit <sha>]`** (and archive completed history or archive/delete merged `<branch-slug>.md` via **`stewardkit findings archive [--keep-recent <n> | --delete]`**; fallback if CLI unavailable: update `docs.findings` manually with `docs.timezone`/`docs.clock_format`), log any remaining nits via **`stewardkit nits add`** (passing **`--no-new-nits`** during a nit-clearing sweep), run `stewardkit nits archive` if resolved nits accumulate (optional `sync-nits.yml`), commit (push if `origin` exists).
2. **Delivery preflight (`stewardkit check-delivery`):** Run **`stewardkit check-delivery [--base <ref>] [--skip-ci] [--allow-protected] [--json]`** as the single-call pre-delivery gate verifying clean working tree, feature-branch guard (never on base/default branch or detached `HEAD`), git hygiene, repo sync, tests parity / doc readers, `protected_files`, `no_test_figures_in_docs`, diff-scoped static pre-screens (`secret_scan`, `python_compat`, advisory `perf_prescreen`), disk space, and (under `pull-request`) PR CI/status checks via `gh` (failing on any failing or pending check). *(Fallback if CLI unavailable: verify clean working tree, feature branch, tests/Bar checks, free disk >= `hygiene.min_free_disk_gb`, and green PR CI/status checks via `gh pr view` manually.)*
3. **Deliver** (`git.delivery_mode`; git specialist if delegating):
   - **`pull-request`** (`standard`/`strict` default): verify `git remote` (else ask to add remote or use `direct-merge`), push `<branch>`, open/update PR -> `<default_branch>` via `--body-file <scratchpad>` (no `$(...)`) noting `git.merge_strategy`, delete `wip/<branch>`, and re-verify green PR checks via `stewardkit check-delivery` before merging. **Never merge/bypass before required CI/status checks pass.**
   - **`direct-merge`** (`light`/configured): `git switch <default_branch>` (if `origin`: `git pull --ff-only origin <default_branch>`); **`no-ff`/`ff-only`:** `git merge --<strategy> <branch> && git branch -d <branch>`; **`squash`:** `git merge --squash <branch> && git commit -m "<msg>" && git branch -D <branch>`; if `origin`, `git push origin <default_branch> && git push origin --delete <branch>`.
4. **Cleanup (`stewardkit cleanup`):** Run **`stewardkit cleanup [--scratch <dir>] [--dry-run] [--json]`** to remove allowlisted ephemeral pytest/stewardkit artifacts safely without following symlinks or touching unsafe roots (keep shared caches). *(Fallback if CLI unavailable: manually remove scratchpads, temp DBs, `--basetemp`, and `pytest-of-*` without following symlinks and verify free disk >= `hygiene.min_free_disk_gb` when `> 0`.)*

### 7. Baseline Sweep & Pre-Release Security Audit Gate

- **Baseline Sweep (opt-in repo/subsystem audit):** Dedicated branch (`chore/baseline-sweep`); warn on higher token/time cost; generate deterministic subsystem chunks and dispatch bundles via **`stewardkit sweep-prep --baseline [--max-bytes <N>] [--no-skills] [--run-tests] --out <handoff_file>`** (excluding `bar.exempt_review_files` and `tests.ignore_globs`, flagging git `120000` symlinks plus security and performance surfaces when enabled by `bar.security_audit` / `bar.performance_audit`, and pairing each chunk with matched specialist `SKILL.md` bindings; fallback if CLI unavailable: partition tracked non-exempt files manually by subsystem with upfront file lists and greps) and pass each chunk's assigned files to read-only matched specialists (no `.git/`/shell); apply 7-item Bar + `docs.intent` + distinct triage; owner picks immediate class fixes (Steps 4–6, fresh diff-scoped re-review + guarded delivery) vs. `Open Follow-Up`/Issues (defer-only exits via Step 5); nits -> `<nits_dir>/<category>.md` (non-`light`). Resume diff-scoped sweeps afterward.
- **Audit Scope Distinction & Pre-Release Security Audit Gate:** **Performance Auditing** is per-PR diff-scoped in `steward-sweep` and on-demand in Baseline Sweeps (`sweep-prep --baseline`), re-auditing fixes cleanly to **0 kept performance findings** before delivery. **Security Auditing** additionally remains the mandatory **pre-release gate**: before cutting any release, run a fresh independent security audit across the release diff/surfaces, fix findings, and re-audit with a fresh security auditor until clean with **all 0s** (`0 Critical | 0 High | 0 Medium | 0 Low`) after the last fix.

## Pitfalls

- **Freeze/handoff/scope:** never edit during review; pass `(a)`/`(b)`/`(c)` via `stewardkit sweep-prep` (with `--grep` if extra queries are needed, or inline fallback) upfront (never ask shell-less subagents for `.git/` or git/grep); keep normal sweeps diff-scoped.
- **Security & performance audits:** never skip security or performance audits when enabled and triggered (`bar.security_audit` / `bar.performance_audit` default `true`, locked out of `.stewardkit.local.toml`); keep micro-optimization polish in `docs/nits/performance.md` rather than Bar findings; remember `secret_scan` stays active even when `bar.security_audit = false`; and never cut a release without a fresh post-fix independent security audit returning all 0s (`0 Critical | 0 High | 0 Medium | 0 Low`).
- **Binding/triage/fixes:** load & cite matched `SKILL.md`, separate reviewer/triager, fix by class in one round, fix re-review findings immediately; 0-code/test rounds exit; use fresh re-reviewers.
- **Delivery/hygiene:** never merge PRs before required CI passes; `squash` needs `git commit` + `git branch -D`; check `git remote` first; never direct-push under `pull-request`, force-push, stage blocked files, or skip temp cleanup.

## Verification

1. Final frozen review (matched `SKILL.md`; `(a)`/`(b)`/`(c)` upfront, zero `.git/`/git/grep asks, plus security and performance audits whenever enabled and triggered, re-audited fresh after fixes) reports **0 new kept findings** and 0 open owner calls.
2. `stewardkit sweep-prep` (covering `disk_space`, `repo_sync`, `tests_parity`, `git_hygiene`, folded `check-bar` `protected_files` & `no_test_figures_in_docs`, `working_tree`, `branch_target`, diff-scoped static pre-screens `secret_scan`/`python_compat`/`perf_prescreen`, plus optional `--run-tests`) and tests (`tests.roots`) pass.
3. Before cutting any release, a fresh independent security audit returns **all 0s** (`0 Critical | 0 High | 0 Medium | 0 Low`) after the last fix.
4. `stewardkit check-delivery` passes (`docs.findings` updated unless `light`/`""`, nits in `<nits_dir>/[archive/]<category>.md`, delivery matches `git.delivery_mode`/`git.merge_strategy` with required CI passing), and `stewardkit cleanup` removes ephemeral temps with free disk >= `hygiene.min_free_disk_gb` (`> 0`).
