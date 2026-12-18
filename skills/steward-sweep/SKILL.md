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

Related: `steward-orchestrate`, `steward-intent-bar`, `steward-init`, `steward-simplify`.

## Procedure

### 1. Pre-Sweep Gate & Checkpoint

Scale ceremony to `[stewardkit].profile`:
- **`light`:** single-pass diff review — skip `docs/findings.md`/`docs/nits/`, fix Bar issues, run tests, deliver per `git.delivery_mode`.
- **`standard`** (default): frozen review, triage, class fixes, fresh re-review, `docs.findings` + nits, `pull-request`, opt-in parity.
- **`strict`:** subagent review (or phased single-agent passes if `orchestration_mode = single-agent`), independent triage, fresh re-reviewers, `stewardkit check-tests`, `pull-request`.

Pre-flight:
1. **Checkpoint commit** (delegate to git specialist when subagents are active; run inline under single-agent/fallback — never run inline under subagents without a stated rare exception): commit on the feature branch with zero `git.blocked_staged_globs` staged (ordered `!` negations, `"!.env.example"` default), honoring `git.push_policy` (`"on-delivery"` default commits locally during sweeps and pushes once at Step 6 delivery; `"every-commit"` pushes `origin` on each checkpoint/fix commit when `git remote` lists it; never force-push).
2. Run **`stewardkit sweep-prep --out <scratchpad>`** on the clean tree (see `stewardkit sweep-prep --help` and `docs/configuration.md` for optional flags like `--base`, `--prev-sha`, `--pre-commit`, `--simplify`, `--scope`, `--allow-protected`, `--grep`, `--run-tests`, `--no-prescreens`, `--json`):
   - Runs all pre-sweep checks (folded `check-bar` gates incl. `protected_files`, `doc_readers`, `no_test_figures_in_docs`, `specialist_generated_at`, `repo_specialists_fresh`, and `intent_propagation` + diff-scoped static pre-screens `secret_scan`, `python_compat`, advisory `perf_prescreen`, and advisory `dedup_prescreen` — `WARN`-only, non-blocking, never expanding the 7-item Bar; route to `docs/nits/refactor.md` or an opt-in `steward-simplify` pass), redacts matched secrets across rendered bundles, and embeds `## Static Pre-Screens`.
   - Auto-detects `security_audit_required` and `performance_audit_required` (including `perf_prescreen` advisory `WARN` escalation), honoring `[stewardkit.bar].security_audit` and `[stewardkit.bar].performance_audit` (both default `true`, locked out of `.stewardkit.local.toml`, Global-only in user config; `bar.security_audit = false` still keeps `secret_scan` active unless `--no-prescreens` is passed).
   - Bundles `(a)` frozen non-exempt diff/stat/files, `(b)` interaction-surface references, `(c)` the `.git/` guardrail banner, plus **`## Live Repo-Context Packet`**, **`## Per-Task Focus Overlay`**, 4-tier **`## Recommended Specialist Bindings`** (with `Source` column: `repo [tailored]`, `installed`, `cache [tailored]`, `tailor_required`), and **`## Tailored Specialist Actions`**.
   - **Pre-freeze `tailor_required_domains` handling** (before freezing/running reviews when delegating):
     - **`storage = "cache"` + `tailor_missing = "auto"`:** run `stewardkit skills tailor-brief` → Specialist Author → **`stewardkit skills validate --domain <domain> -- <path>`** (all 5 gates must pass) → write to external cache (zero repo footprint, keeping the tree clean) and bind `[tailored]` reviewers.
     - **`storage = "repo"`:** NEVER silently mutate `.stewardkit/specialists/` during a frozen read-only sweep — refresh missing or stale team specialists intentionally via PR commits before freezing (run deterministic **`stewardkit skills sync-metadata`** for metadata-only fingerprint/version refreshes, preserving `generated_at` and Markdown bodies verbatim).
     - **`tailor_missing = "prompt"` or fail-closed `invalid_repo_skill`:** pause for owner approval/review before tailoring or binding when delegating (never fall back silently on `invalid_repo_skill`).
   - Pass `--prev-sha <prior-head>` on Round 2+ re-reviews for `## Incremental Fix Diff`; run the test suite explicitly unless opting into `--run-tests`.
   - **Fallback (if CLI unavailable):** run tests, check `bar.protected_files` and `bar.no_test_figures_in_docs`, assemble non-exempt `git diff --stat` + full diff plus needed greps into a scratchpad with the `.git/` guardrail banner, and inspect security/performance surfaces manually.

### 2. Frozen Diff-Scoped Read-Only Review

1. **Freeze tree:** zero edits (including `docs.findings`/`docs.nits_dir`) or commits until review ends.
2. **Scope & diff handoff:** inspect `<default_branch>..HEAD` + affected callers/readers/UI/data/config/docs (`README.md`, `docs.how_it_works`, `docs.tests`) — never whole-repo re-reads or `bar.exempt_review_files`. Pass `(a)` frozen diff/stat, `(b)` interaction-surface greps/file lists, and `(c)` `"Do not attempt to read .git/; the complete frozen diff is provided below."` upfront (bundled by `stewardkit sweep-prep --out <scratchpad>`). Never ask shell-less reviewers for `.git/` or git/grep.
3. **Read-only reviewers:** When delegating, bind each reviewer to a matched installed (`Loaded skill: <name> (<path>)`) or `skills validate`-verified tailored (`Loaded skill: <name> (<path>) [tailored]`) `SKILL.md` from `sweep-prep`'s 4-tier `## Recommended Specialist Bindings` (or `stewardkit skills match --from-diff`), passing `## Live Repo-Context Packet` and `## Per-Task Focus Overlay` upfront (pausing on `invalid_repo_skill`, `tailor_missing = "prompt"`, or unmatched under `tailor_missing = "off"` + `require_specialist_skills = true`); no edits (cite file:line). Under `single-agent`/fallback: run an isolated read-only **Reviewer** pass on the committed diff (no `require_specialist_skills` pause; never fabricate delegation).
4. **Security Audit (parallel when active):** whenever `bar.security_audit = true` and `sweep-prep` flags `security_audit_required = true` (or without CLI on security-sensitive diffs), run a read-only security audit pass bound to a matched installed or validated `[tailored]` security specialist `SKILL.md` (or dedicated single-agent **Security Audit** pass).
5. **Performance Audit (parallel when active):** whenever `bar.performance_audit = true` and `sweep-prep` flags `performance_audit_required = true` (or without CLI on performance-sensitive diffs), run a parallel fresh read-only performance audit bound to a matched installed or validated `[tailored]` performance specialist `SKILL.md` (loaded on entry and cited; or dedicated single-agent **Performance Audit** pass). Follow the bundle's **Audit Focus Areas** checklist inside `## Performance Audit Trigger` across the **8 Performance Audit Domains**, report the exact severity tally `X Critical | X High | X Medium | X Low`, triage genuine complexity/memory/I/O/frame-pacing/scaling regressions as Bar findings, and log micro-optimization polish to `docs/nits/performance.md` via `stewardkit nits add --category performance`.
6. **Apply The Bar:** report only 7-Bar items (+ real-instance proof if `bar.real_cases_only = true`); out-of-bar notes go under **`Nits (non-blocking)`**.

### 3. Independent Triage

*(Skipped in `light` profile.)*
1. When delegating, bind a **distinct** `triage` specialist to a matched `SKILL.md` (same load/cite/unmatched rules); under `single-agent`/fallback, run a separate **Triage** hat checking every claim against code, tests, and `docs.intent`.
2. Classify: **Keep** (valid in-scope); **Open Follow-Up** (valid out-of-scope — log in `docs.findings` unless `light`/`""`; verify open/follow-up counts deterministically via **`stewardkit findings list`** and check in above `hygiene.max_followups_before_checkin > 0`); **Drop** (out-of-bar/false positive — keep **`Dropped`** + reason via `stewardkit findings drop`, never delete).
3. Once unfrozen, update `docs.findings` via **`stewardkit findings record`** / **`stewardkit findings drop`** (skip if `light`/`""`; delegate to Technical Writer if CLI unavailable) and log non-blocking nits via **`stewardkit nits add`** (pass `--no-new-nits` during a nit-clearing sweep).

### 4. Fix-by-Class Round

If kept findings exist:
1. **Fix all kept findings in one round** (never piecemeal); check `docs.findings` for repeats and fix the full class across the diff.
2. **Coherence check** (`steward-orchestrate`): settle same-spot conflicts upfront; log under **"Same-spot choices"** in `docs.how_it_works`.
3. **Failing tests first** under `tests.roots` for the class, fix it, run **`stewardkit check-tests --scaffold`** to stub new tests into `docs.tests` (figure-free descriptions), and verify with `stewardkit check-tests` if parity is enabled.
4. **Pre-Commit Fix-Verification Triage (Round 2+):** Before committing Round 2+ fixes (when `profile != light`), run **`stewardkit sweep-prep --pre-commit --out <scratchpad>`** first to deterministically bundle the secret-redacted uncommitted diff, folded Bar/pre-screens, auto-extracted prior findings regression checklist (`## Prior Findings Regression Checklist`), interaction refs, `.git/` guardrail banner, and `triage` specialist binding *(fallback if CLI unavailable: inspect `git diff` + `docs.findings` manually)*. Then run a read-only Fix-Verification Triage pass (distinct matched installed or validated `[tailored]` `triage` specialist, or separate Triage hat under `single-agent`) against that bundle, checking the fix across all sibling callers/detectors and verifying prior rounds' fixed findings in `docs.findings` to ensure nothing resurfaced, confirming full-class resolution and zero regressions before triggering another full sweep.
5. **Never punt re-review findings** — fix same round; commit (and push to `origin` only when `git.push_policy = "every-commit"` and `git remote` lists it; default `"on-delivery"` pushes once at Step 6; delegate to git specialist when subagents are active, inline under single-agent/fallback) before re-review.

### 5. Fresh Re-Review & Exit

- **Zero-change exit:** 0 code/test lines changed (`bar.exempt_review_files` only) never triggers another sweep.
- **Fresh re-reviewers:** launch a **fresh** same-specialty reviewer (including fresh security/performance re-auditors after security/performance fixes, or dedicated single-agent passes) with prior report, triage notes, added tests, and a regenerated `stewardkit sweep-prep --prev-sha <prior-head> --out <scratchpad>` bundle — never prior memory.
- **No un-swept pushes:** NEVER push any post-sweep code/test edit without a fresh re-sweep.
- **Stop:** repeat until frozen review (including active security/performance re-audits) reports **0 new kept findings** (pause on repeats, non-convergence, or `hygiene.allow_overnight_loops = false`).

### 6. Delivery & Final Cleanup

Once clean with 0 open owner calls:
1. **Findings & nits** *(skip findings if `light`/`""`)*: stamp completion via **`stewardkit findings complete --summary "<summary>"`** (and `stewardkit findings archive` as needed; delegate to Technical Writer if CLI unavailable), log remaining nits via **`stewardkit nits add`** (`--no-new-nits` during nit sweeps), run `stewardkit nits archive` if resolved nits accumulate, then commit completion stamp and push `<branch>` to `origin` when `git remote` lists it (covering both `"on-delivery"` and `"every-commit"`; delegate to git specialist when subagents are active, inline under single-agent/fallback).
2. **Delivery preflight:** Run **`stewardkit check-delivery`** (see `--help` / `docs/configuration.md` for `--base`, `--skip-ci`, `--allow-protected`, `--json`) to verify clean tree, feature branch, git hygiene, sync, parity/doc-readers, folded `check-bar` gates (incl. `repo_specialists_fresh` and `intent_propagation`), static pre-screens, disk space, and green PR CI checks. *(Fallback if CLI unavailable: verify clean tree, feature branch, tests/Bar, disk, and `gh pr view` manually.)*
3. **Deliver** (`git.delivery_mode`; delegate to git specialist when subagents are active; run inline under single-agent/fallback — never run inline under subagents without a stated rare exception):
   - **`pull-request`** (`standard`/`strict` default): verify `git remote`, ensure `<branch>` is pushed to `origin` (covers both `"on-delivery"` and `"every-commit"`), open/update PR -> `<default_branch>` via `--body-file <scratchpad>` (no `$(...)`) noting `git.merge_strategy`, delete `wip/<branch>`, and re-verify green PR checks via `stewardkit check-delivery` before merging. **Never merge/bypass before required CI/status checks pass.**
   - **`direct-merge`** (`light`/configured): `git switch <default_branch>` (if `origin`: `git pull --ff-only origin <default_branch>`); **`no-ff`/`ff-only`:** `git merge --<strategy> <branch> && git branch -d <branch>`; **`squash`:** `git merge --squash <branch> && git commit -m "<msg>" && git branch -D <branch>`; if `origin`, `git push origin <default_branch> && git push origin --delete <branch>`.
4. **Cleanup:** Run **`stewardkit cleanup`** (optional `--scratch <dir>`, `--dry-run`, `--json`) to remove allowlisted ephemeral artifacts safely without following symlinks. *(Fallback if CLI unavailable: manually remove temp scratchpads/`--basetemp`/`pytest-of-*` without following symlinks and verify free disk.)*

### 7. Baseline Sweep & Pre-Release Security Audit Gate

- **Baseline Sweep (opt-in repo/subsystem audit):** Dedicated branch (`chore/baseline-sweep`); warn on higher token/time cost; generate deterministic subsystem chunks via **`stewardkit sweep-prep --baseline --out <handoff_file>`** (see `--help` / `docs/configuration.md` for `--max-bytes`, `--run-tests`, `--no-skills`; fallback: partition tracked non-exempt files manually). Dispatch each chunk to read-only matched specialists when delegating (no `.git/`/shell), or run sequential chunk-by-chunk read-only passes under `single-agent`/fallback without fabricating delegation. Apply 7-item Bar + `docs.intent` + independent triage; owner picks immediate class fixes (Steps 4–6, fresh diff-scoped re-review + guarded delivery) vs. `Open Follow-Up`/Issues (defer-only exits via Step 5); nits -> `<nits_dir>/<category>.md` (non-`light`). Resume diff-scoped sweeps afterward.
- **Audit Scope Distinction & Pre-Release Security Audit Gate:** **Performance Auditing** is per-PR diff-scoped in `steward-sweep` and on-demand in Baseline Sweeps (`sweep-prep --baseline`), re-auditing fixes cleanly to **0 kept performance findings** before delivery. **Security Auditing** additionally remains the mandatory **pre-release gate**: before cutting any release, run a fresh independent security audit across the release diff/surfaces, fix findings, and re-audit with a fresh security auditor until clean with **all 0s** (`0 Critical | 0 High | 0 Medium | 0 Low`) after the last fix.

## Pitfalls

- **Freeze/handoff/scope:** never edit during review; pass `(a)`/`(b)`/`(c)` via `stewardkit sweep-prep` upfront (never ask shell-less subagents for `.git/` or git/grep); keep normal sweeps diff-scoped; never push post-sweep code/test edits without a fresh re-sweep.
- **Security & performance audits:** never skip security or performance audits when enabled and triggered (`bar.security_audit` / `bar.performance_audit` default `true`, locked out of `.stewardkit.local.toml`); keep micro-optimization polish in `docs/nits/performance.md` rather than Bar findings; remember `secret_scan` stays active even when `bar.security_audit = false`; and never cut a release without a fresh post-fix independent security audit returning all 0s (`0 Critical | 0 High | 0 Medium | 0 Low`).
- **Binding/triage/fixes:** load & cite matched installed (`Loaded skill: <name> (<path>)`) or `skills validate`-verified tailored (`[tailored]`) `SKILL.md` when delegating (never mutate `storage = "repo"` specialists during a frozen sweep; pause on `invalid_repo_skill` or `tailor_missing = "prompt"`; or run dedicated single-agent passes without fabricating delegation), separate reviewer/triager (including Round 2+ pre-commit Fix-Verification Triage), fix by class in one round, fix re-review findings immediately; 0-code/test rounds exit; use fresh re-reviewers.
- **Delivery/hygiene:** delegate git/PR commands when subagents are active; honor `git.push_policy` (commit locally during sweeps under default `"on-delivery"`, pushing once at Step 6; push each checkpoint/fix commit only under `"every-commit"`); never merge PRs before required CI passes; `squash` needs `git commit` + `git branch -D`; check `git remote` first; never direct-push under `pull-request`, force-push, stage blocked files, or skip temp cleanup.

## Verification

1. Final frozen review (matched installed or `skills validate`-verified `[tailored]` `SKILL.md` loaded & cited when delegating, or dedicated single-agent passes without fabricating delegation; `(a)`/`(b)`/`(c)` + context/overlay upfront, zero `.git/`/git/grep asks, zero frozen-sweep edits to `.stewardkit/specialists/`, plus security and performance audits whenever enabled and triggered, re-audited fresh after fixes) reports **0 new kept findings** and 0 open owner calls.
2. `stewardkit sweep-prep` (folded Bar gates + static pre-screens + optional `--run-tests`) and tests (`tests.roots`) pass; any Round 2+ fixes cleared pre-commit Fix-Verification Triage.
3. Before cutting any release, a fresh independent security audit returns **all 0s** (`0 Critical | 0 High | 0 Medium | 0 Low`) after the last fix.
4. `stewardkit check-delivery` passes (`docs.findings` updated unless `light`/`""`, nits in `<nits_dir>/[archive/]<category>.md`, delivery matches `git.push_policy`/`git.delivery_mode`/`git.merge_strategy` with required CI passing), and `stewardkit cleanup` removes ephemeral temps with free disk >= `hygiene.min_free_disk_gb` (`> 0`).
