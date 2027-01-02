---
name: maldrek-sweep
description: >-
  Executes the pre-delivery review sweep: sweep-prep, checkpoint, frozen
  read-only code review, security, performance, and automatic simplification
  passes, triage, class fixes, fresh re-reviews, pre-release security gate,
  guarded delivery, and cleanup.
---

# Workflow Review Sweep

## When to use

Run diff-scoped (`<default_branch>..HEAD`) before delivering **any** branch onto `git.default_branch` (0 kept findings, 0 open owner calls), or as an opt-in **Baseline Sweep** on owner request. Read `.maldrek.toml` (+ valid user/local overrides) first.
- **Global Mode (no `.maldrek.toml`):** Infer default branch (`origin/HEAD` -> `main`/`master`), skip git in non-git dirs, keep findings/nits in chat (or external if `projectless.state_mode = "external"`) without repo docs, run `maldrek check-bar` / `check-tests --doc-readers-only`, silent if `mode = "excluded"`.

Related: `maldrek-orchestrate`, `maldrek-intent-bar`, `maldrek-init`, `maldrek-simplify`, `maldrek-audit`.
References: [CLI flags, receipt strictness, & workflow state machine](references/cli-flags-and-state-machine.md) | [Audit pass rubrics, Baseline Sweep, & Pre-Release Security Gate](references/pre-release-and-audit-passes.md).

## Procedure

### 1. Pre-Sweep Gate & Checkpoint

Scale ceremony to `[maldrek].profile`:
- **`light`:** single-pass diff review; skip findings/nits (`workflow.findings_hygiene_mode = "off"`, `workflow.independent_triage = false`), fix Bar issues, test, deliver per `git.delivery_mode`.
- **`standard`** (default): zero-halt defaults (passing warnings only); frozen review, triage, class fixes, fresh re-review, `docs.findings` + nits, `pull-request`, opt-in parity.
- **`strict`:** subagent review (or phased single-agent passes if `orchestration_mode = single-agent`), independent triage, fresh re-reviewers, `maldrek check-tests`, `pull-request`.

Pre-flight:
1. **Checkpoint commit** (delegate to `git-workflow` when subagents are active; inline under single-agent/fallback): stage explicit paths and run plain **`git commit -m "<msg>"`** (native `pre-commit`/`commit-msg` hooks, never `--no-verify`), honoring `git.push_policy` (`"on-delivery"` commits locally until Step 6; `"every-commit"` pushes `<branch>` or `wip/<branch>`, never force-pushing).
2. Run **`maldrek sweep-prep --freeze --out <scratchpad>`** on the clean tree (see [references/cli-flags-and-state-machine.md](references/cli-flags-and-state-machine.md) for all flags, partition math, `--arch-spec`, folded Bar/pre-screen gates, and external receipt/lockfile paths):
   - Auto-attaches `## Architect Spec Contract`, `## Multi-Lane Review Partition`, Round 2+ `## Untouched Branch Packages`, folded `check-bar` + secret-redacted pre-screens (`secret_scan`, `python_compat`, `perf_prescreen`, `dedup_prescreen`), triggered passes (`security-audit`, `performance-audit`, `refactoring`, `verifier`, `release-manager`, `docs-clarity` + `<stem>.docs-clarity<ext>`), frozen `(a)` diff/stat (`diff_sha256`), `(b)` interaction refs, `(c)` `.git/` banner, coordinator binding (`role = "lead"`), `## Required Review Passes`, context/overlay, 4-tier bindings, and tailoring actions.
   - **Zero-memory delegation & compaction recovery:** read each reviewer's `SKILL.md` path, `Model Tier`, `Effort`, and `tier_map` from latest `sweep-prep` output (never memory), pass explicit `model`/`Model`, re-cite `coordinator` on Turn 0 and compaction, and re-anchor from any compaction ledger (`maldrek hooks persist-task` / spawn ledger).
   - **Pre-freeze `tailor_required_domains`** (when delegating): under `storage = "cache"` + `tailor_missing = "auto"`, run `maldrek skills tailor-brief` -> Specialist Author -> **`maldrek skills validate --domain <domain> -- <path>`** (5 gates) -> cache; under `storage = "repo"`, NEVER mutate `.maldrek/specialists/` during frozen sweeps (update via PR first; use **`maldrek skills sync-metadata`** for metadata-only refreshes); pause on `tailor_missing = "prompt"` or `invalid_repo_skill`.
   - Pass `--prev-sha <prior-head>` on Round 2+ for `## Incremental Fix Diff`; run tests unless passing `--run-tests`. *(CLI-unavailable fallback: run tests, check `bar.protected_files`/`bar.no_test_figures_in_docs`, assemble diff/stat + greps + `.git/` banner manually.)*

### 2. Frozen Diff-Scoped Read-Only Review

See [references/pre-release-and-audit-passes.md](references/pre-release-and-audit-passes.md) for the full 7-pass rubric/config matrix and anti-adversarial / self-defense exclusion list.

1. **Freeze tree:** zero edits (incl. `docs.findings`/`docs.nits_dir`) or commits until review ends; release `--freeze` via **`maldrek sweep-prep --unfreeze`** once reviews finish.
2. **Scope & diff handoff:** inspect `<default_branch>..HEAD` + affected callers/UI/data/config/docs (`README.md`, `docs.how_it_works`, `docs.tests`) — never whole-repo re-reads or `bar.exempt_review_files`. Pass `(a)` frozen diff/stat, `(b)` interaction greps/file lists, and `(c)` `"Do not attempt to read .git/; the complete frozen diff is provided below."` upfront; never ask shell-less reviewers for `.git/` or git/grep.
3. **Read-only reviewers & chunked dispatch:** Bind delegated reviewers to matched installed (`Loaded skill: <name> (<path>)`) or validated tailored (`[tailored]`) skills from `sweep-prep` (pausing on `invalid_repo_skill`, `tailor_missing = "prompt"`, or unmatched under `"off"` + `require_specialist_skills = true`); no edits (cite `file:line`). **Chunked Dispatch & Exact `tier_map` Model:** shard large reviews into small disjoint lanes with exact owned files using each domain's exact primary `tier_map` model/effort. **Exhaustive Within Scope:** cover 100% of `<base>..HEAD` + direct callers/wire formats/config combinations with zero sampling or early stopping, without hunting unrelated legacy code. Under `single-agent`/fallback: run isolated read-only passes without fabricating delegation.
4. **Parallel triggered audit passes** (run fresh for every enabled, triggered pass):
   - **`security-audit`** (`bar.security_audit_mode != "off"`): real developer-workflow threats only (secrets, isolation, CI supply-chain, injection, permissions, `..` containment) — drop hostile-repo theater and never request self-defense bloat; drop intentional self-defense `removed_safety_guard` hits; proactively stop/flag loops, fragile heuristics, or adversarial arms races; report `X Critical | X High | X Medium | X Low`.
   - **`performance-audit`** (`bar.performance_audit_mode != "off"`): check the 8 Performance Audit Domains, report `X Critical | X High | X Medium | X Low`, triage genuine regressions as Bar findings, log polish to `docs/nits/performance.md`.
   - **`refactoring` / Simplification** (`simplify.auto_sweep = true` or `--simplify`): enforce Lossless Invariants, Rule-of-Three, and zero-caller verification; route valid diff-scoped simplifications through triage into Step 4 (`--scope`/`--baseline` require Owner Plan Check-In per `maldrek-simplify`; future ideas -> `docs/nits/refactor.md`).
   - **`verifier`** (`verifier_audit_required`): **shell-allowed, strictly repo-read-only** — run smoke checks and `docs.intent` proof-by-run commands strictly in scratchpad temps / `--basetemp` while `--freeze` is active, keeping `git status` clean and citing exact commands + output.
   - **`release-manager`** (`release_audit_required`): read-only check of SemVer, breaking changes, release gates, SLSA/checksums, and rollback readiness.
   - **`docs-clarity`** (`docs_clarity_audit_required`): blind read-only `auditor` pass strictly against `<stem>.docs-clarity<ext>` (zero code/diff/spec); for broader iterative blind audits, use `maldrek-audit`.
5. **Apply The Bar, verify Architect Spec Contract, enumerate whole-class siblings, & stamp each pass:** report only 7-Bar items (+ real-instance proof if `bar.real_cases_only = true`); out-of-bar notes go under **`Nits (non-blocking)`**. Verify against **both** `docs.intent` and `## Architect Spec Contract`, flagging silent drift unless backed by a `v2` spec (`maldrek spec save --reason`). **Whole-Class Sibling Enumeration:** sweep BOTH uncommitted touched packages AND all `<base>..HEAD` cross-package sibling sinks/callers and list **EVERY** site upfront. Stamp each pass:
   ```bash
   maldrek sweep-stamp --pass <pass> --agent-id <id> --loaded-skill <skill> --model-tier <tier|fallback> --effort <effort|fallback> --findings <N>
   ```
   *(Add `--fallback-reason "<reason>"` when required and `--severity-tally 0/0/0/0` on security/perf; see [references/cli-flags-and-state-machine.md](references/cli-flags-and-state-machine.md) for floor/strictness rules.)*

### 3. Independent Triage

*(Skipped when `workflow.independent_triage = false`; `light` default.)*
1. Bind a **distinct** `triage` specialist (or separate **Triage** hat under `single-agent`/fallback) verifying every claim against code, tests, and `docs.intent`.
2. Classify: **Keep** (valid in-scope — enumerate every sibling sink/caller before Step 4); **Open Follow-Up** (valid out-of-scope — log in `docs.findings` when enabled; check counts via **`maldrek findings list`** and check in above `hygiene.max_followups_before_checkin > 0`); **Drop** (out-of-bar/false positive — never request self-defense bloat; drop intentional self-defense `removed_safety_guard` hits; keep **`Dropped`** + reason via `maldrek findings drop`, never delete).
3. Once unfrozen, stamp triage via **`maldrek sweep-stamp --pass triage --agent-id <distinct-id> --loaded-skill <skill> --model-tier <tier|fallback> --effort <effort|fallback> --findings <kept-count>`** (pass `--architect-required` when `findings > 0` requires `S7A -> S7B` re-entry; enforces distinct triager against all reviewer passes), update `docs.findings` via **`maldrek findings record`** / **`maldrek findings drop`** (skip when `workflow.findings_hygiene_mode = "off"` or `docs.findings = ""`), and log nits via **`maldrek nits add`** (`--no-new-nits` during nit sweeps).

### 4. Fix-by-Class Round

If kept findings or triaged diff-scoped simplifications exist:
1. **`reflect` pre-Round-3 checkpoint & `non_convergence` early-exit diagnosis:** Before Round 3+ fixes or repeating classes, pause (`coordinator` + `debugger`) and answer: *(1) Are we patching symptoms instead of the root class? (2) Which Round 1 assumption proved false? (3) What single architectural/class-level fix eliminates all siblings?* On the **very first** `non_convergence` check-in (before `--ack-non-convergence`), diagnose convergence vs. oscillation/edge-case creep and proactively present 3 early-exit options: **(1)** clarify boundary in `docs.intent` + `AGENTS.md` and prune complexity, **(2)** simpler monotonic invariant or vetted dependency, or **(3)** bounded final patch with a hard-stop ceiling.
2. **Fix all kept findings & triaged simplifications in one round:** Coordinator fix briefs MUST NEVER narrow a class fix to one function; implementers MUST sweep all sibling sinks/callers FIRST and return a **`Sibling-Class Coverage Table`** (`Sink / File:Line | Status: Fixed / Already Covered / N/A + proof`). **Never resolve a finding by disabling/downgrading a documented CLI command or skill workflow without explicit owner approval.** Check `docs.findings` for repeats, **never invent parsers/unwrappers mid-sweep on Round 2+**, and enforce Lossless Invariants, Rule-of-Three, and zero-caller verification.
3. **Coherence check** (`maldrek-orchestrate`): settle same-spot conflicts upfront; log under **"Same-spot choices"** in `docs.how_it_works`.
4. **Failing tests first** under `tests.roots` for the class, fix it, run **`maldrek check-tests --scaffold --write`** (`--prune-extra` if needed), add figure-free descriptions, and verify with `maldrek check-tests` when parity is enabled.
5. **Pre-Commit Fix-Verification Triage (Round 2+):** When `workflow.fix_verify_mode != "off"`, run **`maldrek sweep-prep --pre-commit --out <scratchpad>`** (uncommitted diff, regression checklist, `## Mandatory Sibling-Class Verification Gate`, `## Spec & Skill-Contract Drift Alert`). When fixes alter config keys, CLI flags/subcommands, hooks/guardrails, or documented invariants, attach upfront cross-doc/skill/specialist greps (`docs/`, `skills/`, `rules/`, `README.md`, repo specialists). Run a distinct read-only `triage` pass verifying the `Sibling-Class Coverage Table`, code↔doc/skill/specialist parity, and prior findings — returning **`FAIL`** on any partial patch, silent CLI/skill downgrade, or doc drift. Stage explicit paths (`git add -- <paths>`) and stamp **`maldrek sweep-stamp --pre-commit --pass fix-verify --agent-id <distinct-id> --model-tier <tier|fallback> --effort <effort|fallback> --siblings-checked <N>`** (or `--sibling-scope-note "<reason>"`) before committing.
6. **Never punt re-review findings:** fix same round, stage explicit paths, and run plain **`git commit -m "<msg>"`** (pushing only under `git.push_policy = "every-commit"`; delegate to `git-workflow` when subagents are active).

### 5. Fresh Re-Review & Exit

- **Zero-change exit:** 0 code/test lines changed (`bar.exempt_review_files` only) exits without another sweep.
- **Fresh re-reviewers (all active passes, full branch diff):** on **every** Round 2+ code/test fix round, launch a **fresh** reviewer (or single-agent pass) for **every** active triggered pass with prior reports, triage notes, added tests, and a regenerated `maldrek sweep-prep --prev-sha <prior-head> --out <scratchpad>` covering `<default_branch>..HEAD` + `## Incremental Fix Diff` — never prior memory, never skipping an active pass.
- **State machine & receipt verification:** follow `maldrek workflow` transitions (`S6 -> S7 -> S7A/S7B/S8/S9/S10`; see [references/cli-flags-and-state-machine.md](references/cli-flags-and-state-machine.md)). NEVER push post-sweep code/test edits without a fresh re-sweep (Hard Ban #2). Run **`maldrek sweep-verify [--head <ref>]`** to verify every required pass is stamped clean on live `non_exempt_tree_hash`.
- **Stop:** exit ONLY when **all** active passes report **0 new kept findings** on final `HEAD` and **`maldrek sweep-verify`** passes (pause on repeats or `2+`-round `non_convergence`).

### 6. Delivery & Final Cleanup

Once clean with 0 open owner calls:
1. **Findings & nits** *(skip findings when `workflow.findings_hygiene_mode = "off"` or `docs.findings = ""`)*: run **`maldrek findings complete --summary "<summary>"`** (clears active rows, keeps `Dropped`), run `maldrek nits {add,resolve,lint,archive}`, and commit the stamp so `pre-push` `findings_hygiene` passes.
2. **Delivery preflight:** Run **`maldrek check-bar`**, **`maldrek sweep-verify`**, `git status --short`, `maldrek sync --check`, and `maldrek check-tests` (when parity enabled).
3. **Deliver** (`git.delivery_mode`; delegate to `git-workflow` when subagents are active):
   - **`pull-request`** (`standard`/`strict` default): **`git push -u origin <branch>`** (native `pre-push` hook), **`gh pr create --base <default_branch> --title "<title>" --body-file <scratchpad>`** (never `$(...)`, noting `git.merge_strategy`), delete `wip/<branch>`, **`gh pr checks --watch`**, and merge **only** after all required CI/status checks pass.
   - **`direct-merge`** (`light`/configured): switch to `<default_branch>`, fast-forward pull if `origin` exists, merge per `git.merge_strategy` (`no-ff`/`ff-only`/`squash` + `git commit`), push if `origin` exists, delete merged branch (`-d`, or `-D` after `squash`).
4. **Cleanup:** Run **`maldrek clean`** (plus `--temp-path <path>` for ephemeral scratchpads/`--basetemp`/`pytest-of-*`; `S10` auto-cleans when `hygiene.auto_clean_on_delivery = true`) and verify free disk at `hygiene.disk_check_path` >= `hygiene.min_free_disk_gb` (`> 0`).

### 7. Baseline Sweep & Pre-Release Security Audit Gate

See [references/pre-release-and-audit-passes.md](references/pre-release-and-audit-passes.md) for the full protocols.
- **Baseline Sweep (opt-in):** branch first (`chore/baseline-sweep`), warn on cost, run **`maldrek sweep-prep --baseline --out <handoff_file>`**, dispatch read-only chunks, apply Bar + triage, let owner pick immediate fixes vs. `Open Follow-Up`.
- **Single-PR Pre-Release Security Audit Gate (Zero PRs Until Clean):** confirm **0 open target-branch PRs** first; **(1)** run initial pre-release security audit; **(2)** remediate **locally** on **one hardening branch** — **NEVER push or open ANY PR until BOTH (3) and (4) return all 0s (`0 Critical | 0 High | 0 Medium | 0 Low`)**; **(3)** run regular `<default_branch>..HEAD` PR sweep until clean; **(4)** run full `<stable_branch>..HEAD` independent security re-audit **once** on that same branch to all 0s (carrying forward untouched `0/0/0/0` lanes); **(5)** fix any Step (4) findings locally and loop (3) -> (4) until clean, then open that single PR.

## Pitfalls

- **Freeze/handoff/scope:** never edit during review; pass `(a)`/`(b)`/`(c)` via `maldrek sweep-prep` (no `.git/` or git/grep for shell-less subagents); keep sweeps diff-scoped; never push post-sweep edits without a fresh re-sweep.
- **Audit passes & pre-release gate:** never skip an active pass in Round 1 or Round 2+; keep `verifier` repo-read-only in temps; never downgrade `--model-tier`/`--effort` below floors; fix valid simplifications in Step 4 (`secret_scan` stays on when `security_audit_mode = "off"`); never spawn multi-PR pre-release audit-fix loops.
- **Binding/triage/fixes:** use latest `sweep-prep` output; never mutate `storage = "repo"` specialists during frozen sweeps; pause on `invalid_repo_skill`/`tailor_missing = "prompt"`; keep triager distinct; enforce Whole-Class Sibling Enumeration, `Sibling-Class Coverage Table`, Step 4.5 Fix-Verification Triage (`--siblings-checked <N>`), `reflect` pre-Round-3, and 3 upfront early-exit options on first `non_convergence`; never invent parsers mid-sweep; 0-code/test rounds exit.
- **Lockfiles (Bar #1) & standalone commands:** flag hand-edited, patched, fabricated-hash, or stale lockfiles (`go.sum`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `uv.lock`, `poetry.lock`, `Gemfile.lock`, `composer.lock`, `Package.resolved`, `pubspec.lock`, `mix.lock`, `flake.lock`, `gradle.lockfile`, etc.) as **Bar #1 bugs** — regenerate via canonical package managers. Run every shell command standalone (never `&&`, `;`, `||`, multi-line scripts, or `$(...)`).
- **Delivery/hygiene:** delegate git/PR commands when subagents are active; honor `git.push_policy`; never merge before CI passes; `squash` needs `git commit` + `git branch -D`; never force-push, stage blocked files, or skip temp cleanup.

## Verification

1. Final frozen review on `HEAD` (matched skills loaded/cited, `(a)`/`(b)`/`(c)` upfront, `verifier` repo-read-only, every active pass fresh on Round 2+ across `<default_branch>..HEAD` + `--prev-sha`) reports **0 new kept findings**, clears **`maldrek sweep-verify`** (Hard Bans #2/#3), and leaves 0 open owner calls.
2. `maldrek sweep-prep` and tests (`tests.roots`) pass; every Round 2+ fix returned a `Sibling-Class Coverage Table` and cleared Fix-Verification Triage (`--siblings-checked <N>` / `--sibling-scope-note`).
3. Pre-release gate: 0 open target-branch PRs at start; local remediation on one branch until both `<default_branch>..HEAD` and `<stable_branch>..HEAD` security re-audits return all 0s (`0 Critical | 0 High | 0 Medium | 0 Low`); at most one hardening PR opened after clean.
4. `maldrek check-bar`, `maldrek sweep-verify`, and native `pre-push` pass (`docs.findings` completed/cleared when enabled, nits logged, delivery/CI clean), temps deleted, and free disk >= `hygiene.min_free_disk_gb` (`> 0`).
