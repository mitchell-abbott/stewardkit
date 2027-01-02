# Audit Pass Rubrics, Baseline Sweep, & Pre-Release Security Gate

Deep reference for [`skills/maldrek-sweep/SKILL.md`](../SKILL.md). Read when running triggered audit passes, checking real-scenario scope boundaries, running a Baseline Sweep, or executing the Pre-Release Security Audit Gate.

## Audit Pass Rubrics & Config Matrix

All 5 audit mode keys (`bar.security_audit_mode`, `bar.performance_audit_mode`, `bar.verifier_audit_mode`, `bar.release_audit_mode`, `bar.docs_clarity_audit_mode`) plus `bar.protected_files_mode` (6 `bar.*` keys) and all 6 `[maldrek.simplify]` keys are in the 50-key `.maldrek.local.toml` / Project-Mode user allowlist; `*_audit_paths` stay repo-locked in `.maldrek.toml`.

| Pass | Mode Config Key (Default) | Triggers & Execution Contract |
| --- | --- | --- |
| `code-review` | Always required | Shell-less read-only review of `<default_branch>..HEAD` + affected callers/docs against The Bar and `## Architect Spec Contract`; enumerate every sibling sink. |
| `security-audit` | `bar.security_audit_mode` (`"auto"` all profiles) | Triggered by security surfaces, deleted `-` diff-line `removed_safety_guard` hits, `bar.security_audit_paths`, `"always"`, or `--force-security-audit`. Note: `secret_scan` stays active even when `security_audit_mode = "off"` (unless `--no-prescreens`). Report `X Critical \| X High \| X Medium \| X Low`. |
| `performance-audit` | `bar.performance_audit_mode` (`"auto"` all profiles) | Triggered by perf surfaces, `bar.performance_audit_paths`, `perf_prescreen` advisory `WARN` escalation, `"always"`, or `--force-performance-audit`. Follow `## Performance Audit Trigger` **Audit Focus Areas** across the **8 Performance Audit Domains**, report `X Critical \| X High \| X Medium \| X Low`, triage genuine complexity/memory/I/O/frame-pacing/scaling regressions as Bar findings, and log micro-optimization polish to `docs/nits/performance.md` via `maldrek nits add --category performance`. |
| `refactoring` (Simplification) | `simplify.auto_sweep` (`true` in `standard`/`strict`, `false` in `light`) | Triggered when `simplify.auto_sweep = true` (profile-aware `auto_sweep`/`dedup_prescreen` backfilled in `.maldrek.toml` via `maldrek sync --backfill-config`; `maldrek user-config backfill` backfills only the 4 non-profile-varying `[maldrek.simplify]` keys) or explicit `--simplify`. Uses `## Simplification Trigger`, `## Simplification & Deduplication Candidates`, and `## Lossless Simplification Guardrails`. Enforces **Lossless Invariants**, **Rule-of-Three**, and **zero-caller verification** (`verify_before_deleting: true`). Diff-scoped sweeps keep `owner_checkin_required = false` and route valid clones/complexity hotspots/unused private helpers/redundancies through triage into Step 4 fixes; `--scope`/`--baseline` require Owner Plan Check-In per `maldrek-simplify`. Log future refactor ideas to `docs/nits/refactor.md` via `maldrek nits add --category refactor`. |
| `verifier` | `bar.verifier_audit_mode` (`"auto"` in `standard`/`strict`, `"off"` in `light`) | Triggered by CLI/UI/E2E surfaces, `bar.verifier_audit_paths`, `"always"`, or `--force-verifier-audit`. **Shell-allowed but strictly repo-read-only**: run runtime smoke checks and `docs.intent`-vs-reality proof-by-run commands strictly inside scratchpad temps / `--basetemp` while `--freeze` (`active_freeze.json`) stays active, leaving `git status` clean with zero tracked-file mutations and backing every claim with exact command + observed exit code/output. |
| `release-manager` | `bar.release_audit_mode` (`"auto"` in `standard`/`strict`, `"off"` in `light`) | Triggered by release/packaging diffs, `bar.release_audit_paths`, `"always"`, or `--force-release-audit`. Read-only check of SemVer, breaking changes, release gates, SLSA/checksums, and rollback readiness. |
| `docs-clarity` | `bar.docs_clarity_audit_mode` (`"auto"` in `standard`/`strict`, `"off"` in `light`) | Triggered by user-facing docs diffs, `bar.docs_clarity_audit_paths`, `"always"`, or `--force-docs-clarity-audit`. Blind read-only `auditor` pass strictly against the auto-generated diff-isolated `<stem>.docs-clarity<ext>` bundle (changed user-facing docs + `docs-clarity` rubric only; zero source code, code diff, or Architect Spec context) checking first-time-user clarity, plain English, and jargon leaks. For broader iterative multi-lane blind audits, use `maldrek-audit` (`maldrek audit {prep,stamp,status,clear}`). |

**Round 2+ Fresh Re-Review Rule:** On every Round 2+ code/test fix round, re-run a **fresh** reviewer (or dedicated single-agent pass) for **every** active triggered pass above across the full `<default_branch>..HEAD` diff alongside `--prev-sha` — never skip any active pass because the latest fix originated in another pass.

## Real-Scenario Scope & Anti-Adversarial Exclusion List

Maldrek is a trusted-workspace developer-workflow tool — never a hostile-repo analyzer or OS-jailbreak sandbox.

- **In-scope real developer-workflow threats:** leaked secrets, config/mode isolation breaks, CI supply-chain weaknesses, command/SQL/template injection, file permissions, and `..` path containment bugs.
- **Explicitly out-of-bar hostile-repo red-hat theater (drop upfront):** local symlink-swap TOCTOU races, committed FIFOs/device nodes, trojan `PATH` binaries, untrusted git config/`fsmonitor`, Windows UNC/ADS fuzzing, cross-repo evasion, and adversarial git-flag smuggling.
- **Banned self-defense code (NEVER request adding or re-adding):**
  - Shell-mutator argv scanners or git-flag-smuggling short-flag loops.
  - Execution-time agent write-authority path policing.
  - External state-file tamper hashing.
  - Dangling-symlink checks or per-segment `Lstat`/TOCTOU walkers.
  - `--settings` path containment walls.
- **Intentional cleanup handling:** drop `removed_safety_guard` triggers caused by intentional removal of self-defense bloat as out-of-bar cleanup, never as findings.
- **Proactive self-detection:** every reviewer, auditor, triager, and coordinator MUST proactively self-detect and immediately stop/flag to the owner whenever chasing loops, fragile heuristics, English/language semantics, synthetic edge-case arms races, or adversarial scenarios — without forcing the owner to play "20 questions".

## Baseline Sweep Protocol (Opt-In Repo/Subsystem Audit)

1. Branch first on a dedicated branch (e.g., `chore/baseline-sweep`); warn the owner upfront about higher token/time cost than diff-scoped sweeps.
2. Generate deterministic subsystem chunks via `maldrek sweep-prep --baseline --out <handoff_file>` (supports `--max-bytes`, `--run-tests`, `--no-skills`; fallback if CLI unavailable: partition tracked non-exempt files manually).
3. Dispatch each chunk to read-only matched specialists when delegating (no `.git/` or shell), or run sequential chunk-by-chunk read-only passes under `single-agent`/fallback without fabricating delegation.
4. Apply the 7-item Bar + `docs.intent` + independent triage.
5. Owner chooses immediate class fixes (Steps 4–6 with fresh diff-scoped re-review and guarded delivery) vs. `Open Follow-Up` / Issues (defer-only exits via Step 5). Log nits to `<nits_dir>/<category>.md` when `workflow.findings_hygiene_mode != "off"` and `docs.nits_dir != ""` (`"off"` default in `light`).
6. Resume normal diff-scoped sweeps afterward.

## Single-PR Pre-Release Security Audit Gate (Zero PRs Until Clean)

### Audit Scope Distinction

- **Performance Auditing:** per-PR diff-scoped in `maldrek-sweep` and on-demand in Baseline Sweeps (`sweep-prep --baseline`), re-auditing fixes cleanly to **0 kept performance findings** before delivery.
- **Security Auditing:** per-PR diff-scoped in `maldrek-sweep` AND additionally the mandatory **pre-release gate** executed as a strict 5-step local-until-clean single-PR flow (multi-PR pre-release audit-fix loops are forbidden).

### 5-Step Local-Until-Clean Flow

**Precondition:** Before starting any pre-release security audit, confirm **0 open unmerged PRs targeting the target release branch**.

1. **Initial pre-release security audit:** run the independent security audit across the release diff/surfaces.
2. **Local remediation on one single hardening branch:** if Step (1) finds issues, remediate all findings **locally** on **one single hardening branch** — **NEVER push or open ANY PR until BOTH Step (3) and Step (4) return all 0s (`0 Critical | 0 High | 0 Medium | 0 Low`)**.
3. **Regular branch-scoped PR sweep (`<default_branch>..HEAD`):** run the standard branch-scoped sweep strictly against `<default_branch>..HEAD` until clean — **NEVER** run full `<stable_branch>..HEAD` pre-release re-audits on regular PR sweeps or during Step (3) intermediate rounds.
4. **One-shot full release-scope (`<stable_branch>..HEAD`) independent security re-audit:** once Step (3) clears, run the full release-scope independent security re-audit **only once** directly on that same local branch to **all 0s** (`0 Critical | 0 High | 0 Medium | 0 Low`), carrying forward untouched `0/0/0/0` lanes.
5. **Loop locally or deliver single PR:** if Step (4) finds anything, fix it **locally** on that same branch and loop back through Step (3) -> Step (4) until Step (4) returns all 0s. Only after Step (4) returns all 0s may that single PR be pushed and opened targeting the release branch.
