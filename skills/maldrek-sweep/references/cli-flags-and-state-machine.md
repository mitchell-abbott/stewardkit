# Sweep CLI Flags, Receipt Strictness, & Workflow State Machine

Deep reference for [`skills/maldrek-sweep/SKILL.md`](../SKILL.md). Read when configuring `sweep-prep`, stamping/verifying sweep receipts, advancing `maldrek workflow` phases, or checking delivery/cleanup gates.

## `maldrek sweep-prep` Flags & Bundle Assembly

Run `maldrek sweep-prep --freeze --out <scratchpad>` on a clean working tree (see `maldrek sweep-prep --help` for live usage).

### Optional Flags & Mutual Exclusivity

- **Diff & freeze:** `--base <ref>`, `--freeze`, `--unfreeze`, `--prev-sha <prior-head>` (adds `## Incremental Fix Diff` on Round 2+ while keeping the full `<default_branch>..HEAD` diff), `--allow-dirty`.
- **Modes:** `--pre-commit` (Round 2+ Fix-Verification Triage bundle on uncommitted fixes), `--simplify`, `--scope <paths>` (scoped simplification), `--baseline` (full-repo chunked audit).
- **Partition sizing (`[maldrek.workflow].multi_lane_partition`):** default `true` in `standard`/`strict`, `false` in `light`. Emits `## Multi-Lane Review Partition` (`multi_lane_partition` JSON), scaled via `--context-tokens`, `MALDREK_CONTEXT_TOKENS`, `workflow.context_window_tokens`, or `200,000` default with derived `tokens / 2` clamped to `16,000–250,000` B. Explicit `--max-bytes <N>` is an unclamped positive integer override.
- **Architect Spec attachment:** automatically attaches `## Architect Spec Contract` (and `architect_spec` JSON metadata) on clean diff-scoped and `--pre-commit` bundles when an external branch spec exists via `maldrek spec save`. Override via `--arch-spec <path>` (symlink-safe `<= 64 KiB` read) or opt out via `--no-arch-spec`. `--arch-spec` and `--no-arch-spec` are mutually exclusive with each other and with `--baseline`, `--unfreeze`, and `--scope`. Validated specs (`<= 64 KiB`) render inline in full with zero truncation and secret redaction; skipped on `ZeroChangeExit` and `--baseline`.
- **Audit & gate overrides:** `--allow-protected`, `--ack-non-convergence`, `--force-security-audit`, `--force-performance-audit`, `--force-verifier-audit`, `--force-release-audit`, `--force-docs-clarity-audit`, `--harness <id>`, `--grep <pattern>`, `--run-tests`, `--no-prescreens`, `--no-skills`, `--json`.

### Embedded Bundle Sections & External State

- **Folded `check-bar` & static pre-screens (`## Static Pre-Screens`):**
  - `protected_files` and `blocked_new_globs` (governed by `bar.protected_files_mode`: `enforce` in `strict` with branch-scoped approval or `--allow-protected`, non-blocking `WARN` in `standard`, `off` in `light`), `doc_readers`, `no_test_figures_in_docs`, `specialist_generated_at`, `repo_specialists_fresh`, `intent_propagation`.
  - Diff-scoped static pre-screens: `secret_scan` (redacts matched secrets across rendered bundles; stays active even when `bar.security_audit_mode = "off"` unless `--no-prescreens` is passed), `python_compat`, advisory `perf_prescreen` (escalates `performance_audit_required`), and advisory `dedup_prescreen` (`WARN`-only, non-blocking, never expanding the 7-item Bar; feeds `simplify_triggers` when `simplify.auto_sweep = true`, or routes to `docs/nits/refactor.md` / explicit `maldrek-simplify` when disabled).
- **Anti-tunnel-focus surface:** on Round 2+ `--prev-sha` or active `non_convergence` sweeps touching a subset of branch packages, emits `## Untouched Branch Packages (Anti-Tunnel-Focus Surface)` (`untouched_branch_packages` JSON).
- **Core bundle sections:** `(a)` frozen non-exempt diff/stat/files (`diff_sha256`), `(b)` interaction-surface references, `(c)` `.git/` guardrail banner, `## Coordinator Binding & Self-Recommendation` (resolved `coordinator` `SKILL.md`, phase-aware `+1` tier recommendation, `tier_map` filterable via `--harness` / `MALDREK_HARNESS`; `coordinator` is `role = "lead"` and never enters `required_review_passes`), `## Required Review Passes` (`required_review_passes`, `non_exempt_tree_hash`, pre-populated `sweep-stamp` / `sweep-verify` commands), `## Live Repo-Context Packet`, `## Per-Task Focus Overlay`, 4-tier `## Recommended Specialist Bindings` (`Source`, `Model Tier`, `Effort`), and `## Tailored Specialist Actions`.
- **External sweep state:** clean-tree `sweep-prep` records a zero-footprint pending sweep receipt (and optional `active_freeze.json` lockfile under `--freeze`) under `$XDG_STATE_HOME/maldrek/repos/<repo-id>/sweeps/` (Windows `%LOCALAPPDATA%`, respecting `--home`). Release the freeze lock with `maldrek sweep-prep --unfreeze` once read-only reviews finish.

### Round 2+ `--pre-commit` Bundle Sections

`maldrek sweep-prep --pre-commit --out <scratchpad>` bundles:
- Secret-redacted uncommitted diff, folded Bar/pre-screens, interaction refs, `.git/` guardrail banner, and `triage` specialist binding.
- `## Prior Findings Regression Checklist` (auto-extracted from `docs.findings`).
- `## Mandatory Sibling-Class Verification Gate` (lists both `### Uncommitted Touched Packages` and `### Branch-Touched Cross-Package Siblings` `<mergeBase>..HEAD` directories with zero sibling truncation).
- `## Spec & Skill-Contract Drift Alert` (triggered when uncommitted changes touch `.maldrek.toml`, `docs.intent`, canonical harness rule files, `SKILL.md` files, or `bar.protected_files` — requires `FAIL` if any documented CLI command or skill workflow was disabled or downgraded without explicit owner approval).

## `maldrek sweep-stamp` & `maldrek sweep-verify` Receipt Strictness

### Stamping Review, Triage, & Pre-Commit Fix-Verify Passes

- **Review/audit pass stamp:**
  ```bash
  maldrek sweep-stamp --pass <code-review|security-audit|performance-audit|refactoring|verifier|release-manager|docs-clarity> --agent-id <id> --loaded-skill <skill> --model-tier <tier|fallback> --effort <effort|fallback> --findings <N>
  ```
  Add `--fallback-reason "<reason>"` when falling back on non-`lightweight`/`low` floors with `tier_map`, and `--severity-tally 0/0/0/0` on security/performance passes.
- **Triage stamp:**
  ```bash
  maldrek sweep-stamp --pass triage --agent-id <distinct-id> --loaded-skill <skill> --model-tier <tier|fallback> --effort <effort|fallback> --findings <kept-count>
  ```
  Optional `--architect-required` is accepted only on `--pass triage` with `--findings > 0`; it persists `PassStamp.ArchitectRequired` + `BranchWorkflowState.ArchitectRequired` and escalates `S7A -> S7B` under `triage_architect_trigger = "auto"`.
- **Round 2+ Pre-Commit Fix-Verify stamp:** stage explicit fix paths with `git add -- <paths>` before running:
  ```bash
  maldrek sweep-stamp --pre-commit --pass fix-verify --agent-id <distinct-id> --model-tier <tier|fallback> --effort <effort|fallback> --siblings-checked <N>
  ```
  Use `--sibling-scope-note "<reason>"` when `0` siblings apply. Native `pre-commit` enforces `fix_verify_receipt` per `workflow.fix_verify_mode`, physical sibling-coverage attestation per `workflow.siblings_checked_mode`, and Hard Ban #3 distinct-triager validation per `workflow.independent_triage` when `HEAD` had non-clean passes (`MALDREK_SKIP_FIX_VERIFY=1` overrides `enforce`; `MALDREK_REQUIRE_FIX_VERIFY=1` escalates `advisory`).

### Enforcement & Floor Matrix

`maldrek sweep-stamp` and `maldrek sweep-verify [--head <ref>] [--base <ref>]` enforce domain minimum tier/effort floors and cross-check observed `spawn_log.json` spawns (failing closed if a stamped tier or effort contradicts what `hooks guard` observed launching for that pass):

| Setting (`[maldrek.specialists]`, under `model_routing != "inherit"`) | Behavior |
| --- | --- |
| `model_floor_enforcement = "enforce"` / `require_explicit_model = "always"` | Requires non-empty `--model-tier`/`--effort`; allows `fallback` on non-`lightweight`/`low` floors with `tier_map` only when `--fallback-reason` is set; requires non-empty non-`maldrek-*` `--loaded-skill` when `require_specialist_skills = true` and `orchestration_mode != "single-agent"`; requires `--severity-tally 0/0/0/0` on security/perf when `workflow.independent_triage = true`. |
| `require_explicit_model = "with_tier_map"` | Requires `--model-tier`/`--effort` whenever `tier_map` is configured. |
| `"advisory"` / `"off"` | Keeps omitted flags and `fallback` non-blocking. |

`sweep-verify` verifies fail-closed that the live `non_exempt_tree_hash` receipt has every required pass (`code-review`, triggered `security-audit`/`performance-audit`/`refactoring`/`verifier`/`release-manager`/`docs-clarity`, and distinct-agent `triage` when `workflow.independent_triage = true`) stamped clean (`findings = 0`, `0/0/0/0` tally). Exempt-only ledger/nit commits preserve the tree hash; any non-exempt post-sweep edit immediately invalidates the receipt (Hard Ban #2, physically enforced on push by `maldrek hooks run pre-push`).

## Workflow State Machine Transitions (`maldrek workflow`)

Gate strictness follows the 12 `[maldrek.workflow]` keys (`state_machine`, `plan_confirmation`, `sweep_gate`, `independent_triage`, `fix_verify_mode`, `siblings_checked_mode`, `findings_hygiene_mode`, `non_convergence_mode`, `lead_delegation_mode`, `triage_architect_trigger`, `multi_lane_partition`, `context_window_tokens`) rather than hardcoded `profile` checks:

| Trigger / Command | State Transition & Guard |
| --- | --- |
| `maldrek spec save` | Advances `S3`/`S7B -> S4` when `!(OwnerCheckinRequired && plan_confirmation != "off")`. `plan_confirmation = "off"` disables workflow confirmation blocking across `S1`/`S3`/`S7B` while `bar.protected_files` and `bar.blocked_new_globs` still enforce per `bar.protected_files_mode` on file writes. |
| `maldrek sweep-prep --freeze` | Advances `S6 -> S7`. |
| `maldrek sweep-stamp --pass triage --findings <N> (>0)` | Advances `S7 -> S7A` and locks `S4`. Optional `--architect-required` forces `S7A -> S7B` under `triage_architect_trigger = "auto"`. |
| `S7A -> S4` vs `S7A -> S7B` | `S7A -> S4` fails closed on deterministic `S7A -> S7B` triggers: `security-audit` Critical/High > 0, `architect_handoff = "always"`, `Round >= 2`, `>= 2` distinct failing passes or `triage` `findings >= 5`, failed `in_loop` task with severity/round/always triggers, or explicit `--architect-required` when `triage_architect_trigger = "auto"` and `architect_handoff != "off"`. Requires a `PassTriage` stamp when entered from `S7` under `independent_triage = true && state_machine = "enforce" && sweep_gate != "off"` (not from `S8`/`S9`/`S10`). `S9 -> S4` is removed (replaced by `S9 -> S7A`). |
| `maldrek sweep-verify` (`OK`) | Sets `SWEPT_CLEAN` and advances `S7 -> S8` (or `S9`/`S10` when no pending tasks). |
| `S8` `in_loop` domain tasks | Require `SWEPT_CLEAN`, live tree-hash binding, and matching `spawn_log.json` proof (exact `TreeHash` when frozen AND spawn timestamp `>=` latest `S8` entry on hooked multi-agent harnesses; record via `maldrek workflow task record`). |
| `S8B` task protection | Forbids removing confirmed or failing tasks without owner-terminal `maldrek hooks allow-once --action workflow-override`. |

## Findings, Nits, Pre-Push Gates, & Cleanup Details

- **Findings (`workflow.findings_hygiene_mode != "off"` and `docs.findings != ""`):**
  - Record findings with `maldrek findings record` (when `bar.real_cases_only = true` in Project Mode, pass `--real-case "<entity> <YYYY-MM-DD> <source>"` for non-exempt active findings, or `--guard-invariant "<ref>"` / `--bar "Bar #3"` for safety/intent guards).
  - Drop out-of-bar items with `maldrek findings drop` (retains `Dropped` + reason; never delete).
  - Check open/follow-up counts via `maldrek findings list` (check in above `hygiene.max_followups_before_checkin > 0`).
  - Complete sweep before delivery via `maldrek findings complete --summary "<summary>"` (clears non-dropped active branch rows `Fixed`/`Closed`/`Open Follow-Up` by default while preserving `Dropped` rows verbatim; pass `--keep-active` only when explicitly opting out; combining `--clear-active` and `--keep-active` fails closed; run `maldrek findings archive` as needed).
- **Nits:** `maldrek nits add` (deduplicates open fingerprints by default; pass `--no-new-nits` during nit-clearing sweeps), `maldrek nits resolve`, `maldrek nits lint`, `maldrek nits archive [--category <cat>]`.
- **Native `pre-push` hook (`maldrek hooks run pre-push`):** enforces `no_force_push`, `default_branch_push`, `sweep_receipt`, `check_bar`, `tests_parity`, `workflow_state`, and `findings_hygiene` (completed, zero-open, cleared-active findings under `git.push_policy = "on-delivery"` for non-exempt branches so merged branches never break post-merge `doctor` / `check-bar`). Under `git.push_policy = "every-commit"`, `hooks guard` also verifies the external sweep receipt when `workflow.sweep_gate != "off"` before permitting `gh pr {create,ready,merge}`.
- **Direct-merge sequence (`git.delivery_mode = "direct-merge"`):** run standalone commands one by one: `git switch <default_branch>`, `git pull --ff-only` (if `origin` exists), merge per `git.merge_strategy` (`git merge --no-ff <branch>`, `git merge --ff-only <branch>`, or `git merge --squash <branch>` followed by `git commit`), `git push` (if `origin` exists), and `git branch -d <branch>` (or `git branch -D <branch>` after `squash`).
- **Cleanup:** run `maldrek clean` with explicit symlink-safe `--temp-path <path>` entries for ephemeral scratchpads/`--basetemp`/`pytest-of-*`. `S10` delivery completion triggers safe best-effort automatic post-delivery cleanup when `hygiene.auto_clean_on_delivery = true` (opt out via `--no-clean` or config).
