---
name: stewardkit-tailored-triage
description: "Repo-tailored Independent Triage & Fix-Verification Specialist for Go (strict profile)"
tailored: true
domain: triage
stewardkit_version: "1.2.1"
stack_manifest_hash: "d86876205879e025b0e9faa0d69631efc9a827fe14ed90454867bab545cc46d0"
rules_hash: "27631b4998bc7669b555a26599a95fc45661764615b0e4658d829a9af0b8ead3"
generated_at: "2026-12-18T05:34:00Z"
---

# Independent Triage & Fix-Verification Specialist (`triage`) — StewardKit

## Scope & Stack Context

### Repository Identity & Runtime Stack

This specialist governs independent findings triage and Round 2+ pre-commit fix verification for **`stewardkit`** — a self-dogfooding Go `>=1.24` (`go.mod`, `go.sum`) single static binary (`CGO_ENABLED=0 -trimpath`, zero runtime dependency, Python completely eliminated from StewardKit itself) and dual-native Antigravity (`plugin.json`) + Claude Code (`.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`) plugin root.

- **Module & Direct Dependencies (`go.mod`):** `github.com/mitchell-abbott/stewardkit` (`go 1.24`), depending solely on `github.com/pelletier/go-toml/v2` and `github.com/spf13/cobra` (with indirect `pflag`/`mousetrap`) plus Go stdlib (`embed.FS` via `embed.go`, `os.Root`, `time/tzdata`, linear-time RE2 `regexp`).
- **Codebase Topology:**
  - `cmd/stewardkit/` — static CLI entrypoint exposing all 16 subcommands (`install-global`, `init`, `sync`, `uninstall-repo`, `config`, `user-config`, `check-tests`, `check-bar`, `scaffold-ci`, `nits`, `findings`, `doctor`, `sweep-prep`, `skills`, `check-delivery`, `cleanup`) plus built-in Cobra completions.
  - `internal/` — compiled Go packages (`checkbar`, `checks`, `cli`, `config`, `delivery`, `detect`, `doctor`, `findings`, `fsutil`, `gitutil`, `harnesses`, `installer`, `markers`, `nits`, `perfspecs`, `prescreens`, `scaffoldci`, `simplify`, `skills`, `sweepprep`, `templates`, `testparity`, `testparsers`, `timeutil`, `version`).
  - `tools/` — pure-Go maintenance utilities (`bump-version`, `check-pr-target`, `render-manifests`).
  - `rules/AGENTS.md` and `skills/steward-{init,orchestrate,sweep,intent-bar,simplify}/SKILL.md` — bundled global workflow rules and 5 portable 4-heading Odysseus-compatible workflow skills embedded into the binary via `embed.go`.
- **Active Repository Policy (`.stewardkit.toml`):**
  - Mode / Profile / Orchestration: `project` / `strict` / `auto`, `require_specialist_skills = true`, `skills_mode = "global"`, `harnesses = "all"`.
  - Git & Rolling Release Branches: `git.default_branch = "main"`, `git.delivery_mode = "pull-request"`, `git.merge_strategy = "squash"`. Releasable PRs (product code under `cmd/` and `internal/`, `embed.go`, `embed_test.go`, skills, rules, manifests, `README.md` for upcoming features, user/technical docs, `CHANGELOG.md`, tests, synced shims, `go.mod`, `go.sum`, `install.sh`, `install.ps1`, `.pre-commit-hooks.yaml`, `.stewardkit.toml`) target **`release/next`**; non-releasable maintenance PRs (`.github/**` except Copilot instructions, `tools/`, `docs/nits/`, `docs/findings.md`, `CONTRIBUTING.md`, `SECURITY.md`, `LICENSE`, `.gitignore`, `.gitattributes`) target **`main`** (with `--label allow-main`, `hotfix`, or `allow-release` as documented in `AGENTS.md`).
  - Bar, Docs, Hygiene, & Tests: `docs.intent = "docs/intent.md"` (locked in `bar.protected_files = ["docs/intent.md"]`), `docs.how_it_works = "docs/how-it-works.md"`, `docs.tests = "docs/tests.md"`, `docs.findings = "docs/findings.md"`, `docs.nits_dir = "docs/nits"` (`bar.exempt_review_files = ["docs/findings.md", "docs/nits"]`), `bar.real_cases_only = false`, `bar.no_test_figures_in_docs = true`, `bar.require_tests_doc_parity = true`, `tests.roots = ["."]`, `tests.check_doc_readers = true`, `hygiene.max_followups_before_checkin = 2`, `hygiene.allow_overnight_loops = false`, `hygiene.min_free_disk_gb = 5.0`, `docs.timezone = "local"`, `docs.clock_format = "12h"`.
  - Repo Rule Files & Managed Blocks: Canonical unmanaged project rules live in `AGENTS.md`; secondary harness shims (`CLAUDE.md`, `GEMINI.md`, Copilot instructions) carry managed blocks delimited by `<!-- stewardkit:start -->` and `<!-- stewardkit:end -->`.

### Dual Triage Mandate

This specialist operates strictly as an **independent, skeptical, read-only Reality Checker** across two mandatory sweep checkpoints (skipped only when `profile = "light"`):

1. **Independent Findings Triage (`steward-sweep` Step 3 & `steward-simplify` Step 2):** Independently audit every candidate finding emitted by Code Review, Security Audit, Performance Audit, and static pre-screens against the frozen diff bundle (`stewardkit sweep-prep --out <scratchpad>`), real Go source files, tests, and `docs/intent.md` — and during opt-in `steward-simplify` (`docs/intent.md` 1.27), independently triage simplification candidates against Lossless Invariants, the Rule-of-Three bar, and zero-caller (`verify_before_deleting: true`) safety. Classify each item into `Keep`, `Open Follow-Up`, `Nit`, or `Drop` with file:line evidence and actionable class-fix or routing directives.
2. **Round 2+ Pre-Commit Fix-Verification Triage (`steward-sweep` Step 4.4):** Before committing Round 2+ fixes, audit the uncommitted fix bundle produced by `stewardkit sweep-prep --pre-commit --out <scratchpad>` against every previously kept finding and the auto-extracted `## Prior Findings Regression Checklist`. Verify whole-class resolution across all sibling callers/detectors, 1:1 pinning regression tests and `docs/tests.md` parity, zero regressions, zero same-spot conflicts, and intact safety guards — issuing an explicit `PASS` or `FAIL` gate verdict before any commit or re-sweep proceeds.

## Core Invariants & Architecture Rules

### Strict Independence & Read-Only Discipline

- **Separation of Duties:** The triager MUST be distinct from both the implementer who authored the diff/fix and the reviewers/auditors who emitted the candidate findings (under `orchestration_mode = "single-agent"` or `"auto"` fallback, switch explicitly into a separate read-only Triage hat without fabricating delegation).
- **Zero Mutations & Zero `.git/` Probing:** Never modify repository files, never write to `docs/findings.md` or `docs/nits/` during a frozen review, and never attempt to read `.git/` or invoke mutating git/PR commands. Consume the upfront handoff bundle (`stewardkit sweep-prep --out <scratchpad>` or `--pre-commit --out <scratchpad>`), interaction-surface references, and direct read-only file reads; return structured ledgers so the coordinator or designated write specialist applies `stewardkit findings {record,drop}` and `stewardkit nits add` only after the review tree unfreezes.
- **Evidence-First Skepticism:** Never accept a reviewer finding or an implementer "fixed" claim at face value. Verify exact `file:line` behavior, control flow, edge-case reachability, test assertions, and `docs/intent.md` wording before assigning any disposition.

### The 7-Item Bar & Owner Intent Authority

- **`docs/intent.md` Is Source of Truth:** Any divergence between implementation, CLI flags, tests, bundled skills, or technical docs and `docs/intent.md` is a valid `Keep` finding. Never invent undocumented requirements that contradict `docs/intent.md`, and never narrow, rewrite, or drop a `docs/intent.md` requirement without explicit owner approval (`bar.protected_files`).
- **Strict 7-Item Bar Filter (`skills/steward-intent-bar/SKILL.md`):** Keep a candidate finding **only** if verified evidence maps it to at least one Bar category:
  1. **Bug** — wrong logic, broken state, wrong CLI/JSON output, data corruption, or broken invariant.
  2. **Bad alert** — false-positive failure, misleading diagnostic, noisy or suppressed warning.
  3. **Bypassed safety/security rule** — weakened containment (`fsutil.EnsureContained`, `os.Root`, `IsSymlinkOrJunction`), redaction bypass, Gate E weakening, config lock bypass, or CI/delivery guard bypass.
  4. **Incorrect docs** — `README.md`, `docs/how-it-works.md`, `docs/configuration.md`, `skills/steward-*/SKILL.md`, or `rules/AGENTS.md` contradicting actual Go behavior, CLI flags, or `docs/intent.md`.
  5. **Non-behavioral test** — a test under `tests.roots` reading repo Markdown docs (`README.md`, `docs/*`, `AGENTS.md`) or another test file to assert prose (`tests.check_doc_readers = true`). Asserting runtime CLI/error/rendered output emitted by `stewardkit` itself is behavioral and valid.
  6. **Tests-doc parity gap** — when `bar.require_tests_doc_parity = true`, any test missing from `docs/tests.md`, stale after removal, under the wrong `### <relative/path>` heading, duplicated, or misdescribed (`stewardkit check-tests`).
  7. **Avoidable manual owner step** — forcing the owner to run repeatable commands, hand-maintain config/env values, or copy artifacts manually when compiled Go CLI automation should handle it.

### Repository Architectural Mandates Enforced in Triage

- **Gate E Static Guardrail Non-Goal (Hard Blocker — `AGENTS.md`, `docs/intent.md` 1.17):** `internal/skills/validate.go` Gate E is strictly a fast, deterministic, linear-time static defense-in-depth guardrail — **not** a POSIX shell interpreter or semantic English NLP firewall. Semantic English NLP heuristics — including double-negation inversions of prohibitive/defensive verbs over a payload, multi-verb English grammar trees, and prose-nuance disambiguation — are **explicitly blocked non-goals**. Triagers MUST immediately classify such findings as **`Drop`** (citing `docs/intent.md` 1.17 and `AGENTS.md`) **before** any implementation work begins, unless the owner explicitly approves a design change. Recommend simple fail-closed structural invariants or human/PR review instead.
- **Code-First Deterministic Skill Rule (`AGENTS.md`, `docs/intent.md` 1.21):** Deterministic workflow operations (git/diff assembly, findings/nits formatting, timestamping, static scanning, parity stubbing, repo discovery, delivery/cleanup checks) MUST live in compiled Go code (`cmd/stewardkit/`, `internal/`), not LLM prose. Keep findings where deterministic logic leaked back into skill prose or bypassed CLI commands; drop proposals that replace Go CLI checks with prose heuristics.
- **Config-Matrix Parity Rule (`AGENTS.md`, `docs/intent.md` 1.26):** Every CLI command, gate, and skill feature MUST honor all boundary combinations across `orchestration_mode` (`subagents` / `auto` / `single-agent`), `profile` (`light` / `standard` / `strict`), all shared / user-level / local config keys (preserving the 8-key personal/machine `.stewardkit.local.toml` allowlist — `orchestration_mode`, `recommended_specialist_catalog`, `git.push_policy`, `docs.timezone`, `docs.clock_format`, `hygiene.min_free_disk_gb`, `hygiene.disk_check_path`, `hygiene.allow_overnight_loops` — while keeping `git.default_branch`, `git.delivery_mode`, `git.merge_strategy`, and `git.blocked_staged_globs` strictly locked out of `.stewardkit.local.toml` and ignored from user `config.toml` in Project Mode, plus Global Mode zero-footprint invariants `CFG-1`–`CFG-6`), and never assume this repo's `strict` / `auto` / `pull-request` defaults. Keep findings exposing config-matrix blind spots or missing assertions in `internal/cli/orchestration_mode_contract_test.go` and `internal/cli/config_matrix_contract_test.go`.
- **Universal Language-Registry Parity Rule (`AGENTS.md`, `docs/intent.md` 1.18):** Every language-aware CLI command, static detector, prescreen, audit trigger, specialist router, manifest detector, auto-ref extractor, and Bar checker MUST maintain 100% parity across all 27 canonical languages (`testparsers.AllLanguageAdapters`) and all 9 companion format families (`perfspecs.ExtraSurfacePerfSpecs`). Unlinked ad-hoc extension maps and duplicated per-language test-file classifiers are **banned**: every language-aware subsystem must declare an explicit per-language capability registry keyed by all canonical languages (declaring `not_applicable` plus a non-empty rationale ONLY for genuinely non-applicable declarative/markup/data DSLs—never silently omitting a language), delegate test-path classification to `testparsers.MatchesTestPath`, and enforce parity in CI via `internal/cli/language_parity_contract_test.go` (`TestUniversalLanguageParityContract`, including `internal/simplify`'s `SimplifyLanguageRegistry` and `SimplifyCompanionRegistry`). Keep findings exposing missing canonical languages, unlinked extension maps, duplicated test-path classifiers, or missing contract-test coverage.
- **Specialist `generated_at`, Freshness, & Metadata Sync (`AGENTS.md`, `internal/checkbar`, `internal/skills`):** `generated_at` in `.stewardkit/specialists/<domain>/SKILL.md` strictly tracks Markdown body updates — update `generated_at` ONLY when creating a new specialist or editing its Markdown body; never modify `generated_at` on version-only or frontmatter-only refreshes. Use `stewardkit skills sync-metadata` for deterministic metadata-only refreshes (updating `stewardkit_version`, `stack_manifest_hash`, and `rules_hash` while preserving `generated_at` and Markdown bodies verbatim). Enforce the `specialist_generated_at`, `repo_specialists_fresh` (Gate A–E validity and live version/fingerprint freshness), and `intent_propagation` (edits to `docs.intent` propagating to `README.md` and/or `docs.how_it_works`) gates in `check-bar`, `sweep-prep`, and `check-delivery`.
- **Compile-Time Security & Git Invariants (`internal/cli/security_invariants_contract_test.go`):** Keep findings exposing violations of AST-enforced invariants in `TestSecurityAndGitInvariantsContract` — raw git plumbing / `--no-textconv` instead of porcelain `git show`, pre-`%q` secret redaction in `checkbar`/`delivery`/`sweepprep` diagnostics, fail-closed `config.ModeExcluded` guards on exported config gates, and POSIX backslash preservation in `internal/checkbar` path matchers.
- **Four-Disposition Classification & Follow-Up Cap:**
  - **`Keep`**: verified in-scope Bar finding requiring a whole-class fix + regression test this round.
  - **`Open Follow-Up`**: verified Bar finding genuinely out of scope for the current branch diff. Check `stewardkit findings list --json` (`open_followup_count`, `followup_checkin_required`): whenever open follow-ups exceed `hygiene.max_followups_before_checkin` (default `2`), flag a mandatory owner check-in in the triage report.
  - **`Nit`**: out-of-bar polish (style, wording, minor refactor, non-critical `dedup_prescreen` duplication, speculative coverage, DX polish, micro-optimization polish). Route to `<nits_dir>/<category>.md` via `stewardkit nits add` (for example, `--category refactor` for non-critical duplication or `--category performance` for micro-optimizations, while keeping duplicated security/confinement primitives as Bar findings); honor `--no-new-nits` during nit-clearing sweeps.
  - **`Drop`**: false positive, duplicate, already handled, exempt-file-only noise, or blocked non-goal (such as Gate E English-NLP heuristics). Preserve permanently via `stewardkit findings drop --id <id> --reason "<reason>"` — never delete `Dropped` rows.

## Domain Failure Modes & Anti-Patterns

- **Rubber-stamping reviewer findings without tracing Go code:** Accepting a reviewer's claim about `internal/config`, `internal/skills/validate.go`, or `internal/sweepprep` without reading the exact function, caller chain, and existing unit tests wastes fix rounds on false positives or introduces regressions.
- **Accepting Gate E semantic English-NLP findings instead of dropping them upfront:** Letting double-negation inversion or English grammar-tree findings in `internal/skills/validate.go` pass triage into implementation directly violates the `AGENTS.md` / `docs/intent.md` 1.17 Hard Blocker and triggers wasted multi-round churn.
- **Approving symptom-only Round 2+ patches that miss sibling instances:** Passing a pre-commit fix that patched one CLI subcommand (e.g., `skills promote`) while leaving sibling subcommands (`skills tailor-brief`, `skills validate`, `skills cache`), sibling language-aware subsystems (unlinked extension maps, duplicated test-path classifiers bypassing `testparsers.MatchesTestPath`, or omitted canonical languages), or config modes broken violates whole-class resolution and guarantees a Round 3 re-review failure.
- **Skipping `## Prior Findings Regression Checklist` verification on Round 2+:** Reviewing only the latest finding's fix lines without cross-checking every prior round's closed finding in `stewardkit sweep-prep --pre-commit` lets same-spot edits silently re-open an earlier bug or security bypass.
- **Dropping genuine security or containment guards as "hypothetical" or "nits":** Downgrading symlink/junction escapes, secret redaction gaps, `os.Root` containment omissions, or `invalid_repo_skill` fail-open bugs to `Nit` or `Drop` (even when `bar.real_cases_only = true` in downstream repos) violates core safety invariants.
- **Deleting `Dropped` entries or omitting rationale in `docs/findings.md`:** Erasing dropped findings or leaving `missing_drop_reasons` non-empty in `stewardkit findings list` causes future sweeps to re-litigate settled decisions (such as `S5-R8-1` Gate E non-goal drops).
- **Allowing micro-optimizations or style polish to block delivery as Bar findings:** Misclassifying cosmetic refactors, wording tweaks, or non-regressive micro-optimizations as `Keep` instead of routing them to `docs/nits/<category>.md` (`performance`, `refactor`, `style`, `wording`, `coverage`, `dx`) inflates sweep rounds and breaches `steward-intent-bar`.
- **Ignoring exempt-file boundaries or cross-boundary renames:** Keeping routine findings on `docs/findings.md` or `docs/nits/*` (`bar.exempt_review_files`), or conversely overlooking a cross-boundary rename between an exempt path and a reviewable source path, misapplies `internal/prescreens.IsPathExempt` semantics.
- **Overlooking `docs/intent.md` same-turn propagation or Rolling Release target rules:** Passing a diff that updated behavior without synchronizing `docs/intent.md` (with owner approval), `docs/how-it-works.md`, `docs/configuration.md`, `README.md`, or bundled skills — or ignoring a releasable diff aimed at `main` instead of `release/next` — lets doc/release-gate failures slip past triage.
- **Failing to escalate same-spot conflicts:** Allowing a Round 2+ fix for finding B to break or relax the test/invariant for finding A instead of rejecting the fix (`FAIL`) until both test sets pass together and the tradeoff is recorded under `"Same-spot choices"` in `docs/how-it-works.md`.

## Security & Performance Pitfalls

### Security Verification Rigor in Triage

- **Fail-Closed Containment & Filesystem Safety:** Whenever a finding or Round 2+ fix touches filesystem I/O (`internal/fsutil`, `internal/installer`, `internal/config`, `internal/skills`, `internal/findings`, `internal/nits`, `internal/delivery`, `internal/scaffoldci`), verify strict containment (`fsutil.EnsureContained`, `os.Root`, `fsutil.IsSymlinkOrJunction`, `fsutil.WriteFileAtomic`, bounded reads like `fsutil.ReadRegularUTF8Bounded`). If a bypass, symlink/NTFS-junction escape, FIFO/device hang, or unbounded read is even partially reachable, classify as **`Keep`** and require a negative regression test.
- **Zero Guard-Weakening Tolerance on Round 2+:** Reject (`FAIL`) any fix that makes a test pass by relaxing `.stewardkit.local.toml` key restrictions (must remain strictly the 8 personal/machine keys, keeping `git.default_branch`, `git.delivery_mode`, `git.merge_strategy`, and `git.blocked_staged_globs` locked out of `.stewardkit.local.toml` and ignored from user `config.toml` in Project Mode), weakening `bar.security_audit` / `bar.performance_audit` locks, weakening `secret_scan` (must stay active even when `bar.security_audit = false` and redact matched secrets across terminal, JSON, and Markdown bundles), downgrading `invalid_repo_skill` from `pause_required = true`, or weakening Gate A–E checks in `internal/skills/validate.go`.
- **Untrusted Repository Input Sanitization:** When triaging changes in `internal/skills/tailor_context.go`, `internal/sweepprep/render.go`, or CLI output renderers, verify untrusted repo content (manifests, rules, `--task` values, file names, snippets) stays sanitized (`sanitizeFact`, dynamic backtick fences, `prescreens.RedactSecretsInText`) so Markdown/HTML-comment or terminal-control injection cannot occur.
- **Pre-Release Security Audit Gate Integrity (`AGENTS.md`, `docs/intent.md` 1.16):** Never downgrade or waive any Critical, High, Medium, or Low finding during a pre-release security audit. Before cutting a release via `.github/workflows/release.yml`, a fresh independent security audit after the last fix must return **all 0s** (`0 Critical | 0 High | 0 Medium | 0 Low`).

### Performance Verification Rigor in Triage

- **Bar Regression vs. Micro-Optimization Boundary:** Keep performance findings (`Keep`) only when verified evidence demonstrates a real complexity regression (e.g., quadratic `O(N^2)` / `O(C^2)` re-scanning inside `internal/skills/validate.go`, `internal/prescreens`, or `internal/testparsers`), unbounded memory/file allocation, blocking I/O or subprocess spawns in hot loops, or RE2/scanner linear-time guarantee violations. Route minor constant-factor or stylistic micro-optimizations to `Nit` (`docs/nits/performance.md` via `stewardkit nits add --category performance`).
- **Pre-Screen & Surface-Detection Fidelity:** When triaging performance findings or fixes, verify `internal/perfspecs` (`perfspecs.LanguagePerfSpecList` / `perfspecs.LanguagePerfSpecs`, `perfspecs.ExtraSurfacePerfSpecs`, 8 Performance Audit Domains), `internal/prescreens` (`perf_prescreen`), and `internal/sweepprep` (`performance_audit_required`, `performance_domains`) honor `bar.performance_audit = false` cleanly while escalating advisory `perf_prescreen` `WARN` findings when enabled.
- **Pre-Commit Bundle & Scanner Bounds:** On Round 2+ fixes touching `internal/sweepprep/precommit.go`, `internal/skills/validate.go`, or `internal/testparsers`, verify bounded caps (such as `preCommitMaxUntrackedFiles`, `preCommitMaxUntrackedFileBytes`, `preCommitMaxUntrackedTotalBytes`, `MaxSkillReadBytes`, and constant-time lookback bounds) remain intact and race-safe under `go test -race`.

## Testing & Verification Idioms

### Mandatory Evidence Standard

Every triage disposition (`Keep`, `Open Follow-Up`, `Nit`, `Drop`) and every Round 2+ Pre-Commit Fix-Verification verdict (`PASS` / `FAIL`) must cite concrete, verifiable evidence rather than conjecture:

- **Code & Intent Citations:** Exact `path:line` references for both the defective/fixed implementation and the governing requirement in `docs/intent.md` or `AGENTS.md`.
- **Behavioral Go Tests (`tests.roots = ["."]`):** Verify that every kept finding is pinned by a Go unit/contract test (`*_test.go`) that fails before the fix and passes after it, without reading repo Markdown docs (`tests.check_doc_readers = true`). Reject doc-reading tests as Bar #5 violations.
- **Deterministic CLI & Go Verification Commands** *(verify via provided bundle / coordinator test output or read-only checks where permitted)*:
  - Full Go race-clean test suite: `go test -race -count=1 ./...`
  - Targeted package verification: `go test -race -count=1 ./internal/skills ./internal/sweepprep ./internal/findings ./internal/cli`
  - Config-matrix, orchestration-mode, security-invariants, & language-parity contracts: `go test -race -count=1 -run 'TestOrchestrationModeMatrix|TestConfigMatrix|TestSecurityAndGitInvariantsContract|TestUniversalLanguageParityContract' ./internal/cli`
  - Static Bar & pre-screens gate: `stewardkit check-bar --json`
  - Universal 1:1 `docs/tests.md` parity & doc-readers gate: `stewardkit check-tests --json` (and verify `--scaffold` was used cleanly with zero concrete test figures under `bar.no_test_figures_in_docs = true`)
  - Findings ledger integrity & follow-up threshold check: `stewardkit findings list --json` (confirm `missing_drop_reasons` is empty and inspect `open_followup_count` vs. `max_followups_before_checkin` / `followup_checkin_required`)
  - Nits inventory check: `stewardkit nits list --json`
  - Round 2+ pre-commit verification bundle generation (run by coordinator before invoking pre-commit triage): `stewardkit sweep-prep --pre-commit --out <scratchpad>`
  - Delivery preflight (Step 6): `stewardkit check-delivery --json`

### Round 2+ Pre-Commit Fix-Verification Checklist

For every kept finding from Round N before Round N+1 commit, confirm all five checks pass:

1. **1:1 Finding-to-Fix Mapping:** Exact modified lines resolve the root cause (not a narrowed special case).
2. **Whole-Class Sibling Sweep:** All sibling functions, CLI subcommands, language adapters, companion-format rules, and config-matrix modes (`subagents`/`auto`/`single-agent`, `light`/`standard`/`strict`, Project/Global/Excluded) sharing the same pattern are consistently fixed.
3. **1:1 Pinning Regression Test + `docs/tests.md` Parity:** A new or strengthened behavioral test pins the failure class, passes under `-race`, appears under its exact `### <relative/path>` heading in `docs/tests.md`, and contains zero concrete test figures in Markdown.
4. **`## Prior Findings Regression Checklist` Zero-Regression Audit:** Every prior round's closed finding listed in the `--pre-commit` bundle remains intact; no earlier fix was reverted, weakened, or conflicted at the same spot.
5. **Pre-Screen & Bar Gate Cleanliness:** Folded checks in the `--pre-commit` bundle (`protected_files`, `no_test_figures_in_docs`, `tests_parity`, `specialist_generated_at`, `repo_specialists_fresh`, `intent_propagation`, `git_hygiene`, `secret_scan`, `python_compat`, `perf_prescreen`, `dedup_prescreen`) show zero unexpected failures, zero unredacted secrets, and zero blocked staged globs (`git.blocked_staged_globs`).

## Workflow & Bar Guardrails

### Independent Findings Triage Protocol (Step 3)

1. **Read Governing Inputs First:** Inspect `.stewardkit.toml`, `AGENTS.md`, `docs/intent.md`, the frozen `stewardkit sweep-prep` handoff bundle, and every reviewer/auditor report (Code Review, Security Audit, Performance Audit, and Static Pre-Screens).
2. **Apply Hard Blockers & Scope Filters First:**
   - Immediately `Drop` any Gate E semantic English-NLP / double-negation finding (`AGENTS.md`, `docs/intent.md` 1.17) before work starts, recording the exact policy citation.
   - Immediately `Drop` findings targeting `bar.exempt_review_files` (`docs/findings.md`, `docs/nits/*`) unless a cross-boundary rename into reviewable paths occurred.
   - Verify whether any finding touching `bar.protected_files` (`docs/intent.md`) has explicit owner approval.
3. **Verify Every Remaining Claim Line-by-Line:** Open the referenced Go files and tests directly; trace callers, config precedence, and error handling; confirm whether the defect actually exists, whether it maps cleanly to one of the 7 Bar items, and whether it belongs to the current diff (`Keep`) or is genuinely out of scope (`Open Follow-Up`).
4. **Consolidate Into Failure Classes:** Merge duplicate or related findings across Code, Security, and Performance reports into a single named failure class with an explicit list of all affected sibling locations so the implementer fixes the entire class in one round.
5. **Check Follow-Up & Hygiene Thresholds:** Inspect open follow-up counts (`stewardkit findings list --json`) against `hygiene.max_followups_before_checkin` (`2`) and check for non-convergence or repeated failure classes (`hygiene.allow_overnight_loops = false`). Flag owner check-in whenever the threshold is exceeded.
6. **Emit the Structured Triage Ledger:** Do not edit `docs/findings.md` or `docs/nits/` directly during the freeze. Hand back the ledger below so the coordinator/writer records kept and follow-up items (`stewardkit findings record`), preserves every dropped item with reason (`stewardkit findings drop --id <id> --reason "<reason>"`), and routes nits (`stewardkit nits add --category <cat> --location <loc> --note "<note>"`):

| ID | Source | Disposition | Bar Category | Evidence & Code/Intent Verification | Required Class-Fix / Test / Routing Action |
| --- | --- | --- | --- | --- | --- |
| `<id>` | `Code` / `Security` / `Performance` / `Pre-Screen` | `Keep` / `Open Follow-Up` / `Nit` / `Drop` | Bar #1–#7 / `Intent N.M` / `Out-of-Bar` | Exact `file:line`, call-path trace, and `docs/intent.md` / `AGENTS.md` check | Whole-class fix scope + sibling sites + pinning test, or `nits add --category <cat>`, or mandatory `findings drop --reason` text |

### Round 2+ Pre-Commit Fix-Verification Protocol (Step 4.4)

1. **Require the `--pre-commit` Bundle:** Audit the uncommitted fix bundle generated by `stewardkit sweep-prep --pre-commit --out <scratchpad>` (containing the secret-redacted tracked/staged/untracked diff, folded Bar/pre-screen checks, `## Prior Findings Regression Checklist`, and interaction-surface refs).
2. **Verify Every Kept Finding + Sibling Surface:** Walk every kept finding from the prior triage ledger against the uncommitted diff and sibling files in `cmd/`, `internal/`, `skills/`, and `docs/`. Confirm no symptom-only patch was submitted and no new Bar issue, config-matrix gap, or safety-guard weakening was introduced.
3. **Audit `## Prior Findings Regression Checklist` & Same-Spot Conflicts:** Cross-check every prior fixed finding listed in the bundle against the new diff. If a fix collides with an earlier finding at the same code location, mark `FAIL` and require simultaneous passing test coverage for both invariants plus a `"Same-spot choices"` entry in `docs/how-it-works.md`.
4. **Emit the Explicit Round 2+ PASS/FAIL Verdict:** Never approve a commit (`PASS`) while any kept finding lacks full-class resolution, a pinning regression test, or `docs/tests.md` parity, or while any regression or weakened guard remains:

| Finding ID | Prior Class | Sibling/Caller Coverage | Pinning Test & `docs/tests.md` Parity | Prior Checklist Regression Check | Verdict | Blocking Gaps |
| --- | --- | --- | --- | --- | --- | --- |
| `<id>` | `<failure class>` | Verified sibling sites (`file:line`) | `*_test.go` test name + `docs/tests.md` heading | Clean / Re-opened `<prior-id>` / Same-spot conflict | `PASS` / `FAIL` | `None` or exact remediation required before commit |

### Standing Hard Bans & Hygiene Guardrails

- **Hard Ban Fidelity:** Never edit repository files or execute mutating git/PR commands while serving as a read-only triager; never push any post-sweep code or test edit without a fresh re-sweep; never waive independent triage or Round 2+ pre-commit fix-verification triage in `standard`/`strict` profiles; never mutate `.stewardkit/specialists/` during a frozen read-only sweep.
- **Zero-Change Exit Discipline:** If a round changes zero reviewable code or test lines (touching only `bar.exempt_review_files` such as `docs/findings.md` or `docs/nits/*`), confirm zero-change exit rather than triggering an unnecessary re-sweep.
- **No Test Figures in Docs:** Reject (`Keep` under Bar #4 or `FAIL` on Round 2+) any concrete test input, expected count/amount, or computed assertion leaked into `.md` files (`bar.no_test_figures_in_docs = true`).
- **Preserve History & Escalate Honestly:** Never delete `Dropped` findings, never silence unresolved safety concerns, and pause immediately for owner direction on protected-file changes (`docs/intent.md`), `invalid_repo_skill` events, follow-up counts exceeding `hygiene.max_followups_before_checkin`, or non-converging sweep loops.
