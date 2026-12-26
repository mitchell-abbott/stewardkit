---
name: steward-intent-bar
description: >-
  Defines owner intent authority, The Bar for valid findings, categorized nits
  under docs.nits_dir, optional bar.real_cases_only gate, test/doc parity
  standards, protected-file locks, and findings tracking. Use during planning,
  reviews, triage, and doc or test updates.
---

# Intent Authority, The Bar, and Test/Doc Standards

## When to use

Use during planning, coding, sweeps, triage, and doc/test updates to separate findings from nits and align docs with behavior. Read `.stewardkit.toml` first (`bar`, `docs` paths, and `tests` stay locked to shared config).
- **Global Mode (no `.stewardkit.toml`):** Treat the user's request/ticket + existing repo README/docs as intent, skip `docs/tests.md` parity, run `stewardkit check-bar` or `check-tests --doc-readers-only` across all 27 supported languages, and log nits in chat or external state dir (never in-repo).

Related: `steward-init`, `steward-orchestrate`, `steward-sweep`, `steward-simplify`.

## Procedure

### 1. Owner Intent & Protected-File Lock

- **`docs.intent` is source of truth:** any gap between code/tests and `docs.intent` is a valid finding.
- **Same-turn propagation:** when an owner decision changes in `docs.intent`, update every repo location stating it (`README.md`, `docs.how_it_works`, comments) in the same turn with `(Owner, intent N.M)` vs. `(Default)` tags.
- **Owner-approval lock (`bar.protected_files`):** never narrow a rule, alter owner quotes/attributions, or mark a protected item `Dropped` without showing exact wording and receiving explicit owner approval.

### 2. The Bar (The ONLY Valid Findings)

An issue is a finding **only** if it matches one of these 7 items:
1. **Bug** — wrong logic, broken state, wrong output, data corruption, or anything skewing downstream behavior/evaluation.
2. **Bad alert** — wrong, misleading, noisy, or high-volume alert/notification.
3. **Bypassed safety/security rule** — weakened auth, isolation, halts, cutoffs, caps, or deploy guards.
4. **Incorrect docs** — docs contradicting actual behavior, config, CLI flags, or `docs.intent`.
5. **Non-behavioral test** — a test under `tests.roots` (honoring `tests.ignore_globs`) reading repo Markdown docs (`README.md`, `docs/*`, `AGENTS.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `SECURITY.md`, etc.), skill/instruction files (`skills/*/SKILL.md`, `.github/copilot-instructions.md`, `.github/instructions/*.md`, `.junie/guidelines.md`, `.cursor/rules/*.mdc`), or a sibling test file across any of the 27 supported languages to assert wording (`tests.check_doc_readers = true`; self-reads and synthetic `testdata`/`fixtures`/`__fixtures__` or temp fixtures excluded). Testing runtime text emitted by the app itself (alerts, CLI output, errors) *is* behavioral.
6. **Tests-doc parity gap** *(when `bar.require_tests_doc_parity = true`)* — test missing from `docs.tests`, stale after removal, under the wrong heading, duplicated, or misdescribed.
7. **Avoidable manual owner step** — asking the owner to run commands, edit files/env vars, log into dashboards, or copy values when automation or an agent can handle it.

- **Whole-class finding scope & Fix-by-Class:** A valid class-level finding (path normalization, containment, validation, redaction, parsing, auth/guard/error checks) spans **every** affected sibling sink/caller in the touched package/subsystem — never 1 hunk in isolation. Reviewers MUST enumerate all affected sibling sites upfront, triagers verify the sibling inventory before Step 4, and fix rounds MUST run a package/surface-wide sibling-sink audit FIRST and return a **`Sibling-Class Coverage Table`** (`Sink / File:Line | Status: Fixed / Already Covered / N/A + proof`) verified fail-closed by Pre-Commit Fix-Verification Triage (`--siblings-checked <N>` or `--sibling-scope-note "<reason>"`).
- **Declared guardrail boundaries (out-of-bar):** Static defense-in-depth guardrails must declare their static-vs-runtime threat-model boundary in `docs.intent`; out-of-boundary adversarial runtime-indirection or heuristic-obfuscation claims are **out-of-bar** (drop before starting work) unless the owner explicitly expands scope.

### 3. Categorized Out-of-Bar Nits (`docs.nits_dir`)

Wording, style, speculative coverage, minor refactors, and DX polish are **not** findings and never fixed unasked.
- **Primary CLI path:** When `docs.nits_dir` is set (non-`light`) or in Global Mode, log nits deterministically via **`stewardkit nits add --category <cat> --location <loc> --note "<note>"`** (handles configured timestamps, GFM pipe/backtick escaping, auto-header creation, open-row fingerprint deduplication by default—overridable via `--allow-duplicate`—and Global `chat`/`external` zero-footprint routing; pass **`--no-new-nits`** during a nit-clearing sweep so adding new nits fails closed). *(Fallback if CLI is unavailable: append manually to `<nits_dir>/<category>.md`, one `.md` per category—`style`, `wording`, `coverage`, `refactor`, `dx`, never one `nits.md`—with statuses `Open`/`Resolved`/`Done`/`Closed (by design)`/`Wontfix`.)*
- Exempt via `bar.exempt_review_files`, never block merges, cleaned on owner schedule; advisory `dedup_prescreen` warnings remain `WARN`-only and non-blocking (never expanding the 7-item Bar or escalating `performance_audit_required`), automatically feed `simplify_triggers` (`simplify_required = true`) for diff-scoped simplification in `sweep-prep` when `simplify.auto_sweep = true` (default in `standard`/`strict`), and route to `docs/nits/refactor.md` (`stewardkit nits add --category refactor`) or an explicit `steward-simplify` pass when `simplify.auto_sweep = false` (or for deferred/non-blocking refactor ideas); inspect categorized inventory deterministically with **`stewardkit nits list`** (`--status`, `--category`, `--unlinked`, `--include-archive`, `--json`), resolve/close entries atomically with **`stewardkit nits resolve <id-or-fingerprint> [--category <cat>] [--status Resolved|Closed] [--issue <ref>] [--note "<note>"]`**, audit structural hygiene with **`stewardkit nits lint [--strict]`**, and archive resolved/closed rows with **`stewardkit nits archive [--category <cat>]`** (`<nits_dir>/archive/<category>.md`).

### 4. Optional Real Cases Only Gate (`bar.real_cases_only`)

- **Enable (`true`):** real-data/integration-heavy domains with unbounded edges (finance/billing/tax, ETL/scrapers/third-party APIs, regulated flows).
- **Leave off (`false`, default):** general libraries, CLIs, compilers, dev tools, and CRUD/UI apps where boundary tests need no external citations.

When `bar.real_cases_only = true`:
- Domain edge cases in code, tests, or findings require a verified real instance: (1) entity/subject, (2) exact dates, (3) primary/credible source (filing, spec, news, post-mortem).
- **Cite once:** beside the pinning test in `docs.tests` (if `bar.require_tests_doc_parity = true`) or in its docstring/comment (if `false`).
- Remove unbacked hypotheticals ("could/might happen", doc-only claims, memory, near-matches) without asking; **never** cut core safety/intent guards (auth, isolation, halts, cutoffs, caps) as "hypothetical."

### 5. Tests, Parity, & Findings Tracking

- **Pin invariants in unit tests**, never Markdown checklists; never hand-validate outputs by eyeballing logs.
- **`stewardkit check-bar`:** enforces `bar.protected_files` (`--allow-protected` with approval), `bar.blocked_new_globs`, `bar.ratchet_no_growth_globs`, 27-language `tests.check_doc_readers`, `bar.no_test_figures_in_docs`, `specialist_generated_at`, `repo_specialists_fresh`, `intent_propagation`, `git_hygiene`, `global_zero_footprint`, `unconfirmed_intent`, `real_cases_only`, `findings_hygiene`, and `nits_hygiene` (Project/Global).
- **Zero test figures in docs (`bar.no_test_figures_in_docs = true`):** keep concrete test inputs, expected counts/amounts, and computed comparisons out of `.md` files (config defaults are not test figures).
- **Opt-in 1:1 `docs.tests` parity (`bar.require_tests_doc_parity`):** `stewardkit check-tests` parses all 27 supported languages (`--help`), always runs directly, and warns (`unsupported_lang`) on unsupported repos. When enabled, run **`stewardkit check-tests --scaffold`** to emit copy-paste-ready `### <relative/path>` Markdown stubs in exact source-file order (zero concrete test figures), replace each placeholder with a concise behavioral description in the same change, and verify with `stewardkit check-tests` *(fallback if CLI is unavailable: maintain `### <relative/path>` sections manually by category)*.
- **`docs.findings`:** Manage and inspect via **`stewardkit findings {record,drop,complete,archive,list}`** (`list` deterministically reports open/closed/dropped/follow-up counts, `followup_checkin_required` against `hygiene.max_followups_before_checkin`, and missing-reason `Dropped` alerts; `complete` clears non-dropped active branch rows by default while preserving `Dropped` rows verbatim—pass `--keep-active` to opt out; mutating updates run outside review freezes, enforcing configured `docs.timezone`/`docs.clock_format` timestamps, GFM escaping, non-deletion of `Dropped` rows with mandatory `--reason`, single-file vs. per-branch `<branch-slug>.md` storage, and Global `chat`/`external` zero-footprint routing; fallback if CLI is unavailable: have a `documentation` specialist (or Documentation phase) edit `docs.findings` manually preserving `Dropped` rows + reasons). Edits touching only `bar.exempt_review_files` never re-trigger sweeps.

## Pitfalls

- **Fixing nits unasked or creating one `nits.md`:** split non-bar notes into `<nits_dir>/<category>.md` for owner-scheduled cleanup.
- **Leaking test figures into `.md` or writing doc-reading tests:** assert behavior and figures in unit tests only.
- **Misapplying `real_cases_only` or bypassing owner locks:** drop hypotheticals, keep safety/intent guards, and get approval before editing `bar.protected_files`.
- **Single-hunk class findings or partial fixes:** never report or patch only 1 hunk of a class-level defect while leaving identical sibling sinks/callers in the package/subsystem for the next round; enumerate all affected sibling sites and return a `Sibling-Class Coverage Table` on fix rounds.
- **Erasing `Dropped` history or editing during review freeze:** keep dropped reasons and wait until reviews end before updating `docs.findings`/`docs.nits_dir`.

## Verification

1. Every kept finding maps to one of the 7 Bar items (with entity/dates/source in `docs.tests` or test docstring/comment when `bar.real_cases_only = true`), spans every affected sibling sink/caller in the touched package/subsystem, and is backed by a `Sibling-Class Coverage Table` on fix rounds.
2. `docs.intent` changes are propagated to `README.md`, `docs.how_it_works`, and comments in the same turn.
3. `stewardkit check-bar` passes (`protected_files`, universal 27-language `doc_readers`, `no_test_figures_in_docs`, `specialist_generated_at`, `repo_specialists_fresh`, `intent_propagation`, `findings_hygiene`, `nits_hygiene`); when `bar.require_tests_doc_parity = true`, `stewardkit check-tests` also reports `0` parity/doc-reader gaps.
4. `docs.findings` uses configured timezone/clock format, keeps `Dropped` items with reasons, and nits live under `<nits_dir>/[archive/]<category>.md`.
