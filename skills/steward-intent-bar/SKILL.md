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

Use during planning, implementation, review sweeps, triage, and doc/test updates to separate valid findings from non-blocking nits and keep docs aligned with app behavior. Read `.stewardkit.toml` first — `bar`, `docs` paths, and `tests` are locked to shared config (never overridden locally).
- **Automatic Global Mode (no `.stewardkit.toml`):** Treat the user's request/ticket plus existing repo README/docs as intent, skip `docs/tests.md` parity, run `stewardkit check-tests --doc-readers-only` when checking Python test suites, and record nits in chat or the external per-repo state dir rather than inside the repo.

Related skills: `steward-init` (profiles & config), `steward-orchestrate` (orchestration & hygiene), `steward-sweep` (sweep execution).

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
5. **Non-behavioral test** — a test under `tests.roots` (honoring `tests.ignore_globs`) reading repo Markdown docs (`README.md`, `docs/*`, `AGENTS.md`) or another test file to assert wording (`tests.check_doc_readers = true`). Testing runtime text emitted by the app itself (alerts, CLI output, errors) *is* behavioral.
6. **Tests-doc parity gap** *(when `bar.require_tests_doc_parity = true`)* — test missing from `docs.tests`, stale after removal, under the wrong heading, duplicated, or misdescribed.
7. **Avoidable manual owner step** — asking the owner to run commands, edit files/env vars, log into dashboards, or copy values when automation or an agent can handle it.

### 3. Categorized Out-of-Bar Nits (`docs.nits_dir`)

Wording polish, style, speculative coverage edges, minor refactors, and DX polish are **not** findings and are never fixed unasked.
- When `docs.nits_dir` is non-empty (outside streamlined `light` ceremony), log them in **`<nits_dir>/<category>.md`** — strictly **one `.md` file per category** (`style.md`, `wording.md`, `coverage.md`, `refactor.md`, `dx.md` — never one giant `nits.md`).
- Exempt via `bar.exempt_review_files`, statuses `Open`/`Done`/`Wontfix`, never block merges, cleaned up strictly on the owner's schedule.

### 4. Optional Real Cases Only Gate (`bar.real_cases_only`)

- **Enable (`true`):** external-world, real-data, or integration-heavy domains with unbounded edge cases (financial/billing/tax engines, ETL/scrapers/third-party APIs, regulated workflows).
- **Leave off (`false`, default):** general libraries, CLIs, compilers, dev tools, and standard CRUD/UI apps where boundary tests shouldn't need external citations.

When `bar.real_cases_only = true`:
- Domain edge cases in code, tests, or findings require a verified real instance: (1) entity/subject, (2) exact dates, (3) primary/credible source (filing, spec, news, post-mortem).
- **Cite once:** beside the pinning test in `docs.tests` when `bar.require_tests_doc_parity = true`, **or** in the pinning test's docstring/comment when `bar.require_tests_doc_parity = false`.
- Remove unbacked hypotheticals ("could/might happen", doc-only claims, memory, near-matches) without asking; **never** cut core safety/intent guards (auth, isolation, halts, cutoffs, caps) as "hypothetical."

### 5. Tests, Parity, & Findings Tracking

- **Pin invariants in unit tests**, never Markdown checklists; never hand-validate outputs by eyeballing logs.
- **Zero test figures in docs (`bar.no_test_figures_in_docs = true`):** keep concrete test inputs, expected counts/amounts, and computed comparisons out of `.md` files (app config defaults are not test figures).
- **Opt-in 1:1 `docs.tests` parity (`bar.require_tests_doc_parity`):** `stewardkit check-tests` statically parses all supported languages (run `stewardkit check-tests --help`), always runs when invoked directly, and warns (`unsupported_lang`) on unsupported repos. When enabled, group `docs.tests` by behavioral category + `### <relative/path>` and update it in the same change.
- **`docs.findings`:** keep overview tables current using `docs.timezone` (`local` = local TZ, fallback `UTC`) and `docs.clock_format`, edited by a Technical Writer outside review freezes. Preserve rejected items marked **`Dropped`** with reasons; edits touching only `bar.exempt_review_files` never re-trigger sweeps.

## Pitfalls

- **Fixing nits unasked or creating one `nits.md`:** split non-bar notes into `<nits_dir>/<category>.md` for owner-scheduled cleanup.
- **Leaking test figures into `.md` or writing doc-reading tests:** assert behavior and figures in unit tests only.
- **Misapplying `real_cases_only` or bypassing owner locks:** drop hypotheticals, keep safety/intent guards, and get approval before editing `bar.protected_files`.
- **Erasing `Dropped` history or editing during review freeze:** keep dropped reasons and wait until reviews end before updating `docs.findings`/`docs.nits_dir`.

## Verification

1. Every kept finding maps to one of the 7 Bar items (with entity/dates/source in `docs.tests` or test docstring/comment when `bar.real_cases_only = true`).
2. `docs.intent` changes are propagated to `README.md`, `docs.how_it_works`, and comments in the same turn.
3. When `bar.require_tests_doc_parity = true`, `stewardkit check-tests` reports `missing=0`, `extra=0`, `wrong_section=0`, `duplicates=0`, `doc_readers=0`, with categorized headings and zero leaked test figures.
4. `docs.findings` uses configured timezone/clock format, keeps `Dropped` items with reasons, and nits live only under `<nits_dir>/<category>.md`.
