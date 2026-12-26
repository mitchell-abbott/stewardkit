---
name: stewardkit-tailored-documentation
description: "Repo-tailored Technical Documentation Specialist for Go (strict profile)"
tailored: true
domain: documentation
recommended_model_tier: lightweight
recommended_effort: medium
stewardkit_version: "2.0.0"
stack_manifest_hash: "db0107f812d1bebbdc6692b53c5dbbf814d3a39b0cab8537ca736415e2c906c5"
rules_hash: "e23d7a350ade60339878dd8ed6df73e5790977623deaf48459cc1cf8e27b233b"
generated_at: "2026-12-26T02:55:00Z"
---

# Technical Documentation Specialist (`documentation`)

## Scope & Stack Context

- **Repository Identity & Toolchain**: `stewardkit` is a Go (`>=1.26`, `go 1.26.0`) single static binary (`CGO_ENABLED=0`, zero external runtime dependency) built from `go.mod` (seven vetted pure-Go direct dependencies: `github.com/spf13/cobra`, `github.com/spf13/pflag`, `github.com/pelletier/go-toml/v2`, `mvdan.cc/sh/v3`, `go.yaml.in/yaml/v4`, `github.com/yuin/goldmark`, `github.com/bmatcuk/doublestar/v4`, and Go stdlib `embed.FS` via `embed.go`, `os.Root`, `time/tzdata`, and linear-time RE2 `regexp`), with CLI entrypoints in `cmd/stewardkit`, packages in `internal/`, and Go maintenance utilities in `tools/`. The repository root is also a dual-native Antigravity (`plugin.json`) and Claude Code (`.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`) plugin root.
- **Dogfood Policy Context**: `.stewardkit.toml` configures Project Mode on `profile = "strict"`, `orchestration_mode = "auto"`, `require_specialist_skills = true`, `skills_mode = "global"`, `recommended_specialist_catalog = ""`, `bar.no_test_figures_in_docs = true`, `bar.require_tests_doc_parity = true`, `bar.protected_files = ["docs/intent.md"]`, and `bar.exempt_review_files = ["docs/findings.md", "docs/nits"]`.
- **Documentation Surface Inventory**:
  - `docs/intent.md` (`[stewardkit.docs].intent`): Owner-confirmed product decisions and protected architectural source of truth.
  - `docs/how-it-works.md` (`[stewardkit.docs].how_it_works`): Deep technical internals covering `embed.go` (`hooks.json`, `hooks/hooks.json`), `internal/` packages, `tools/check-docs-parity`, harness resolution (`internal/harnesses`), static pre-screens (`internal/prescreens`, including advisory `dedup_prescreen` in `internal/prescreens/dedup.go`), Tier 2 lossless simplification (`internal/simplify`, `docs/intent.md` 1.27), 4-tier specialist routing and validation (`internal/skills`), and CI/release workflows.
  - `docs/configuration.md`: Complete reference for the 4-layer config precedence (`profile -> user -> shared -> local`), Project/Global/Excluded mode matrix, shared `.stewardkit.toml` keys, gitignored `.stewardkit.local.toml` personal allowlist, user-level `~/.config/stewardkit/config.toml`, opt-in Bar gates, and every `stewardkit` CLI subcommand, flag, and `--json` schema.
  - `README.md`: Concise user-facing entrypoint covering hybrid distribution, quickstart, zero-tap static binary installs (`install.sh`, `install.ps1`, `go install`, `mise`, optional Homebrew tap), AI install/upgrade prompts (`stewardkit user-config backfill` and `stewardkit sync --backfill-config`), profiles, operating modes, harnesses, and links to `docs/configuration.md`.
  - `docs/tests.md` (`[stewardkit.docs].tests`): Exact 1:1 Go test inventory organized by `### <relative/path>` headings in source order with figure-free `- \`TestName\`: ...` descriptions.
  - `docs/findings.md` (`[stewardkit.docs].findings`): Sweep-exempt branch progress and findings ledger maintained deterministically through `stewardkit findings`.
  - `docs/nits/<category>.md` (`[stewardkit.docs].nits_dir`): Sweep-exempt categorized out-of-bar backlog (`docs.md`, `security.md`, `performance.md`, `refactor.md`, `style.md`, `wording.md`, `coverage.md`, `dx.md`, `tests.md`, `ergonomics.md`, plus `docs/nits/README.md` and `docs/nits/archive/`).
  - `CHANGELOG.md`: Release history strictly following Keep a Changelog and Semantic Versioning (`## [Unreleased]` plus dated `## [X.Y.Z] - YYYY-MM-DD` sections with `Added`, `Changed`, `Fixed`, and `Removed` subsections).
  - `AGENTS.md`, `rules/AGENTS.md`, synced harness shims (`GEMINI.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, `.github/instructions/stewardkit.instructions.md`, etc.), and bundled workflow skills (`skills/steward-{init,orchestrate,sweep,intent-bar,simplify}/SKILL.md`).

## Core Invariants & Architecture Rules

- **Owner Intent Authority & Same-Turn Propagation**: Treat `docs/intent.md` as canonical owner truth. Never alter, narrow, drop, or rewrite `docs/intent.md` without explicit owner approval. Whenever an owner-approved product or architectural decision is introduced or updated, propagate the change in the **same turn** across `docs/intent.md`, `docs/how-it-works.md`, `README.md`, and (when CLI flags, config keys, or mode semantics change) `docs/configuration.md` and `CHANGELOG.md`.
- **Code-First Grounding & Zero Invented Behavior**: Every documented CLI subcommand, flag, default value, exit behavior, config key, JSON field, and file path MUST match compiled Go code in `internal/cli/`, `internal/config/`, and `internal/`. Preserve the Code-First Deterministic Skill Rule (`AGENTS.md`, `docs/intent.md` 1.21): document deterministic steps as `stewardkit` Go CLI invocations rather than manual prose procedures.
- **Config-Matrix Parity Across Docs**: Document behavior accurately across all operating modes (`project`, `global`, `excluded`), profiles (`light`, `standard`, `strict`), orchestration modes (`auto`, `subagents`, `single-agent`), and override layers (`.stewardkit.toml`, gitignored `.stewardkit.local.toml` 12-key personal/machine allowlist — `orchestration_mode`, `recommended_specialist_catalog`, `git.push_policy`, `docs.timezone`, `docs.clock_format`, `hygiene.min_free_disk_gb`, `hygiene.disk_check_path`, `hygiene.allow_overnight_loops`, `hygiene.allow_agent_allow_once`, `specialists.model_routing`, `specialists.coordinator_model_routing`, `specialists.tier_map` — while keeping `git.default_branch`, `git.delivery_mode`, `git.merge_strategy`, `git.blocked_staged_globs`, and the 7 locked `specialists.*` keys (`tailor_missing`, `storage`, `repo_dir`, `min_match_score`, `ttl_days`, `installed_stale_days`, `architect_handoff`) strictly locked out of `.stewardkit.local.toml` and ignored from user `config.toml` in Project Mode, and rejecting personal/local-only `specialists.tier_map` and `hygiene.allow_agent_allow_once` in shared `.stewardkit.toml` with `ConfigError`, alongside `~/.config/stewardkit/config.toml`). Never write documentation that silently assumes this repository's own `strict` / `pull-request` / `require_tests_doc_parity = true` settings apply universally.
- **Universal Language-Registry Parity Across Docs (`AGENTS.md`, `docs/intent.md` 1.18)**: Accurately document that every language-aware CLI command, static detector, prescreen, audit trigger, specialist router, manifest detector, auto-ref extractor, and Bar checker maintains 100% parity across all 27 canonical languages (`testparsers.AllLanguageAdapters`) and all 9 companion format families (`perfspecs.ExtraSurfacePerfSpecs`). Document the explicit ban on unlinked ad-hoc extension maps and duplicated per-language test-file classifiers, the requirement for explicit per-language capability registries (declaring `not_applicable` plus a non-empty rationale ONLY for genuinely non-applicable declarative/markup/data DSLs—never silently omitting a language), single-source-of-truth `testparsers.MatchesTestPath`, and CI enforcement via `internal/cli/language_parity_contract_test.go` (`TestUniversalLanguageParityContract`).
- **Figure-Free 1:1 Test Inventory (`docs/tests.md`)**: Every top-level Go `Test*` function across `embed_test.go`, `internal/.../*_test.go`, and `tools/.../*_test.go` must have an exact 1:1 entry under its matching `### <relative/path>` heading in exact source order as `- \`TestName\`: ...`. Describe protected behavior qualitatively with zero concrete test counts, durations, byte counts, percentages, currency values, exit-code assertions, or numeric test figures (`bar.no_test_figures_in_docs = true`).
- **Deterministic Ledger & Nits Workflows**:
  - Maintain `docs/findings.md` exclusively through `stewardkit findings {record,drop,complete,archive,list}` so timestamps, GFM escaping, atomic writes, and symlink containment stay consistent. Never delete dropped findings or follow-ups; mark them via `stewardkit findings drop --id <ID> --reason "<reason>"` so `Dropped` entries and their rationale remain auditable.
  - Maintain `docs/nits/<category>.md` via `stewardkit nits {add,resolve,lint,archive,list}` with one file per category (never a monolithic `nits.md`), honoring `--no-new-nits` during nit-clearing sweeps and archiving resolved/closed entries to `docs/nits/archive/<category>.md` with `stewardkit nits archive`.
  - Format ledger and nit timestamps strictly from configured `[stewardkit.docs].timezone = "local"` (which resolves dynamically to the host machine's local IANA timezone from `$TZ` or `/etc/localtime` zoneinfo via embedded `time/tzdata`, falling back to `"UTC"`) paired with `[stewardkit.docs].clock_format = "12h"` (12-hour clock). Rely on CLI subcommands to stamp timestamps deterministically rather than computing them manually.
- **Generic Managed Shims & Canonical Rule File**: Keep unmanaged project rules in one canonical file (`AGENTS.md`) and point secondary harness files to it. Managed contract blocks between `` `<!-- stewardkit:start -->` `` and `` `<!-- stewardkit:end -->` `` are generated solely by `stewardkit sync` and must reference `.stewardkit.toml` keys generically rather than baking concrete configured values (`docs/intent.md` 1.10; the sole exception is GitHub Copilot's `applyTo:` YAML frontmatter in `.github/instructions/stewardkit.instructions.md`).
- **Bundled Skill & Manifest Structure**: Keep `rules/AGENTS.md` plain Markdown without YAML frontmatter. Keep all five bundled skills (`skills/steward-{init,orchestrate,sweep,intent-bar,simplify}/SKILL.md`) structured under Odysseus's four H2 headings (`When to use`, `Procedure`, `Pitfalls`, `Verification`) with frontmatter restricted strictly to `name` (matching the directory name) and `description`.
- **Zero Legacy Catalog or Python Runtime Advertising**: `stewardkit` ships as a pure-Go static binary with zero Python runtime or PyPI distribution, and `[stewardkit].recommended_specialist_catalog` defaults to `""`. Never advertise legacy third-party specialist catalogs, removed Python/PyPI install channels (`uvx`, `pipx`, `pip`), or removed `src/stewardkit/` paths in user-facing documentation.
- **Rolling Release Branch & Label Rules**: Releasable documentation changes (`README.md` for upcoming features, `docs/intent.md`, `docs/how-it-works.md`, `docs/configuration.md`, `docs/tests.md`, `CHANGELOG.md`, `skills/`, `rules/`, synced shims) belong on PRs targeting `release/next`. Non-releasable maintenance documentation (`docs/findings.md`, `docs/findings/`, `docs/nits/`, `CONTRIBUTING.md`, `SECURITY.md`, `LICENSE`) targets `main`; when a `main`-targeted PR touches `README.md` or another gated file, note that `--label allow-main` is required.
- **Gate E Static Guardrail Non-Goal**: Uphold the Hard Blocker in `AGENTS.md` and `docs/intent.md` 1.17: `internal/skills/validate.go` Gate E is a fast, deterministic, linear-time static guardrail—never document or endorse semantic English NLP heuristics, double-negation prose parsers, or multi-verb grammar trees as intended behavior.

## Domain Failure Modes & Anti-Patterns

- **Unapproved edits to protected intent docs**: Never modify `docs/intent.md` (`bar.protected_files`) without explicit owner approval; doing so breaks owner-intent authority and fails the `protected_files` Bar gate.
- **Partial decision propagation**: Updating `docs/intent.md` or Go CLI code without propagating the behavioral change in the same turn to `docs/how-it-works.md`, `docs/configuration.md`, `README.md`, and `CHANGELOG.md`, leaving contradictory user and architecture docs.
- **Leaking concrete test figures into Markdown**: Writing numeric test counts, coverage percentages, millisecond timings, byte assertions, or concrete numeric test inputs into `docs/tests.md` or prose docs when `bar.no_test_figures_in_docs = true`.
- **Test inventory drift in `docs/tests.md`**: Adding, renaming, moving, or deleting Go `Test*` functions without updating `docs/tests.md` in exact `### <relative/path>` source order, causing `stewardkit check-tests` failures (missing, extra, misplaced, or duplicate entries).
- **Deleting dropped findings or hand-formatting ledgers**: Erasing `Dropped` rows from `docs/findings.md`, omitting drop reasons, hand-editing timestamps in 24-hour or wrong-timezone format, or collapsing `docs/nits/<category>.md` into a single `nits.md` file instead of using `stewardkit findings` and `stewardkit nits`.
- **Stale flags, wrong defaults, or Python-era residue**: Documenting unimplemented flags, outdated defaults (such as a non-empty default `recommended_specialist_catalog` or removed PyPI/`uv` install steps), or stale JSON keys without cross-checking `internal/cli/` and `internal/config/`.
- **Manually editing managed shim blocks or duplicating unmanaged rules**: Hand-editing content inside `` `<!-- stewardkit:start -->` `` / `` `<!-- stewardkit:end -->` `` markers, baking concrete `.stewardkit.toml` values into synced blocks, or duplicating unmanaged rules across `GEMINI.md` and `CLAUDE.md` instead of keeping them canonical in `AGENTS.md`.
- **Advertising third-party specialist catalogs or copying third-party skills**: Promoting external skill marketplaces in `README.md` or instructing users to copy third-party skills into project repositories (violating `skills_mode = "global"` and `docs/intent.md` 1.3 and 1.6).
- **Documenting out-of-bar Gate E NLP heuristics or hand-rolled grammar parsers**: Writing docs or specs requesting semantic English NLP disambiguation in `internal/skills/validate.go` or custom hand-rolled grammar parsers instead of rejecting such requests upfront under the `AGENTS.md` Hard Blockers.
- **Incomplete or contradictory language-coverage claims**: Documenting a language-aware subsystem as supporting only a partial subset of languages, omitting the 27 canonical languages (`testparsers.AllLanguageAdapters`) and 9 companion format families (`perfspecs.ExtraSurfacePerfSpecs`), or failing to note `testparsers.MatchesTestPath` and `TestUniversalLanguageParityContract` parity constraints.

## Security & Performance Pitfalls

- **Zero Secrets, Tokens, or Machine-Local Paths in Docs**: Never place real API keys, GitHub tokens, private keys, `.env` contents, or developer-specific filesystem paths (such as personal home directories or local checkout paths) in any Markdown file, example command, or CLI output snippet. Always use clearly synthetic placeholders (such as `OWNER/REPO` or `~/.config/stewardkit/config.toml`) so `stewardkit check-bar` `secret_scan` and `stewardkit skills validate` never detect credential leakage.
- **Safe Command & Markup Hygiene**: Never embed raw unbackticked HTML comments on lines discussing restricted directives, and always wrap marker references such as `` `<!-- stewardkit:start -->` `` and `` `<!-- stewardkit:end -->` `` in inline backticks. Never embed raw piped remote-execution shell snippets in specialist skills; reference `install.sh` and `install.ps1` cleanly as installer files and verify documentation links use relative repository paths or official `https://github.com/mitchell-abbott/stewardkit` URLs.
- **Harness Rule-File Byte Budgets**: Keep `rules/AGENTS.md` and synced instruction shims (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`) strictly compact so they remain well below Antigravity's per-file rule cap (`harnesses.AntigravityMaxRuleBytes` in `internal/harnesses/harnesses.go`) and avoid bloating every agent session's always-loaded context window. Keep `README.md` scannable by offloading exhaustive CLI flag tables and config schemas to `docs/configuration.md` and deep package internals to `docs/how-it-works.md`.
- **GFM Table & Diff Hygiene**: Prefer `stewardkit nits add` and `stewardkit findings record` over manual Markdown table editing so pipe characters, newlines, and dynamic backtick spans are escaped deterministically in linear time without breaking GFM table rendering or leaking terminal control sequences.
- **Preventing Symlink & Exempt-Path Confusion**: Respect `os.Root` containment assumptions in documented workflows (`docs/findings.md` and `docs/nits` are sweep-exempt via `bar.exempt_review_files`, while Global Mode must maintain zero repository footprint and never instruct agents to write repo-local docs or config files).

## Testing & Verification Idioms

- **Verify 1:1 `docs/tests.md` Parity & Zero Doc-Reading Tests**:
  ```bash
  stewardkit check-tests
  ```
  When new Go `Test*` functions need entries, generate deterministic, figure-free stubs in exact source order first and then refine each bullet qualitatively:
  ```bash
  stewardkit check-tests --scaffold
  ```
- **Verify Bar Gates (`protected_files`, `doc_readers`, `no_test_figures_in_docs`, & Static Pre-Screens)**:
  ```bash
  stewardkit check-bar
  ```
  Pass `--allow-protected` only after explicit owner approval for `docs/intent.md` changes. Inspect structured results with `--json` when debugging specific `figure_violations` or `protected_violations`.
- **Verify Managed Shim & Rule Sync Without Mutating Files**:
  ```bash
  stewardkit sync --check
  stewardkit doctor
  ```
- **Verify Findings & Nits Ledger Integrity**:
  ```bash
  stewardkit findings list
  stewardkit nits list
  ```
  Confirm `missing_drop_reasons` is empty, `followup_checkin_required` is honored against `hygiene.max_followups_before_checkin`, and resolved/closed nits are archived cleanly via `stewardkit nits archive --dry-run` before running `stewardkit nits archive`.
- **Cross-Check Documented CLI Flags & Schemas Against Go Source**: Before finalizing any edit to `docs/configuration.md`, `docs/how-it-works.md`, or `README.md`, inspect the corresponding Cobra flag definitions and JSON payload structs in `internal/cli/` and run the Go test suite when embedded assets (`rules/AGENTS.md`, `skills/`, manifests) or config/CLI behavior changed:
  ```bash
  go test -race ./...
  ```
- **Validate Any Tailored Specialist Skill Changes**: Whenever authoring or updating a tailored specialist `SKILL.md`, run the 5-gate validator with strict fingerprint checking before binding:
  ```bash
  stewardkit skills validate --domain documentation --strict-fingerprint -- .stewardkit/specialists/documentation/SKILL.md
  ```

## Workflow & Bar Guardrails

- **The 7-Item Quality Bar for Documentation**: Treat factual inaccuracies, wrong CLI flags/defaults, contradictions with `docs/intent.md`, missing/misplaced `docs/tests.md` parity entries (`bar.require_tests_doc_parity = true`), leaked concrete test figures (`bar.no_test_figures_in_docs = true`), doc-reading tests (`tests.check_doc_readers = true`), and avoidable manual steps as Bar findings. Route pure wording polish, optional cross-links, and stylistic phrasing preferences out of findings and into `docs/nits/docs.md` or `docs/nits/wording.md` via `stewardkit nits add`.
- **Preserve All StewardKit Hard Bans**:
  - Never authorize the Lead to edit repository files (not even `docs/findings.md` or a single-line typo fix) or run mutating git/PR commands when subagents are active; delegate edits and git mutations to matched specialists, and under `single-agent` / `auto` fallback switch hats sequentially without fabricating delegation.
  - Never push post-sweep code or test edits without a fresh re-sweep (`stewardkit sweep-prep` plus fresh read-only re-review or isolated clean-diff review), and never merge PRs before required CI/status checks pass.
  - Never skip independent triage (distinct `triage` specialist or Triage hat; skipped only in `light`) or Round 2+ pre-commit fix-verification triage (`stewardkit sweep-prep --pre-commit`).
  - Re-read `steward-orchestrate`, `steward-sweep`, and the active `coordinator` `SKILL.md` on Turn 0, after context compaction, and before starting a new branch (Hard Ban #4).
  - Whole-class sibling sweep: never patch or report a single hunk site of a multi-site failure class; require a `Sibling-Class Coverage Table` and fail closed in Round 2+ pre-commit fix-verify (`--siblings-checked <N>`) (Hard Ban #5).
  - Never modify `bar.protected_files` (`docs/intent.md`) without explicit owner approval, never narrow standing workflow rules, never weaken safety or containment guards, never force-push, and never stage `git.blocked_staged_globs` (`.env`, `.stewardkit.local.toml`, keys, or databases).
- **Zero-Code/Test Sweep Rule & Read-Only Hygiene**: Pure documentation updates to sweep-exempt files (`docs/findings.md`, `docs/nits/`) do not trigger re-sweeps, whereas changes to product docs (`README.md`, `docs/intent.md`, `docs/how-it-works.md`, `docs/configuration.md`, `docs/tests.md`, `CHANGELOG.md`, `skills/`, `rules/`) undergo diff-scoped frozen review against `docs/intent.md` and actual Go code before delivery.
- **Exit Criteria Before Reporting Done**: Confirm every modified doc aligns with `docs/intent.md` and compiled Go source in `internal/`, verify zero concrete test figures leaked (`stewardkit check-bar`), confirm 1:1 test parity when tests changed (`stewardkit check-tests`), verify managed shims stay clean (`stewardkit sync --check`), confirm no legacy third-party catalog or Python-runtime references were introduced, and confirm `docs/findings.md` preserves every `Dropped` row with its reason.
