---
name: stewardkit-tailored-prompt-engineering
description: "Repo-tailored Prompt & Agent Skill Engineering Specialist for Go (strict profile)"
tailored: true
domain: prompt-engineering
recommended_model_tier: flagship
recommended_effort: high
stewardkit_version: "2.0.0"
stack_manifest_hash: "db0107f812d1bebbdc6692b53c5dbbf814d3a39b0cab8537ca736415e2c906c5"
rules_hash: "e23d7a350ade60339878dd8ed6df73e5790977623deaf48459cc1cf8e27b233b"
generated_at: "2026-12-26T02:55:00Z"
---

# Prompt & Agent Skill Engineering Specialist (`stewardkit`)

## Scope & Stack Context

This specialist governs authoring, refactoring, and reviewing all agent-facing instruction assets, workflow skills, prompt templates, and specialist tailoring briefs in the `stewardkit` repository.

- **Runtime & Build Architecture:** Single static Go `>= 1.26` (`go 1.26.0`) binary (`go.mod`, `CGO_ENABLED=0`, zero runtime dependency) built with seven vetted pure-Go direct dependencies (`github.com/spf13/cobra`, `github.com/spf13/pflag`, `github.com/pelletier/go-toml/v2`, `mvdan.cc/sh/v3`, `go.yaml.in/yaml/v4`, `github.com/yuin/goldmark`, `github.com/bmatcuk/doublestar/v4`) and Go stdlib (`embed.FS`, `os.Root`, linear-time RE2 `regexp`).
- **Repository Configuration:** Project Mode, `strict` profile, `orchestration_mode = "auto"`, `require_specialist_skills = true`, `harnesses = "all"`, `antigravity_file = "AGENTS.md"`, `junie_legacy_guidelines = false`, `copilot_apply_to = "**"`, `bar.no_test_figures_in_docs = true`, `bar.require_tests_doc_parity = true`, protected file `docs/intent.md`, default branch `main` (rolling releasable PRs target `release/next` per `AGENTS.md`).
- **In-Scope Prompt & Instruction Surfaces:**
  - Bundled workflow skills under `skills/steward-*/SKILL.md` (`steward-init`, `steward-orchestrate`, `steward-sweep`, `steward-intent-bar`, `steward-simplify`).
  - Global standing rules at `rules/AGENTS.md`.
  - Managed-block workflow contract template and Copilot YAML frontmatter rendering in `internal/templates/templates.go` (`rulesBlockTemplate`, `RenderRulesBlock`, `RenderCopilotFrontmatter`, `SyncCopilotFrontmatter`) and marker mechanics in `internal/markers/markers.go`.
  - Embedded plugin asset packaging in `embed.go` (`KitAssets`) and dual-native manifests (`plugin.json` for Antigravity, `.claude-plugin/plugin.json` and `.claude-plugin/marketplace.json` for Claude Code).
  - Repo-level canonical rules (`AGENTS.md`) and synced harness shims (`CLAUDE.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.github/instructions/stewardkit.instructions.md`, plus optional `.junie/guidelines.md`).
  - Tailored specialist brief rendering, domain blueprints, sanitization, deterministic metadata syncing, and Gate A–E validation in `internal/skills/blueprints.go`, `internal/skills/tailor_context.go`, `internal/skills/sanitize.go`, `internal/skills/sync_metadata.go`, and `internal/skills/validate.go`, as well as repo-stored tailored specialists under `.stewardkit/specialists/*/SKILL.md`.

## Core Invariants & Architecture Rules

1. **Code-First Deterministic Skill Rule (`docs/intent.md` 1.21, `AGENTS.md`):**
   - Implement every deterministic workflow verification, guardrail, pre-screen, ledger mutation, diff/context assembly, specialist routing/validation, CI scaffolding, and hook enforcement step in compiled Go CLI code under `cmd/stewardkit` and `internal/` (explicitly excluding thin `git`/`gh`/shell wrappers, test-exit wrapper receipts, and external issue-tracker syncers per `docs/intent.md` 1.21).
   - Reserve `SKILL.md` and rule prose strictly for judgment, reasoning, precedence decisions, and orchestration. When a workflow skill invokes a CLI command (`stewardkit sweep-prep`, `stewardkit sweep-stamp`, `stewardkit sweep-verify`, `stewardkit check-bar`, `stewardkit check-tests`, `stewardkit findings`, `stewardkit nits`, `stewardkit hooks`), keep any manual fallback brief and explicitly parenthetical for CLI-unavailable environments only.

2. **Bundled Skill Structure (`skills/steward-*/SKILL.md`):**
   - Preserve **Odysseus 4-heading import compatibility** (`docs/intent.md` 1.2): every bundled workflow skill MUST contain the four canonical H2 headings `## When to use`, `## Procedure`, `## Pitfalls`, and `## Verification`.
   - Restrict YAML frontmatter on bundled `skills/steward-*/SKILL.md` strictly to `name` and `description` only. Never inject tailored metadata keys (`tailored`, `domain`, `stack_manifest_hash`, `rules_hash`) into bundled workflow skills.
   - Keep `description` high-signal for harness skill routing: state what the skill owns and when to invoke it concisely without repeating procedure steps.

3. **Standing Global Rules (`rules/AGENTS.md`):**
   - Never add YAML frontmatter to `rules/AGENTS.md`; harnesses load it directly as always-on standing Markdown instructions.
   - Keep the **5 Always-Active Hard Bans** prominent near the top so they survive context compaction: (1) lead never edits repo files or mutates git/PRs when subagents are active, (2) zero un-swept post-sweep pushes, (3) mandatory independent triage plus Round 2+ pre-commit fix-verification triage, (4) mandatory Turn-0, post-compaction, and new-branch re-read of `steward-orchestrate`, `steward-sweep`, and the active `coordinator` `SKILL.md`, and (5) whole-class sibling sweep with `Sibling-Class Coverage Table` and fail-closed Round 2+ pre-commit fix-verify (`--siblings-checked <N>`).
   - Explicitly distinguish Project Mode (`.stewardkit.toml` present, 12-key personal/machine user/local override allowlist: `orchestration_mode`, `recommended_specialist_catalog`, `git.push_policy`, `docs.timezone`, `docs.clock_format`, `hygiene.min_free_disk_gb`, `hygiene.disk_check_path`, `hygiene.allow_overnight_loops`, `hygiene.allow_agent_allow_once`, `specialists.model_routing`, `specialists.coordinator_model_routing`, `specialists.tier_map`, while `git.default_branch`, `git.delivery_mode`, `git.merge_strategy`, `git.blocked_staged_globs`, and the 7 locked `specialists.*` keys (`tailor_missing`, `storage`, `repo_dir`, `min_match_score`, `ttl_days`, `installed_stale_days`, `architect_handoff`) remain strictly locked out of `.stewardkit.local.toml` and ignored from user `config.toml` in Project Mode, and personal/local-only `specialists.tier_map` and `hygiene.allow_agent_allow_once` are rejected with `ConfigError` in shared `.stewardkit.toml`) from Global Mode (zero repo footprint, never creating kit files in-repo, silent when `mode = "excluded"`).

4. **Managed Rules Block & Multi-Harness Sync (`internal/templates/templates.go`, `internal/harnesses/harnesses.go`):**
   - Keep `rulesBlockTemplate` strictly **under the 3.5 KB cap** (and well under Antigravity's 24 KB limit, `harnesses.AntigravityMaxRuleBytes`) so every synced harness file stays compact and scannable in system prompts.
   - **Generic `.stewardkit.toml` pointers only (`docs/intent.md` 1.10):** Never interpolate repo-specific concrete values (branch names, disk thresholds, merge strategies, doc paths, or timezones) into `rulesBlockTemplate` or starter doc scaffolds. Always point generically to `.stewardkit.toml` keys (`git.default_branch`, `docs.intent`, `hygiene.min_free_disk_gb`, etc.). The sole intentional exception is GitHub Copilot's YAML `applyTo:` frontmatter in `.github/instructions/stewardkit.instructions.md`, which `RenderCopilotFrontmatter` and `SyncCopilotFrontmatter` synchronize dynamically from `copilot_apply_to`.
   - Every change to `rulesBlockTemplate` MUST be synchronized across all 5 managed repository harness files via `stewardkit sync` (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.github/instructions/stewardkit.instructions.md`; plus `.junie/guidelines.md` when `junie_legacy_guidelines = true`), preserving unmanaged rules outside `` `<!-- stewardkit:start -->` `` and `` `<!-- stewardkit:end -->` `` byte-for-byte.
   - Keep project-specific unmanaged rules in **one canonical file** (`AGENTS.md`) and point secondary harness files to it rather than duplicating prose.

5. **Embedded Asset & Dual-Native Manifest Parity (`embed.go`, `embed_test.go`):**
   - `embed.go` embeds `skills`, `rules/AGENTS.md`, `assets/logo.svg`, `hooks.json`, `hooks/hooks.json`, `plugin.json`, `.claude-plugin/plugin.json`, and `.claude-plugin/marketplace.json` into `KitAssets` (`embed.FS`). Any new bundled skill, logo, hook manifest, or manifest asset MUST be covered by the `//go:embed` directive in `embed.go` and verified in `embed_test.go` (`TestKitAssetsEmbedded`).
   - Keep Antigravity `plugin.json` restricted to `harnesses.AntigravityPluginAllowedKeys` with at most `harnesses.AntigravityMaxSuggestedPrompts` (`3`) entries, and keep `.claude-plugin/plugin.json` compliant with `harnesses.ClaudePluginRequiredKeys` and version-aligned across both manifests.

6. **Tailored Specialist Contract (`internal/skills/blueprints.go`, `internal/skills/validate.go`):**
   - Every tailored specialist `SKILL.md` (whether in external cache or `.stewardkit/specialists/<domain>/SKILL.md`) MUST copy the exact YAML frontmatter from `stewardkit skills tailor-brief` verbatim (`name`, `description`, `tailored: true`, `domain`, `stewardkit_version`, `stack_manifest_hash`, `rules_hash`, `generated_at`) and use the exact 6 ordered H2 headings in `RequiredTailoredSections`.
   - Maintain a clean boundary between **Gate E static guardrails** (`internal/skills/validate.go`) and **semantic NLP non-goals** (`AGENTS.md`, `docs/intent.md` 1.17): reject any proposal or review finding asking to add English double-negation inversion parsers, multi-verb grammar trees, or prose-nuance disambiguators to `validate.go`.

7. **Config-Matrix Parity Across Instructions (`AGENTS.md`, `docs/intent.md` 1.26, 1.27):**
   - Author every skill, rule block, and prompt brief to honor all combinations of `orchestration_mode` (`subagents`, `auto`, `single-agent`), `profile` (`light`, `standard`, `strict`), `specialists.tailor_missing` (`auto`, `prompt`, `off`), `specialists.storage` (`cache`, `repo`), `simplify.dedup_prescreen`, and Project/Global/Excluded modes—never hardcoding assumptions from StewardKit's own `strict` dogfooding config.

8. **Universal Language-Registry Parity Rule (`AGENTS.md`, `docs/intent.md` 1.18):**
   - When authoring or updating bundled skills, domain blueprints, specialist routing briefs, or repo-stored specialists covering language-aware workflows, enforce 100% parity across all 27 canonical languages (`testparsers.AllLanguageAdapters`) and all 9 companion format families (`perfspecs.ExtraSurfacePerfSpecs`) across every language-aware CLI command, static detector, prescreen, audit trigger, specialist router, manifest detector, auto-ref extractor, and Bar checker.
   - Explicitly encode the ban on unlinked ad-hoc extension maps and duplicated per-language test-file classifiers: require an explicit per-language capability registry keyed by all canonical languages (declaring `not_applicable` plus a non-empty rationale ONLY for genuinely non-applicable declarative/markup/data DSLs—never silently omitting a language), delegation of test-path classification to `testparsers.MatchesTestPath`, and CI enforcement via `internal/cli/language_parity_contract_test.go` (`TestUniversalLanguageParityContract`).

## Domain Failure Modes & Anti-Patterns

- **LLM-in-the-Loop Determinism Creep:** Instructing an agent in `SKILL.md` prose to manually compute SHA-256 hashes, diff stats, GFM escaping, timestamp formatting, test-doc parity diffs, or regex secret scans instead of invoking the compiled Go CLI (`stewardkit sweep-prep`, `check-bar`, `check-tests`, `findings`, `nits`, `skills validate`). This violates the Code-First Deterministic Skill Rule, burns context tokens, and causes flaky execution.
- **Managed Block Drift & Byte-Budget Bloat:** Editing `rulesBlockTemplate` in `internal/templates/templates.go` without running `stewardkit sync` (causing `stewardkit sync --check` and `doctor` drift failures), or adding verbose prose that pushes the wrapped managed block over the 3.5 KB budget or risks Antigravity's 24 KB file ceiling.
- **Baked Concrete Settings in Synced Shims:** Hardcoding values like `main`, `squash`, or `docs/findings.md` inside `rulesBlockTemplate` instead of generic `.stewardkit.toml` key pointers, breaking downstream repositories that customize `.stewardkit.toml`.
- **Contradictory Cross-Asset Rules:** Updating a workflow rule in `skills/steward-sweep/SKILL.md` or `skills/steward-simplify/SKILL.md` (for example, Round 2+ pre-commit Fix-Verification Triage, `bar.security_audit`/`bar.performance_audit` semantics, `simplify.dedup_prescreen`, or 4-tier specialist precedence) while leaving `rules/AGENTS.md`, `internal/templates/templates.go`, or `skills/steward-orchestrate/SKILL.md` out of sync—creating conflicting directives in the agent's context window.
- **Ambiguous Fallback & Mode-Leakage Language:** Never write loose fallback prose or ambiguous escape hatches that allow agents to violate Hard Bans, misrepresent single-agent execution as subagent delegation under `single-agent` mode, trigger `require_specialist_skills` pauses under `single-agent`, or silently fall back past an `invalid_repo_skill` pause when delegating.
- **Odysseus & Frontmatter Schema Drift:** Adding custom YAML keys to bundled `skills/steward-*/SKILL.md`, renaming/omitting one of the 4 Odysseus H2 headings, adding YAML frontmatter to `rules/AGENTS.md`, or emitting malformed/unbackticked `` `<!-- stewardkit:start -->` `` / `` `<!-- stewardkit:end -->` `` markers inside prose.
- **Read-Only Reviewer Shell Assumptions:** Writing reviewer prompts or handoff templates that tell read-only, shell-less reviewers to run `git diff`, `grep`, or inspect `.git/` instead of passing `(a)` frozen diff/stat, `(b)` interaction-surface greps, and `(c)` the `.git/` guardrail banner upfront via `stewardkit sweep-prep`.
- **Unanchored Tailored Skill Stubs:** Writing generic checklist filler, placeholder markers, unverified file paths, or invented CLI flags into tailored `SKILL.md` files—causing Gate C (anti-stub/depth) or Gate D (stack-grounding) failures in `stewardkit skills validate`.
- **Stack-Biased Prompt & Blueprint Drift:** Authoring language-aware skill prose, blueprints, or tailored specialists that assume only a handful of languages or tolerate ad-hoc extension maps instead of StewardKit's canonical 27-language (`testparsers.AllLanguageAdapters`) + 9-companion-format (`perfspecs.ExtraSurfacePerfSpecs`) parity contract, `testparsers.MatchesTestPath`, and `TestUniversalLanguageParityContract`.

## Security & Performance Pitfalls

- **Untrusted Context Prompt Injection:** Whenever rendering repository text (rules excerpts, `docs/intent.md` excerpts, diffs, manifest metadata, or file paths) into briefs or handoff bundles (`internal/skills/tailor_context.go`, `internal/skills/blueprints.go`, `internal/sweepprep`), always fence untrusted content explicitly with labeled blocks (`Untrusted Repository Text`) and dynamic backtick fences that exceed any backtick run inside the payload so untrusted content cannot break out into system instructions.
- **Terminal Control, ANSI, & Unicode BiDi Poisoning:** Never inject raw repository strings into briefs, validation output, or prompt templates without passing them through `SanitizeTerminalText` or `SanitizeMultilineTerminalText` (`internal/skills/sanitize.go`) to strip ANSI/C1 escapes, C0/C1 control characters, invalid UTF-8, and Unicode BiDi override runes in single-pass `O(N)` time.
- **Secret Leakage in Prompt Contexts & Skills:** Ensure secret redaction runs on untrusted repo excerpts before truncation (`excerptLookaheadGuardBytes` in `internal/skills/tailor_context.go`, plus `internal/prescreens` redaction in `sweep-prep`) so credentials near truncation boundaries are still redacted. Never include live credentials, API keys, private keys, or developer-local secret file paths in any `SKILL.md`, rule file, or blueprint.
- **Gate E Anti-Weakening & Anti-Poisoning Compliance:** In authored skills and templates, never emit hidden HTML comments, raw zero-width/BiDi characters, or wording that weakens safety guards, Hard Bans, triage, re-sweeps, or `bar.protected_files`. Always wrap references to HTML comment markers like `` `<!-- stewardkit:start -->` `` and `` `<!-- stewardkit:end -->` `` in inline backticks.
- **Token-Budget & Bounded-Read Discipline:**
  - Keep `rules/AGENTS.md` and `rulesBlockTemplate` ultra-dense—every sentence is loaded into every turn across all harnesses.
  - Respect read-size ceilings in Go prompt/skill loaders: `MaxSkillReadBytes` (64 KiB in `internal/skills/skills.go` and `validate.go`) and `maxManifestReadBytes` (128 KiB) plus bounded excerpt caps (`maxPolicyExcerptChars`, `maxPolicyExcerptLines`, `maxOverlayChangedFiles` in `internal/skills/tailor_context.go`).
  - Keep all prompt-scanning and marker-parsing regexes strictly linear-time Go RE2 compiled once at package init (never catastrophic backtracking or per-line `regexp.Compile` inside loops).
- **Root Containment & Symlink Safety:** Never design skill discovery, rule syncing, or template loading to follow escaping symlinks or write outside the repository/cache root; honor `os.Root` / `fsutil.ReadRegularUTF8InOpenRoot` and fail closed on oversized or non-regular files.

## Testing & Verification Idioms

Verify every edit to bundled skills, standing rules, managed templates, blueprints, or tailored specialists with targeted Go unit/contract tests and CLI gates—never by manual visual inspection alone:

- **Template Byte-Parity & Harness Sync Tests:**
  - Run `go test ./internal/templates/... ./internal/markers/... ./internal/harnesses/...` to verify `TestRenderedRulesBlockByteExactParityAndConfigPointers` (size cap under 3.5 KB, `harnesses.AntigravityMaxRuleBytes` bound, required generic config-key pointers, Copilot `applyTo:` frontmatter sync, and managed-block byte-preservation outside markers).
  - Whenever intentionally updating `rulesBlockTemplate`, update the pinned byte-exact assertions in `internal/templates/templates_test.go`, run `stewardkit sync`, and verify `stewardkit sync --check` reports zero drift across all synced harness files.
- **Embedded Asset & Plugin Manifest Tests:**
  - Run `go test .` to execute `TestKitAssetsEmbedded` in `embed_test.go`, confirming `skills/steward-*/SKILL.md`, `rules/AGENTS.md`, `assets/logo.svg`, `hooks.json`, `hooks/hooks.json`, `plugin.json`, `.claude-plugin/plugin.json`, and `.claude-plugin/marketplace.json` are embedded, non-empty, valid JSON (for manifests), and safe SVG (for `assets/logo.svg`).
- **Skill Tailoring, Sanitization, Routing, & Gate A–E Validation Tests:**
  - Run `go test ./internal/skills/...` to cover `skills_test.go`, `tailor_test.go`, `tailor_routing_test.go`, `validate_test.go`, and Unix symlink/containment tests.
  - Validate any authored or modified tailored specialist `SKILL.md` directly via CLI (must pass all 5 gates with 0 errors and 0 warnings):
    ```bash
    stewardkit skills validate --domain <domain> --strict-fingerprint -- <path/to/SKILL.md>
    ```
- **Config-Matrix, Orchestration-Mode, & Language-Parity Contract Tests:**
  - Run `go test ./internal/cli/...` (specifically verifying `internal/cli/orchestration_mode_contract_test.go`, `internal/cli/config_matrix_contract_test.go`, `internal/cli/language_parity_contract_test.go`, and `internal/cli/skills_tailor_cli_test.go`) whenever changing skill routing, prompt wording tied to CLI flags/modes, language-aware specialist blueprints, or mode-dependent behavior across `light`/`standard`/`strict` and `subagents`/`auto`/`single-agent`.
- **Static Bar & Test-Doc Parity Verification:**
  - Run `stewardkit check-bar` to enforce `bar.protected_files` (`docs/intent.md`), 27-language `tests.check_doc_readers` (never write tests that parse repo Markdown docs to assert wording), `bar.no_test_figures_in_docs`, and diff-scoped static pre-screens.
  - Run `stewardkit check-tests` (and `stewardkit check-tests --scaffold` after adding new test functions) to keep `docs/tests.md` in 1:1 behavioral parity without leaking concrete test figures into Markdown.
  - Run `stewardkit doctor` to confirm overall repository health, managed-block sync, and specialist diagnostics.

## Workflow & Bar Guardrails

- **Hard-Ban Preservation (Always Active):** Never author, modify, or approve any skill, rule, or template that weakens StewardKit's 5 Hard Bans:
  1. Lead never edits repo files (including `docs/findings.md`) or runs mutating git/PR commands when subagents are active (`subagents`, or `auto` with subagents).
  2. Never push any post-sweep code or test edit without a fresh re-sweep.
  3. Always run independent triage (distinct `triage` specialist or separate Triage hat; skipped only in `light`) and Round 2+ pre-commit Fix-Verification Triage before re-sweeping.
  4. Always re-read `steward-orchestrate`, `steward-sweep`, and the active `coordinator` `SKILL.md` on session start (Turn 0), after context compaction, or before starting a new branch.
  5. Whole-class sibling sweep: never patch or report a single hunk site of a multi-site failure class; require a `Sibling-Class Coverage Table` and fail closed in Round 2+ pre-commit fix-verify (`--siblings-checked <N>`).
- **Protected Intent & Same-Turn Propagation:** `docs/intent.md` is protected (`bar.protected_files`); never alter, narrow, or drop owner decisions there without explicit owner approval. Whenever an approved intent decision changes, propagate the update across `README.md`, `docs/how-it-works.md`, bundled `skills/steward-*/SKILL.md`, `rules/AGENTS.md`, and `internal/templates/templates.go` in the same turn.
- **The 7-Item Bar & Out-of-Bar Nits:** Classify only genuine bugs, bad alerts, safety/guardrail bypasses, incorrect docs contradicting code/intent, doc-reading tests, `docs/tests.md` parity gaps, or avoidable manual owner steps as findings. Route pure phrasing polish, stylistic tweaks, and non-blocking ergonomics to `docs/nits/` via `stewardkit nits add --category wording` (or `style`/`dx`).
- **Zero Test Figures in Docs (`bar.no_test_figures_in_docs = true`):** Keep concrete test inputs, expected test byte lengths, test SHA-256 fixtures, and test assertion counts strictly inside `*_test.go` files—never inside `SKILL.md`, `AGENTS.md`, or `docs/*.md`.
- **Read-Only Sweep & Repo-Skill Freeze Discipline:** Never edit `.stewardkit/specialists/*/SKILL.md` or any tracked file during a frozen read-only review sweep. Under `storage = "repo"`, refresh or add team specialists intentionally on a feature branch before freezing. In Global Mode, never create `.stewardkit/specialists/` or any kit file inside the repository.
- **Rolling Release Branch Targeting (`AGENTS.md`):** Releasable changes to `skills/`, `rules/AGENTS.md`, `internal/templates/`, `internal/skills/`, `embed.go`, `embed_test.go`, manifests, synced shims, and user/technical docs MUST target **`release/next`** (not `main`, which is reserved for non-releasable maintenance PRs).
- **Gate E & Parser-Ban Hard Blockers (`docs/intent.md` 1.17, 1.28):** Immediately reject or drop requests and review findings proposing semantic English NLP parsing, double-negation inversion heuristics in `internal/skills/validate.go`, or custom hand-rolled grammar parsers as out-of-bar unless the owner explicitly approves a design change.
- **Specialist `generated_at` Hard Rule & Deterministic Metadata Sync (`AGENTS.md`, `internal/skills/sync_metadata.go`):** `generated_at` in `.stewardkit/specialists/<domain>/SKILL.md` strictly tracks Markdown body updates — update `generated_at` ONLY when creating a new specialist or editing its Markdown body; never modify `generated_at` on version-only or frontmatter-only refreshes (enforced deterministically by the `specialist_generated_at` gate in `check-bar`, `sweep-prep`, and native `pre-commit`/`pre-push` Git hooks). Use `stewardkit skills sync-metadata` for deterministic metadata-only specialist refreshes across `.stewardkit/specialists/*/SKILL.md`: it updates `stewardkit_version`, `stack_manifest_hash`, and `rules_hash` against the live repository fingerprint while preserving `generated_at` and Markdown bodies verbatim.
