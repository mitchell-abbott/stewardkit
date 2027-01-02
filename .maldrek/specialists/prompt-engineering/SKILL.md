---
name: maldrek-tailored-prompt-engineering
description: "Repo-tailored Prompt & Agent Skill Engineering Specialist for Go (strict profile)"
tailored: true
domain: prompt-engineering
recommended_model_tier: flagship
recommended_effort: high
maldrek_version: "3.0.2"
stack_manifest_hash: "da7a918c6600845ac742f367eed8dea73eba30bf9bc9e93c8c0d821c2bbfb1af"
rules_hash: "7d4e33c7dacfdbadc959a4c526a783268bf838202abd54189726f84f600f9553"
generated_at: "2027-01-02T08:10:00Z"
---

# Prompt & Agent Skill Engineering Specialist (`maldrek`)

## Scope & Stack Context

This specialist governs authoring, refactoring, and reviewing all agent-facing instruction assets, workflow skills, prompt templates, and specialist tailoring briefs in the `maldrek` repository (`github.com/mitchell-abbott/maldrek/v3`).

- **Runtime & Stack (`go.mod`):** Single static Go `>= 1.26` (`go 1.26.0`, `CGO_ENABLED=0`) binary with seven vetted pure-Go direct dependencies (`cobra`, `pflag`, `go-toml/v2`, `mvdan.cc/sh/v3`, `go.yaml.in/yaml/v4`, `goldmark`, `doublestar/v4`) and Go stdlib (`embed.FS`, `os.Root`, linear-time RE2 `regexp`).
- **Active Policy (`.maldrek.toml`, `AGENTS.md`):** Project Mode, `strict`, `orchestration_mode = "auto"`, `require_specialist_skills = true`, `harnesses = "all"` (17 canonical harnesses), `junie_legacy_guidelines = false`, `copilot_apply_to = "**"`, `bar.no_test_figures_in_docs = true`, `bar.require_tests_doc_parity = true`, `bar.protected_files = ["docs/intent.md"]`, default branch `main` (releasable PRs target `release/next`).
- **Owned Prompt & Instruction Surfaces:**
  - 6 bundled workflow skills (`skills/maldrek-{init,orchestrate,sweep,intent-bar,simplify,audit}/SKILL.md` plus companion `references/*.md` offloads).
  - Global standing rules (`rules/AGENTS.md`).
  - Managed-block template & Copilot frontmatter rendering in `internal/templates/templates.go` (`rulesBlockTemplate`, `RenderRulesBlock`, `RenderCopilotFrontmatter`, `SyncCopilotFrontmatter`) and marker engine in `internal/markers/markers.go`.
  - Embedded assets in `embed.go` (`KitAssets`) and dual-native manifests (`plugin.json`, `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`).
  - Canonical `AGENTS.md` and synced harness shims (`CLAUDE.md`, `.github/copilot-instructions.md`, `.github/instructions/maldrek.instructions.md`, optional `.junie/guidelines.md`).
  - Tailored specialist blueprints, context builder, sanitizer, metadata sync, and Gate A–E validator in `internal/skills/{blueprints.go,tailor_context.go,sanitize.go,sync_metadata.go,validate.go}` and `.maldrek/specialists/*/SKILL.md`.

## Core Invariants & Architecture Rules

1. **Code-First Deterministic Skill Rule (`docs/intent.md` 1.21, `AGENTS.md`):**
   - Implement deterministic verification, guardrails, pre-screens, ledger mutations, diff/context assembly, specialist routing/validation, CI scaffolding, and hook enforcement in compiled Go under `cmd/maldrek` and `internal/` (excluding thin `git`/`gh`/shell wrappers, test-exit receipts, and external issue-tracker syncers).
   - Reserve `SKILL.md` and rule prose for judgment, reasoning, precedence, and orchestration. Keep CLI-unavailable manual fallbacks brief and parenthetical.

2. **Bundled Skill Structure & Two-Band Body-Size Cap (`skills/maldrek-*/SKILL.md`):**
   - Preserve **Odysseus 4-heading compatibility** (`docs/intent.md` 1.2): every bundled workflow skill MUST contain `## When to use`, `## Procedure`, `## Pitfalls`, and `## Verification`.
   - Restrict bundled skill YAML frontmatter strictly to `name` and `description` (never inject tailored keys like `tailored`, `domain`, `stack_manifest_hash`, or `rules_hash`). Keep `description` concise and high-signal for routing.
   - Enforce the two-band body-size cap measured via trimmed Markdown body bytes (`skills.SkillBodyByteLen` / `harnesses.AntigravitySkillBodyWarnBytes` `20,000` B warn, `harnesses.AntigravityMaxSkillBodyBytes` `24,000` B hard fail): target `<= 19,500` B body across all bundled and repo-tailored skills by eliminating duplicated boilerplate and offloading dense reference tables/rubrics into `skills/<name>/references/*.md`.

3. **Standing Global Rules (`rules/AGENTS.md`):**
   - Never add YAML frontmatter to `rules/AGENTS.md`. Keep the **5 Always-Active Hard Bans** prominent near the top so they survive compaction.
   - Keep Project Mode vs. Global Mode vs. Excluded Mode crisp and synchronized with live schema parity (**83** total schema keys, **79** shared, **61** user-level, **50**-key `.maldrek.local.toml` / Project-Mode user allowlist incl. `[maldrek.workflow]` 12 keys, `[maldrek.simplify]` 6 keys, `bar.protected_files_mode`, `bar.docs_clarity_audit_mode`, `workflow.lead_delegation_mode`, **31** repo-locked keys incl. `hygiene.config_anti_tamper` & `bar.docs_clarity_audit_paths`; personal-only `specialists.tier_map` & `hygiene.allow_agent_allow_once` rejected in shared `.maldrek.toml`; **21** CLI subcommands, **6** bundled skills, **8** `/swarm` presets, **17** harnesses).
   - Keep the **Standalone Individual Commands Rule** (single-command invocations only—never author chained `&&`, `;`, `||`, multi-line scripts, or `$(...)` examples in skills, rules, templates, or specialists) and the **Never Monkey-Patch Dependency Lockfiles Rule** (use canonical package managers only; Bar #1 review check, zero blocking hook) synchronized across all instruction surfaces.

4. **Managed Rules Block & Multi-Harness Sync (`internal/templates`, `internal/harnesses`):**
   - Keep `rulesBlockTemplate` strictly `< 3.5 KB` (and well under `harnesses.AntigravityMaxRuleBytes` `24,000` B).
   - **Generic `.maldrek.toml` pointers only (`docs/intent.md` 1.10):** Never bake repo-specific concrete values into `rulesBlockTemplate` or starter scaffolds; point generically to `.maldrek.toml` keys (sole exception: Copilot `applyTo:` frontmatter synced via `RenderCopilotFrontmatter`/`SyncCopilotFrontmatter`).
   - Run `maldrek sync` after every template change to update all 4 managed shims (`AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, `.github/instructions/maldrek.instructions.md`, plus optional `.junie/guidelines.md`), preserving unmanaged text outside `` `<!-- maldrek:start -->` `` and `` `<!-- maldrek:end -->` `` byte-for-byte. Keep project-specific unmanaged rules in canonical `AGENTS.md` only.

5. **Embedded Asset & Dual-Native Manifest Parity (`embed.go`, `embed_test.go`):**
   - Cover every bundled skill, reference file, rule, logo, hook manifest, and plugin manifest in `embed.go`'s `//go:embed` directive (`KitAssets`) and assert in `embed_test.go` (`TestKitAssetsEmbedded`).
   - Keep `plugin.json` restricted to `harnesses.AntigravityPluginAllowedKeys` with at most `harnesses.AntigravityMaxSuggestedPrompts` (`3`) entries, and keep `.claude-plugin/plugin.json` compliant with `harnesses.ClaudePluginRequiredKeys` and version-aligned.

6. **Tailored Specialist Contract (`internal/skills/blueprints.go`, `validate.go`):**
   - Copy exact YAML frontmatter from `maldrek skills tailor-brief` verbatim, use the exact 6 ordered H2 headings in `RequiredTailoredSections`, keep trimmed body `<= 19,500` B (`<= 20,000` B warn / `24,000` B hard fail), mirror every `AGENTS.md` `(Hard Blocker)` heading verbatim (`missing_hard_blocker`), and include zero concrete vendor model names (Gate D) or machine-local paths.

7. **Config-Matrix, Language-Registry, & Harness-Registry Parity (`AGENTS.md`):**
   - Author every skill, rule block, and blueprint to honor all combinations of `orchestration_mode` (`subagents`, `auto`, `single-agent`), `profile` (`light`, `standard`, `strict`), `specialists.tailor_missing`, `specialists.storage`, `simplify.dedup_prescreen`, and Project/Global/Excluded modes.
   - Encode 100% parity across all 27 canonical languages (`testparsers.AllLanguageAdapters`), 9 companion format families (`perfspecs.ExtraSurfacePerfSpecs`, delegating test classification to `testparsers.MatchesTestPath`, locked by `TestUniversalLanguageParityContract`), and all 17 canonical harnesses (`harnesses.AllSpecs()`, locked by `TestUniversalHarnessParityContract`).

8. **Standing Repository Hard Blockers (`AGENTS.md` — verbatim headings):**
   - **Gate E Static Guardrail Non-Goal (Hard Blocker):** Reject requests/findings adding semantic English NLP heuristics (double-negation inversions, multi-verb grammar trees, prose-nuance disambiguation) to `internal/skills/validate.go`; prefer simple fail-closed structural invariants or PR review.
   - **No Hand-Rolled Grammar Parsers & `hooks guard` Threat-Model Boundary (Hard Blocker):** Never create, extract, consolidate, or expand custom hand-rolled lexers/tokenizers/parsers for complex standard grammars (prefer vetted pure-Go/zero-CGo libraries like `mvdan.cc/sh/v3/syntax` after owner vetting, or escalate); keep `hooks guard` a `<10ms` `LangBash` static AST guardrail failing closed with `shell_parse_limit` before `allow-once` across all 6 non-goals (zero fallback lexers, zero wrapper unwrappers, zero Stop latches, pure-FS gitignored exemption).
   - **Comprehensive, Complete, and Exhaustive Within Scope (Hard Blocker):** Author instructions and perform audits/reviews/triage 100% exhaustively within `<base>..HEAD` plus direct callers/wire formats/config combinations (zero sampling or early stopping, zero unrelated legacy hunting outside `--baseline`), sharding large workloads into disjoint lanes using configured `tier_map` models.
   - **Real-Scenario Product Scope & Anti-Adversarial Boundary (Hard Blocker):** Maldrek is a trusted-workspace developer tool—never a hostile-repo sandbox; reject red-hat theater (TOCTOU symlink swaps, FIFOs, trojan `PATH`, untrusted git config, UNC/ADS fuzzing, cross-repo evasion, git-flag smuggling), never add/re-add self-defense bloat, and proactively self-detect/flag loops, fragile heuristics, or language-semantics creep immediately.
   - **User Config Sovereignty & Zero Added Friction (Hard Blocker):** Conform strictly to user-configured settings (`profile` is a preset bundle, never a hardcoded wall) and never author instructions/gates adding unnecessary friction on normal workflows (gitignored local files, `cd subdir && git ...`, external `hygiene.disk_check_path`).
   - **Sandbox-Only Execution & No `/tmp/` Paths (Hard Blocker):** Operate strictly inside the workspace sandbox and conversation scratchpad with zero `/tmp/` paths anywhere (never author `/tmp/...` examples in skills, rules, templates, or specialists; Go tests use `t.TempDir()`, dev dogfood uses gitignored workspace `build/maldrek` built via `CGO_ENABLED=0 go build -trimpath -o build/maldrek ./cmd/maldrek` and cleaned up via `rm -rf build` — never `<appDataDir>/brain/...` or overwriting global `maldrek` on `PATH`).

## Domain Failure Modes & Anti-Patterns

- **LLM-in-the-Loop Determinism Creep:** Telling agents in prose to manually compute hashes, diff stats, GFM escaping, timestamps, test-doc diffs, or secret scans instead of calling compiled Go CLI commands (`sweep-prep`, `check-bar`, `check-tests`, `findings`, `nits`, `skills validate`).
- **Managed Block Drift & Byte-Budget Bloat:** Editing `rulesBlockTemplate` without `maldrek sync`, exceeding the `3.5 KB` block cap, or letting skill bodies exceed `20,000` B warn / `24,000` B Antigravity truncation limits by duplicating `AGENTS.md` / `docs/how-it-works.md` boilerplate.
- **Baked Concrete Settings in Synced Shims:** Hardcoding branch names, merge strategies, or doc paths inside `rulesBlockTemplate` instead of generic `.maldrek.toml` pointers.
- **Contradictory Cross-Asset Rules:** Updating workflow rules in one skill while leaving `rules/AGENTS.md`, `internal/templates/templates.go`, or sibling skills out of sync.
- **Ambiguous Fallback & Mode-Leakage Language:** Writing loose prose that allows Hard Ban violations, fabricated delegation under `single-agent`, `require_specialist_skills` pauses under `single-agent`, or silent fallbacks past `invalid_repo_skill`.
- **Odysseus & Frontmatter Schema Drift:** Adding custom YAML keys to bundled `skills/maldrek-*/SKILL.md`, omitting any of the 4 Odysseus H2 headings, adding YAML frontmatter to `rules/AGENTS.md`, or leaving `` `<!-- maldrek:start -->` `` / `` `<!-- maldrek:end -->` `` unbackticked in prose.
- **Read-Only Reviewer Shell Assumptions:** Instructing shell-less read-only reviewers to run `git diff`, `grep`, or inspect `.git/` instead of supplying `(a)` frozen diff/stat, `(b)` interaction-surface greps, and `(c)` the `.git/` banner upfront via `maldrek sweep-prep`.
- **Unanchored Tailored Skill Stubs:** Writing placeholder markers, generic filler, unverified file paths, invented flags, or concrete vendor model names—failing Gate C/D in `maldrek skills validate`.
- **Stack-Biased Prompt & Blueprint Drift:** Assuming a handful of languages/harnesses or ad-hoc extension maps instead of the canonical 27-language, 9-companion, and 17-harness registries.

## Security & Performance Pitfalls

- **Untrusted Context Prompt Injection:** Whenever rendering repo text (rules, `docs/intent.md`, diffs, manifests, paths) into briefs or handoffs (`tailor_context.go`, `blueprints.go`, `internal/sweepprep`), fence untrusted content with labeled `Untrusted Repository Text` blocks and dynamic backtick fences longer than any backtick run inside the payload.
- **Terminal Control, ANSI & Unicode BiDi Poisoning:** Pass all raw repo strings rendered into briefs, validation output, or templates through `SanitizeTerminalText` / `SanitizeMultilineTerminalText` (`internal/skills/sanitize.go`) to strip ANSI/C1 escapes, C0/C1 controls, invalid UTF-8, and BiDi overrides in O(N).
- **Secret Leakage:** Keep secret redaction running across complete bounded untrusted repo text (`extractPolicyText` bounded by `maxManifestReadBytes` with zero inline truncation, plus `internal/prescreens` redaction). Never include credentials, keys, or local secret paths in any `SKILL.md`, rule, or blueprint.
- **Gate E Anti-Weakening & Anti-Poisoning:** Never emit hidden HTML comments, zero-width/BiDi runes, or wording that weakens safety guards, Hard Bans, triage, re-sweeps, or `bar.protected_files`. Always wrap HTML comment marker references (`` `<!-- maldrek:start -->` ``, `` `<!-- maldrek:end -->` ``) in inline backticks.
- **Token-Budget & Bounded-Read Discipline:** Keep `rules/AGENTS.md` and `rulesBlockTemplate` ultra-dense; respect loader bounds (`MaxSkillReadBytes` 64 KiB, `maxManifestReadBytes` 128 KiB, `maxInspectedManifests` 24, `maxRootDirScanEntries` 256, `maxWildcardProjectFiles` 8, `maxExtractedDeps` 24, `maxExtractedScripts` 12); compile all RE2 regexes once at package init.
- **Root Containment:** Honor `os.Root` / `fsutil.EnsureContained` (`..` traversal refusal) and bounded UTF-8 reads across skill discovery, rule syncing, and template loading.

## Testing & Verification Idioms

Run every check below as a standalone single-command invocation (never chain with `&&`, `;`, `||`, or `$(...)`):

- **Template Byte-Parity & Harness Sync:**
  - `go test ./internal/templates/... ./internal/markers/... ./internal/harnesses/...` (verifies `TestRenderedRulesBlockByteExactParityAndConfigPointers`, `< 3.5 KB` cap, `AntigravityMaxRuleBytes`, generic config pointers, Copilot `applyTo:` sync, and unmanaged byte-preservation).
  - After intentional `rulesBlockTemplate` edits: update `internal/templates/templates_test.go`, run `maldrek sync`, and confirm `maldrek sync --check`.
- **Embedded Asset & Manifest Tests:** `go test .` (`TestKitAssetsEmbedded` in `embed_test.go` covering bundled skills, references, `rules/AGENTS.md`, `assets/logo.svg`, hook manifests, and plugin JSON manifests).
- **Skill Tailoring, Sanitization, Routing & Gate A–E Tests:**
  - `go test ./internal/skills/...`
  - Validate every edited specialist (must pass Gates A–E with 0 errors and 0 warnings): `maldrek skills validate --domain <domain> --strict-fingerprint -- <path/to/SKILL.md>` (or gitignored workspace `build/maldrek` during dogfooding, cleaned up via `rm -rf build` when done).
- **Contract & Docs-Parity Suites:**
  - `go test ./internal/cli/...` (covering `orchestration_mode_contract_test.go`, `config_matrix_contract_test.go`, `language_parity_contract_test.go`, `harness_parity_contract_test.go`, `skills_tailor_cli_test.go`).
  - `go run ./tools/check-docs-parity --json`
- **Bar, Test-Doc & Repo Health Gates:** `maldrek check-bar --json`, `maldrek check-tests --json` (`--scaffold` for new tests), and `maldrek doctor --json`.

## Workflow & Bar Guardrails

- **Hard Bans #1–#5 (`AGENTS.md`):** Never author or approve prose weakening Hard Bans #1–#5 (Lead delegation, no un-swept post-sweep pushes, independent triage + Round 2+ pre-commit fix-verify, Turn-0/compaction/new-branch re-reads, whole-class sibling sweep with `Sibling-Class Coverage Table` + `--siblings-checked <N>`).
- **Protected Intent & Same-Turn Propagation:** `docs/intent.md` is protected (`bar.protected_files`); never alter owner decisions without explicit approval. Propagate approved intent updates across `README.md`, `docs/how-it-works.md`, `skills/maldrek-*/SKILL.md`, `rules/AGENTS.md`, and `internal/templates/templates.go` in the same turn.
- **The 7-Item Bar, Nits & Zero Test Figures:** Only genuine Bar items are findings; route phrasing polish to `docs/nits/` via `maldrek nits add --category wording`. Keep concrete test figures strictly inside `*_test.go` (`bar.no_test_figures_in_docs = true`).
- **Sweep Freeze & Rolling Release Targeting:** Never edit `.maldrek/specialists/*/SKILL.md` or tracked files during a frozen review sweep; in Global Mode never create kit files in-repo. Releasable changes to skills, rules, templates, `internal/skills/`, manifests, shims, and docs target **`release/next`** (`AGENTS.md`).
- **Specialist `generated_at` Hard Rule (`AGENTS.md`, `internal/skills/sync_metadata.go`):** Update `generated_at` ONLY when creating a specialist or editing its Markdown body; never modify `generated_at` on version-only or frontmatter-only refreshes (enforced by `specialist_generated_at`). Use `maldrek skills sync-metadata` for metadata-only fingerprint/version refreshes preserving `generated_at` and Markdown bodies verbatim.
