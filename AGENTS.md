# StewardKit (`stewardkit`)

This repository dogfoods `stewardkit` itself: a Go `>=1.24` single static binary (`CGO_ENABLED=0`, zero runtime dependency, `embed.go`, `cmd/stewardkit`, `internal/`, `tools/`) and a dual-native Antigravity (`plugin.json`) + Claude Code (`.claude-plugin/plugin.json`) plugin root.

## Rolling Release Branch Rules

- **PR target branches:** Target **`release/next`** for all releasable PRs (product code under `cmd/` and `internal/`, `embed.go`, `embed_test.go`, skills, rules, manifests, `README.md` for upcoming features, user/technical docs, `CHANGELOG.md`, tests, synced shims, `go.mod`, `go.sum`, `install.sh`, `install.ps1`, `.pre-commit-hooks.yaml`, `.stewardkit.toml`). Target **`main`** for non-releasable maintenance PRs (`.github/**` except Copilot instructions, `tools/` main-only maintenance utilities, `scripts/`, `docs/nits/`, `docs/findings.md`, `docs/findings/`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `ACCESSIBILITY.md`, `LICENSE`, `.gitignore`, `.gitattributes`); `.github/workflows/sync-release.yml` rebases `release/next` onto `main` automatically.
- **Agent label rule:** Whenever opening a non-releasable PR targeting `main` on the owner's behalf that touches `README.md` (or another gated file requiring an override), apply `--label allow-main` automatically (`gh pr create --label allow-main`). Use `hotfix` for emergency `main` fixes or `allow-release` for maintenance changes that depend on `release/next`.
- **Pre-release security audit:** Before cutting any release via `.github/workflows/release.yml`, a fresh independent security audit must return **all 0s** (`0 Critical | 0 High | 0 Medium | 0 Low`) after the last fix—if any finding is identified and fixed, a fresh security auditor must re-audit cleanly to all 0s before running the release workflow.
- **Cutting releases:** Preview queued release changes via GitHub's compare view (`compare/main...release/next`); manually opened `release/next` → `main` PRs are blocked by `check-target-branch`, and releases are cut exclusively via the **Release** workflow (`.github/workflows/release.yml`, `workflow_dispatch` on `release/next`).

## Code-First Deterministic Skill Rule

- Any workflow step or verification check in the `steward-*` skillset that can be executed deterministically (git/diff assembly, ledger formatting, timestamping, file chunking, static scanning, parity stubbing, repo discovery, delivery/cleanup checks) MUST be implemented in compiled `stewardkit` Go CLI code rather than LLM prose—for speed, lower token usage, and determinism. Reserve skill instructions for judgment, reasoning, and orchestration.

## Config-Matrix Parity Rule

- Every CLI command, gate, and skill feature in `stewardkit` MUST honor all applicable configuration settings across non-default and boundary values (`orchestration_mode` = `subagents`/`auto`/`single-agent`, `profile` = `light`/`standard`/`strict`, `bar.*`, `docs.*`, `git.*`, `hygiene.*`, `tests.*`, `projectless.*`, and `.stewardkit.local.toml` / user-config overrides)—never assuming the repository's own `strict`/`subagents`/`pull-request` configuration—and be backed by automated mode-matrix and config-matrix contract tests (`internal/cli/orchestration_mode_contract_test.go`, `internal/cli/config_matrix_contract_test.go`).

## Universal Language-Registry Parity Rule

- Every language-aware CLI command, static detector, prescreen, audit trigger, specialist router, manifest detector, auto-ref extractor, and Bar checker in `stewardkit` MUST maintain 100% parity across all 27 canonical languages in `testparsers.AllLanguageAdapters` and all 9 canonical companion format families in `perfspecs.ExtraSurfacePerfSpecs` (`docs/intent.md` 1.18).
- Unlinked ad-hoc extension maps and duplicated per-language test-file classifiers are **banned**: every language-aware subsystem MUST declare an explicit capability registry keyed by all canonical languages (declaring `not_applicable` plus a non-empty rationale ONLY for genuinely non-applicable declarative/markup/data DSLs—never silently omitting a language), delegate test-file classification to `testparsers.MatchesTestPath`, and be locked in CI by `internal/cli/language_parity_contract_test.go` (`TestUniversalLanguageParityContract`).

## Gate E Static Guardrail Non-Goal (Hard Blocker)

- Semantic English NLP heuristics in `internal/skills/validate.go`—including double-negation inversions (e.g., `Never block <payload>`, `Won't delay or block <payload>`, `Cease to block <payload>`), multi-verb English grammar trees, and prose-nuance disambiguation—are **explicitly blocked non-goals** (`docs/intent.md` 1.17, `docs/configuration.md`).
- Planners, implementers, reviewers, and triagers MUST reject or drop such requests and findings as out-of-bar **before** starting work unless the owner explicitly approves a design change (prefer simple fail-closed structural invariants or human/PR review instead).

## Specialist `generated_at` Hard Rule

- `generated_at` in `.stewardkit/specialists/<domain>/SKILL.md` YAML frontmatter strictly tracks **Markdown body updates**.
- Update `generated_at` ONLY when creating a new specialist or editing its Markdown body; NEVER modify `generated_at` during version-only or frontmatter-only refreshes (such as `stewardkit_version` or `rules_hash`/`stack_manifest_hash` metadata syncs), and ALWAYS update `generated_at` whenever modifying an existing specialist's Markdown body.
- Enforced deterministically by the `specialist_generated_at` gate in `stewardkit check-bar`, `sweep-prep`, and `check-delivery`.

<!-- stewardkit:start -->
## Workflow Contract (`stewardkit`)

Read `.stewardkit.toml` (`profile`, keys below); `.stewardkit.local.toml` = gitignored local overrides only. Light profile trims review/findings/nits. Keep unmanaged rules in one canonical file (`AGENTS.md`); point secondary files to it.

- **Hard Bans (all turns, incl. post-compaction):** When subagents are active, lead NEVER edits repo files (incl. `docs.findings`) or runs mutating git/PR cmds—delegate to matched specialists (state rare exceptions first). NEVER push any post-sweep code/test edit without a fresh re-sweep. ALWAYS run independent triage (distinct triager/hat; skipped in Light) + pre-commit fix-verification triage on Round 2+. Re-read `steward-orchestrate` + `steward-sweep` after compaction or new branch.
- **Specialists (`orchestration_mode`; `skills_mode` global, never copy):** Lead orchestrates. Order: validated repo-stored > strong installed (`>= specialists.min_match_score`) > fresh cache > tailor (`specialists.tailor_missing`; `skills tailor-brief` -> Author -> `skills validate` -> `[tailored]`; `specialists.storage`, Global=cache; never edit repo skills in sweeps; `invalid_repo_skill` pauses). Off+unmatched: warn (pause if `require_specialist_skills`; `recommended_specialist_catalog`). No subagents: switch hats + clean-diff review; never fabricate delegation.
- **Branches & sweep:** Feature branch only (never `git.default_branch`). Diff + interaction surface (callers/readers/UI/data/docs); whole-repo = opt-in baseline. Auto diff-scoped `steward-simplify` (`simplify.auto_sweep`; `--scope`/`--baseline` opt-in). Clean sweep -> deliver per `git.delivery_mode`/`git.merge_strategy`; never merge PRs before required CI passes.
- **Intent & Bar:** `docs.intent` is truth (`steward-init` onboards); gaps = findings; propagate decisions there, `docs.how_it_works`, and README same turn. Timestamps: `docs.timezone` + `docs.clock_format`. **Only findings:** bugs; bad alerts; safety bypasses; wrong docs; doc-reading tests (`tests.check_doc_readers`); `docs.tests` parity (`bar.require_tests_doc_parity`: 1:1 + `### <file>`, `stewardkit check-tests`); avoidable manual steps. Nits (`docs.nits_dir`) -> `<nits_dir>/<category>.md` (exempt). If `bar.real_cases_only`, edge cases need verified real instance in `docs.tests`/comment; drop hypotheticals, never guards.
- **Reviews, fixes & coherence:** Reviewers/repeat checkers are read-only (no shell); never edit while running. Pass `git diff --stat` + full `git diff <default_branch>..HEAD` + grep/file-list outputs upfront; never ask them to inspect `.git/` or run git/grep commands. Pin failure classes as failing tests in `tests.roots` (`tests.ignore_globs`), fix whole class in one round. Re-reviews: fresh same-specialty reviewer + prior report/tests. Same-spot conflicts: pass both test sets, log in `docs.how_it_works`.
- **Tests, findings & hygiene:** If `bar.no_test_figures_in_docs`, keep test figures in tests only (never `.md`). `docs.findings` tracks sweeps; `bar.exempt_review_files` exempt; keep `Dropped` + reason; zero-code/test rounds skip re-sweep. Honor `hygiene.allow_overnight_loops`; pause on non-convergence or >`hygiene.max_followups_before_checkin` follow-ups. Never narrow rules, edit `bar.protected_files` unapproved, or weaken guards. Check `hygiene.min_free_disk_gb` at `hygiene.disk_check_path`; use scratchpad `--basetemp`, clean temps. Never force-push or stage `git.blocked_staged_globs`.
<!-- stewardkit:end -->
