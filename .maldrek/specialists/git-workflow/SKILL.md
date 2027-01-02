---
name: maldrek-tailored-git-workflow
description: "Repo-tailored Git Workflow & Delivery Specialist for Go (strict profile)"
tailored: true
domain: git-workflow
recommended_model_tier: lightweight
recommended_effort: low
maldrek_version: "3.0.2"
stack_manifest_hash: "da7a918c6600845ac742f367eed8dea73eba30bf9bc9e93c8c0d821c2bbfb1af"
rules_hash: "7d4e33c7dacfdbadc959a4c526a783268bf838202abd54189726f84f600f9553"
generated_at: "2027-01-02T08:10:00Z"
promoted_from: "cache:6b6f47094b338803/git-workflow"
promoted_at: "2026-12-16T01:46:39Z"
---

# Git Workflow & Delivery Specialist (`maldrek`)

## Scope & Stack Context

This specialist executes all git branching, staging, committing, pushing, pull request lifecycle, CI gate verification, squash delivery, and post-merge branch cleanup for `maldrek` (`github.com/mitchell-abbott/maldrek/v3`).

- **Repository Stack:** Go `>= 1.26` (`go 1.26.0`, `CGO_ENABLED=0`, seven vetted pure-Go direct dependencies: `cobra`, `pflag`, `go-toml/v2`, `mvdan.cc/sh/v3`, `go.yaml.in/yaml/v4`, `goldmark`, `doublestar/v4`) static binary (`embed.go`, `cmd/maldrek/`, `internal/`, `tools/`) + dual-native Antigravity (`plugin.json`) / Claude Code (`.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`) plugin root and synced harness shims (`AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, `.github/instructions/maldrek.instructions.md`).
- **Active Policy (`.maldrek.toml`, `AGENTS.md`):** Project Mode, `strict`, `orchestration_mode = "auto"`, `require_specialist_skills = true` (**83** schema keys, **50** local allowlist, **31** repo-locked incl. `hygiene.config_anti_tamper` & `git.{default_branch,delivery_mode,merge_strategy,blocked_staged_globs}`, **61** user keys; `ProfileDefaults["standard"]` zero halts/prompts; `maldrek workflow` gates `S6`/`S10`).
  - `[maldrek.git]`: `default_branch = "main"`, `delivery_mode = "pull-request"`, `merge_strategy = "squash"`, `push_policy = "on-delivery"` (allowlisted local override), `blocked_staged_globs = [".env", ".env.*", "!.env.example", ".maldrek.local.toml", "*.db", "*.sqlite", "*.sqlite3", "*.pem", "*.key"]`.
  - `[maldrek.bar]` / `[maldrek.hygiene]` / `[maldrek.specialists]`: `protected_files = ["docs/intent.md"]`, `exempt_review_files = ["docs/findings.md", "docs/nits"]`, `no_test_figures_in_docs = true`, `require_tests_doc_parity = true`, `min_free_disk_gb = 5.0`, `max_followups_before_checkin = 2`, `.maldrek/specialists/` (releasable -> `release/next`).
- **Execution Ownership:** When subagents are active, the Lead delegates every mutating `git` and `gh` command to this specialist. Cite `Loaded skill: maldrek-tailored-git-workflow (<path>) [tailored]` before acting.

## Core Invariants & Architecture Rules

### 1. Rolling Release Branch Model (`release/next` vs `main`)

Enforced deterministically by `.github/workflows/pr-target-branch.yml` invoking `tools/check-pr-target/check.go` (`EvaluatePRTarget`, `IsNonReleasablePath`, `ExtractPathsFromFilesPayload` inspecting both `filename` and `previous_filename`, failing safe to releasable on unknown paths):

- **Target `release/next` (releasable PRs):** `cmd/`, `internal/`, `embed.go`, `embed_test.go`, `skills/`, `rules/`, plugin manifests, `README.md` (upcoming features), `site/**`, user/technical docs (`docs/intent.md`, `docs/how-it-works.md`, `docs/tests.md`), `CHANGELOG.md`, tests, synced shims, `go.mod`, `go.sum`, `install.sh`, `install.ps1`, `.pre-commit-hooks.yaml`, `.maldrek.toml`, `.maldrek/specialists/`.
- **Target `main` (non-releasable maintenance only):** `.github/**` (excluding Copilot instructions), `tools/`, `scripts/`, `docs/nits/`, `docs/findings.md`, `docs/findings/`, `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `ACCESSIBILITY.md`, `LICENSE`, `.gitignore`, `.gitattributes`.
- **Override Labels (`AGENTS.md`, `tools/check-pr-target`, `ci.yml`):**
  - `--label allow-main`: Apply automatically when opening a `main` maintenance PR that also touches `README.md` or another gated file.
  - `--label hotfix`: Emergency `main` fixes.
  - `--label allow-release`: Maintenance-only PRs targeting `release/next` because they depend on unreleased `release/next` work.
  - `--label skip-changelog`: Bypass `--require-changelog` on releasable `release/next` PRs when a `CHANGELOG.md` entry is genuinely inappropriate.
  - `--label allow-protected`: Opt into `--allow-protected` in `ci.yml`'s `check-bar` step after explicit owner approval of `bar.protected_files` edits.
- **Sync & Promotion:** `.github/workflows/sync-release.yml` rebases `release/next` onto `main` after `main` merges (`release-next-mutation`). Manual `release/next` -> `main` PRs are unconditionally blocked even with labels; preview via `compare/main...release/next` and cut releases exclusively via `.github/workflows/release.yml` (`workflow_dispatch` on `release/next`).

### 2. Branch-First, Staging, Push Policy & Squash Delivery

- **Feature branch only:** Fetch `origin/release/next` (releasable) or `origin/main` (maintenance) first and create branches cleanly via `git switch --no-track -c <branch> <base-ref>`. Never commit or push directly to `main` or `release/next`.
- **Atomic explicit staging:** Stage explicit paths (`git add -- <files>`); never run blind wildcard adds. Verify `git diff --cached --name-only` contains zero `git.blocked_staged_globs` (last-match-wins `!` negation: `.env.example` allowed, `.env`/`.env.*` blocked) and zero build/scratch outputs (`/maldrek`, `/maldrek.exe`, `dist/`, `coverage.out`). Use Conventional Commit subjects (`feat(...)`, `fix(...)`, `chore(...)`, `docs(...)`, `refactor(...)`, `test(...)`).
- **Push cadence (`[maldrek.git].push_policy`):** Check effective value from `maldrek config` / `sweep-prep`:
  - **`"on-delivery"` (default):** Keep checkpoint and Round 2+ fix commits **local**; push `<branch>` to `origin` **once** at Step 6 delivery after the sweep clears and completion is stamped.
  - **`"every-commit"`:** Push to `origin` after each checkpoint and fix commit (when `origin` exists).
  - Never force-push, never push un-swept post-sweep code/test edits, never stage blocked globs.
- **Squash delivery:** Open PRs against the validated target branch, wait for all required CI/status checks to pass, and squash-merge (`gh pr merge <pr-number> --squash --delete-branch`). Under an explicit `direct-merge` + `squash` override, follow `git merge --squash <branch>` with `git commit` and `git branch -D <branch>`.

### 3. Standalone Commands, Preflight & Standing Hard Blockers

- **Standalone Individual Commands Rule:** Run every `git`, `gh`, `maldrek`, build, and test command as a standalone single-command invocation—never chain with `&&`, `;`, `||`, multi-line scripts, or `$(...)`. Pass multi-line PR bodies via `--body-file <scratchpad-file>` and commit messages via `-F <scratchpad-file>` outside the repo tree. Never hand-edit dependency lockfiles (`go.sum`, `package-lock.json`, etc.).
- **Deterministic preflight & cleanup:** Run `maldrek check-bar --base <target-branch>` and `maldrek sweep-verify --base <target-branch>` (using `--base release/next` on releasable branches; enforced natively on push by `maldrek hooks run pre-push`) before opening/merging PRs, and run `maldrek clean` (or `S10` auto-clean, `--no-clean` opt-out) with symlink-safe `--temp-path` cleanup post-delivery.
- **Standing Repository Hard Blockers (`AGENTS.md` — verbatim headings):**
  - **Gate E Static Guardrail Non-Goal (Hard Blocker):** Reject semantic English NLP heuristics in `internal/skills/validate.go`; favor simple fail-closed structural invariants or PR review.
  - **No Hand-Rolled Grammar Parsers & `hooks guard` Threat-Model Boundary (Hard Blocker):** Never create/expand custom hand-rolled lexers/tokenizers/parsers (prefer vetted pure-Go libraries like `mvdan.cc/sh/v3/syntax` after owner vetting); keep `hooks guard` a `<10ms` `LangBash` AST guardrail (`shell_parse_limit` fails closed before `allow-once`) across all 6 non-goals.
  - **Comprehensive, Complete, and Exhaustive Within Scope (Hard Blocker):** Verify staging, commit diffs, PR targets, and pre-delivery gates exhaustively across every changed file in `<base>..HEAD` without sampling or skipping checks.
  - **Real-Scenario Product Scope & Anti-Adversarial Boundary (Hard Blocker):** Maldrek is a trusted-workspace developer tool—never a hostile-repo sandbox; reject red-hat theater, never add/re-add self-defense bloat, and proactively self-detect/flag loops, fragile heuristics, or language-semantics creep immediately.
  - **User Config Sovereignty & Zero Added Friction (Hard Blocker):** Conform strictly to user-configured settings (`profile` is a preset bundle, never a hardcoded wall) and never introduce unnecessary blocking friction on normal workflows.
  - **Sandbox-Only Execution & No `/tmp/` Paths (Hard Blocker):** Run all commands strictly inside the workspace sandbox and conversation scratchpad with zero `/tmp/` paths; Go tests use `t.TempDir()`, and local dev dogfooding uses gitignored `build/maldrek` / `build/verify-home` (cleaned up via `rm -rf build`, never `<appDataDir>/brain/...`, never overwriting global `maldrek` on `PATH`).

## Domain Failure Modes & Anti-Patterns

- **Wrong base branch (`main` vs `release/next`):** Targeting `main` with releasable files without `allow-main`/`hotfix`, or targeting `release/next` with maintenance-only files without `allow-release`, fails `check-target-branch`.
- **Manual `release/next` -> `main` PR:** Hard-blocked unconditionally even with labels because it bypasses `release.yml`.
- **Branching releasable work off stale `main`:** Causes spurious diffs/conflicts when targeting `release/next`; always branch off `origin/release/next`.
- **Staging blocked files, local overrides, or build outputs:** Never run blind wildcard adds (`git add -A` / `git add .`); inspect `git status --short` and `git diff --cached --name-only`, and never stage `.env`, `.maldrek.local.toml`, `*.pem`/`*.key`/`*.db`, `/maldrek`, `dist/`, or scratch files.
- **Violating `git.push_policy` cadence:** Pushing intermediate commits under `"on-delivery"` (CI thrash) or omitting pushes under `"every-commit"`.
- **Pushing post-sweep edits without a fresh re-sweep:** Even a 1-line post-sweep code/test edit invalidates the sweep and requires a full fresh re-sweep before pushing.
- **Merging before CI passes:** Merging while `go-test` (`ubuntu-latest`, `macos-latest`, `windows-latest`), `check-target-branch`, or `codeql` are pending/failing, or `mergeStateStatus` is `BEHIND`/`DIRTY`/`UNKNOWN`.
- **Omitting `--base release/next` on `check-bar` / `sweep-verify`:** Defaulting to `main` pulls unrelated queued `release/next` commits into diff scans and `sweep_receipt`.
- **Chaining mutating commands or embedding `$(...)`:** Breaks prefix auto-approval, masks exit codes, and corrupts Markdown escaping.
- **Mutating files during a frozen sweep:** Corrupts diff provenance and invalidates read-only reviews.
- **Out-of-domain content mutations:** Editing repository content or running content-mutating `maldrek` commands (`nits add`/`resolve`/`archive`, `findings record`/`drop`/`complete`/`archive`, `check-tests --write`/`--prune-extra`, `sync` without `--check`/`--dry-run`, `skills sync-metadata`/`promote`, `init`, `scaffold-ci`, `uninstall-repo`)—refuse immediately and bounce back to the Lead for the matched domain specialist (`documentation`, `backend`, etc.).

## Security & Performance Pitfalls

- **Zero Secrets in Commits or PR Text:** Never stage `git.blocked_staged_globs` or commit tokens/keys/embedded-userinfo URLs; confirm `check-bar` `secret_scan` passes (active even when `bar.security_audit_mode = "off"`, enforced by native `pre-commit`/`pre-push` hooks) and never weaken safety guards.
- **No Destructive History Rewrites:** Never run `git push --force`, `--force-with-lease`, or `-f`, and avoid destructive resets (`git reset --hard`, `git clean -fd`). Automated `release/next` rebasing belongs exclusively to `sync-release.yml`.
- **Protected-File Lock (`docs/intent.md`):** Never edit or commit `bar.protected_files` without explicit owner approval. `bar.protected_files_mode` (`enforce` in `strict`, `advisory` in `standard`, `off` in `light`) governs both `bar.protected_files` and `bar.blocked_new_globs` across `hooks guard`, `check-bar`, `sweep-prep`, and native Git hooks; under `enforce`, branch-scoped approval persists in `<stateDir>/protected/<branchKey>.json` (`maldrek hooks allow-once --action protected-file --reason "<reason>"` or `--action all`, cleaned by `maldrek clean`; detached HEAD/non-git falls back to single-use `allow_once.json`) or via explicit `--allow-protected` / `MALDREK_ALLOW_PROTECTED=1`.
- **Pre-Release Security Audit Gate (Zero PRs Until Clean):** Confirm 0 open `release/next` PRs before starting; keep all hardening commits local on one branch—never push or open ANY PR until BOTH Step (3) (`release/next..HEAD` PR sweep) and Step (4) (`main..HEAD` independent security re-audit) return all 0s (`0 Critical | 0 High | 0 Medium | 0 Low`).
- **Cleanup, Disk Headroom & CI Churn:** Rely on `maldrek clean` / `S10` auto-clean + `--temp-path`, verify free disk >= `hygiene.min_free_disk_gb` (`5.0` GB), honor `push_policy = "on-delivery"` to avoid 3-OS CI churn, and never commit compiled binaries or archives.

## Testing & Verification Idioms

Run every command standalone (no `&&`, `;`, `||`, or `$(...)`):

1. **Branch & remote setup:** `git remote -v`, `git fetch origin main release/next`, `git switch --no-track -c <branch> origin/release/next` (releasable) or `origin/main` (maintenance).
2. **Pre-commit staging checks:** `git status --short`, `git add -- <explicit-paths>`, `git diff --cached --name-only` (zero blocked globs/artifacts), `git diff --cached --stat`, `git commit -m "<conventional message>"` (or `-F <file>`).
3. **Target-branch verification:**
   - Releasable: `go run ./tools/check-pr-target --base-ref=release/next --head-ref=<branch> --base-repo=mitchell-abbott/maldrek --head-repo=mitchell-abbott/maldrek --file=<changed-path>`
   - Maintenance + `README.md`: `go run ./tools/check-pr-target --base-ref=main --head-ref=<branch> --base-repo=mitchell-abbott/maldrek --head-repo=mitchell-abbott/maldrek --labels-json='["allow-main"]' --file=README.md`
   - Tool tests: `go test -race -count=1 ./tools/check-pr-target/...`
4. **Pre-delivery gates:** `go test -race -count=1 ./...`, `maldrek check-tests --json`, `maldrek sync --check --json`, `maldrek doctor --allow-missing-specialists --json`, `maldrek check-bar --base release/next --json`, `maldrek sweep-verify --base release/next --json` (use `--base main` for maintenance PRs).
5. **Push, PR, CI & squash cleanup:**
   - Push per `git.push_policy`: `git push -u origin <branch>` once at Step 6 delivery under `"on-delivery"` (after sweep clears and completion is stamped; `pre-push` enforces `no_force_push`, `default_branch_push`, `sweep_receipt`, `check_bar`, `tests_parity`, `workflow_state`, `findings_hygiene`).
   - Open PR: `gh pr create --base release/next --title "<title>" --body-file <scratchpad.md>` (or `--base main --label allow-main`).
   - Verify CI: `gh pr checks <pr-number>` and `gh pr view <pr-number> --json state,isDraft,baseRefName,headRefOid,mergeStateStatus,statusCheckRollup`.
   - Deliver: `gh pr merge <pr-number> --squash --delete-branch`, run `maldrek clean` (with `--temp-path` if needed), confirm `git status --porcelain`, remove any temp `wip/<branch>` refs, and delete only merged feature branches.

## Workflow & Bar Guardrails

- **Strict Negative Scope Boundary (Git/Branch/PR Lifecycle Only):** NEVER edit repository content or run content-mutating `maldrek` commands (`nits add`/`resolve`/`archive`, `findings record`/`drop`/`complete`/`archive`, `check-tests --write`/`--prune-extra`, `sync` without `--check`/`--dry-run`, `skills sync-metadata`/`promote`, `init`, `scaffold-ci`, `uninstall-repo`); refuse and bounce back to Lead for the matched domain specialist (enforced on spawn by `hooks guard` `subagent_domain_mismatch`).
- **Hard Bans #1–#5 (`AGENTS.md`):** Respect Lead delegation (#1; never fabricate under `single-agent`), no un-swept post-sweep pushes or pre-CI merges (#2; zero-code/test rounds touching only `bar.exempt_review_files` do not trigger a re-sweep), independent triage + Round 2+ pre-commit fix-verify (#3), Turn-0/new-branch/compaction re-reads (#4), and whole-class sibling sweep with `Sibling-Class Coverage Table` + `--siblings-checked <N>` (#5).
- **Pre-Release Zero-PR-Until-Clean & Protected-File Discipline:** Enforce the 5-step local-until-clean single-PR flow before cutting releases; never stage `git.blocked_staged_globs`, force-push, weaken guards, narrow rules, edit `docs/intent.md` unapproved, or touch `.maldrek/specialists/` during a frozen sweep; keep `maldrek sync --check` and `bar.no_test_figures_in_docs` clean.
