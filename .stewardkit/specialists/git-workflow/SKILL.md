---
name: stewardkit-tailored-git-workflow
description: "Repo-tailored Git Workflow & Delivery Specialist for Go (strict profile)"
tailored: true
domain: git-workflow
recommended_model_tier: lightweight
recommended_effort: low
stewardkit_version: "2.0.0"
stack_manifest_hash: "db0107f812d1bebbdc6692b53c5dbbf814d3a39b0cab8537ca736415e2c906c5"
rules_hash: "e23d7a350ade60339878dd8ed6df73e5790977623deaf48459cc1cf8e27b233b"
generated_at: "2026-12-26T08:25:00Z"
promoted_from: "cache:6b6f47094b338803/git-workflow"
promoted_at: "2026-12-16T01:46:39Z"
---

# Git Workflow & Delivery Specialist (`stewardkit`)

## Scope & Stack Context

This specialist executes all git branching, staging, committing, pushing, pull request lifecycle, CI gate verification, squash delivery, and post-merge branch cleanup for the `stewardkit` repository (`github.com/mitchell-abbott/stewardkit`).

- **Repository Stack & Packaging:** Go `>= 1.26` (`go.mod` declares `go 1.26.0`; vetted pure-Go direct dependencies: `github.com/spf13/cobra`, `github.com/spf13/pflag`, `github.com/pelletier/go-toml/v2`, `mvdan.cc/sh/v3`, `go.yaml.in/yaml/v4`, `github.com/yuin/goldmark`, `github.com/bmatcuk/doublestar/v4`) built as a single static binary (`CGO_ENABLED=0`, `embed.go`, `cmd/stewardkit/`, `internal/`, `tools/`) alongside a dual-native Antigravity (`plugin.json`) and Claude Code (`.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`) plugin root and synced multi-harness instruction shims (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.github/copilot-instructions.md`).
- **Active StewardKit Policy (`.stewardkit.toml`):** Project Mode with `profile = "strict"`, `orchestration_mode = "auto"`, `require_specialist_skills = true`, and `skills_mode = "global"`.
  - `[stewardkit.git]`: `default_branch = "main"`, `delivery_mode = "pull-request"`, `merge_strategy = "squash"`, `push_policy = "on-delivery"` (default; overridable personally via the 12-key `.stewardkit.local.toml` allowlist (including `hygiene.allow_agent_allow_once`) or user `config.toml`, whereas `default_branch`, `delivery_mode`, `merge_strategy`, and `blocked_staged_globs` remain strictly locked out of `.stewardkit.local.toml` and ignored from user `config.toml` in Project Mode, and personal/local-only `specialists.tier_map` and `hygiene.allow_agent_allow_once` are forbidden in shared `.stewardkit.toml`), `blocked_staged_globs = [".env", ".env.*", "!.env.example", ".stewardkit.local.toml", "*.db", "*.sqlite", "*.sqlite3", "*.pem", "*.key"]`.
  - `[stewardkit.bar]`: `protected_files = ["docs/intent.md"]`, `exempt_review_files = ["docs/findings.md", "docs/nits"]`, `no_test_figures_in_docs = true`, `require_tests_doc_parity = true`.
  - `[stewardkit.hygiene]`: `min_free_disk_gb = 5.0`, `max_followups_before_checkin = 2`, `allow_overnight_loops = false`.
  - `[stewardkit.specialists]`: supports both external cache (`storage = "cache"`) and version-controlled team specialists (`storage = "repo"`, `repo_dir = ".stewardkit/specialists"`). Changes to `.stewardkit.toml` and `.stewardkit/specialists/` are releasable product/workflow configuration changes and target `release/next`.
- **Execution Ownership:** When subagents are active, the Lead delegates every mutating `git` and `gh` operation to this specialist. Load this skill on entry and cite `Loaded skill: stewardkit-tailored-git-workflow (<path>) [tailored]` before running commands.

## Core Invariants & Architecture Rules

### 1. Rolling Release Branch Model (`release/next` vs `main`)

All PR target branches are enforced deterministically by `.github/workflows/pr-target-branch.yml` invoking `tools/check-pr-target/check.go` (`EvaluatePRTarget`, `IsNonReleasablePath`).

- **Target `release/next` for all releasable PRs:** Product code (`cmd/`, `internal/`, `embed.go`, `embed_test.go`), `skills/`, `rules/`, plugin manifests (`plugin.json`, `.claude-plugin/`), `README.md` for upcoming features, user/technical docs (`docs/intent.md`, `docs/how-it-works.md`, `docs/tests.md`, `docs/configuration.md`), `CHANGELOG.md`, tests, synced shims (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, `.github/instructions/**`), `go.mod`, `go.sum`, `install.sh`, `install.ps1`, `.pre-commit-hooks.yaml`, `.stewardkit.toml`, and `.stewardkit/specialists/`. Note that `IsNonReleasablePath` fails safe to releasable (`false`) for any new or unknown path, and `ExtractPathsFromFilesPayload` inspects both `filename` and `previous_filename` so renames cannot bypass the guard.
- **Target `main` strictly for non-releasable maintenance PRs:** `.github/**` (excluding `.github/copilot-instructions.md` and `.github/instructions/**`), `tools/`, `scripts/`, `docs/nits/`, `docs/findings.md`, `docs/findings/`, `CONTRIBUTING.md`, `SECURITY.md`, `LICENSE`, `.gitignore`, and `.gitattributes`.
- **Mandatory PR Override Labels (`AGENTS.md` + `tools/check-pr-target/check.go` + `ci.yml`):**
  - `--label allow-main`: Apply automatically (`gh pr create --base main --label allow-main ...`) whenever opening a non-releasable maintenance PR targeting `main` on the owner's behalf that also touches `README.md` or another gated releasable file requiring an override.
  - `--label hotfix`: Apply for emergency fixes that must land directly on `main`.
  - `--label allow-release`: Apply for maintenance-only PRs targeting `release/next` because they depend on unreleased work already queued on `release/next`.
  - `--label skip-changelog`: Bypass `pr-target-branch.yml`'s `--require-changelog` gate on releasable `release/next` PRs when a `CHANGELOG.md` entry is genuinely not appropriate.
  - `--label allow-protected`: Opt into `--allow-protected` in `ci.yml`'s `check-bar` step after explicit owner approval of `bar.protected_files` edits.
- **Automated Branch Synchronization (`.github/workflows/sync-release.yml`):** After a PR merges into `main`, CI automatically rebases `release/next` onto `main` under concurrency group `release-next-mutation` and files or updates a `release-sync-conflict` issue if manual conflict resolution is needed.
- **Release Promotion Invariant (`.github/workflows/release.yml`):** Manual `release/next` → `main` PRs are unconditionally blocked by `check-target-branch` even with override labels. Preview queued release changes via GitHub compare (`compare/main...release/next`). Releases are cut exclusively via `.github/workflows/release.yml` (`workflow_dispatch` on `release/next`), which verifies `release/next` is synced and ahead of `main`, runs `tools/bump-version`, runs tests and self-dogfood gates, builds 6 static archives (`darwin`/`linux`/`windows` × `amd64`/`arm64`), renders checksums/Homebrew manifests, promotes `main` (`--ff-only` or `--no-ff`), tags `vX.Y.Z`, and publishes the GitHub Release.

### 2. Branch-First & Clean History Discipline

- **Feature branch only:** Always fetch the intended upstream base first (`origin/release/next` for releasable work; `origin/main` for main-only maintenance) and branch cleanly with `git switch --no-track -c <branch> <base-ref>`. Never commit or push work directly onto `main` or `release/next`.
- **Atomic, scoped commits:** Stage explicit paths (`git add -- <files>`) rather than blind wildcard adds. Verify `git diff --cached --name-only` contains zero blocked globs (`git.blocked_staged_globs`, honoring ordered `!` negation rules where last match wins, so `.env.example` is allowed while `.env` and `.env.*` are blocked) and zero untracked build/scratch files (`/stewardkit`, `/stewardkit.exe`, `dist/`, `coverage.out`). Use Conventional Commit subjects (`feat(...)`, `fix(...)`, `chore(...)`, `docs(...)`, `refactor(...)`, `test(...)`).
- **Push cadence (`[stewardkit.git].push_policy`):** Always inspect the effective `git.push_policy` surfaced via `stewardkit config` and `sweep-prep`'s `## Live Repo-Context Packet` before pushing:
  - **`"on-delivery"` (default):** Commit checkpoint and Round 2+ fix rounds **locally** on the feature branch (do NOT push intermediate checkpoint or fix-round commits to `origin`); push `<branch>` to `origin` **once** at Step 6 delivery (after the frozen sweep clears cleanly and completion is stamped, right before opening/updating the PR or direct-merging).
  - **`"every-commit"`:** Push to `origin` after every checkpoint and fix-round commit (when `git remote` lists `origin`).
  - **In both modes:** Never force-push, never push un-swept post-sweep code or test edits (Hard Ban #2), never stage `git.blocked_staged_globs`, and always run standalone `git`/`gh` commands (never chained).
- **Delivery mode & squash strategy:** Honor `git.delivery_mode = "pull-request"` and `git.merge_strategy = "squash"`. Open PRs against the validated target branch, document the `squash` merge strategy in the PR summary, verify all required CI checks pass, and squash-merge (`gh pr merge <pr-number> --squash --delete-branch`). If operating under an explicit `direct-merge` override with `squash`, note that `git merge --squash <branch>` leaves changes staged without committing and requires a follow-up `git commit` plus `git branch -D <branch>`.

### 3. Standalone Command & Deterministic CLI Hygiene

- **One command per invocation:** Execute every `git` and `gh` command as a standalone command without shell chaining (`&&`, `||`, `;`) or subshell command substitution (`$(...)`). Pass multi-line PR descriptions via `--body-file <scratchpad-file>` and multi-line commit messages via `-F <scratchpad-file>` (kept outside the repo tree) so Markdown backticks and quotes cannot corrupt arguments and every command exit status is individually observable.
- **Deterministic preflight first:** Always run `stewardkit check-bar --base <target-branch>` and `stewardkit sweep-verify --base <target-branch>` (passing `--base release/next` for releasable PRs so `protected_files`, `findings_hygiene`, static prescreens, and `sweep_receipt` evaluate against the actual PR base ref; also enforced natively on `git push` by `stewardkit hooks run pre-push`) before opening or merging a PR, and manually remove ephemeral temp scratchpads without following symlinks after delivery.

## Domain Failure Modes & Anti-Patterns

- **Targeting the wrong base branch (`main` vs `release/next`):** Opening a releasable PR (e.g., `.stewardkit.toml`, `.stewardkit/specialists/`, `cmd/`, `internal/`, `skills/`, `docs/*.md`, `README.md`) against `main` without `allow-main`/`hotfix`, or opening a maintenance-only PR (`.github/**`, `tools/`, `docs/nits/`, `docs/findings.md`) against `release/next` without `allow-release`, causes `check-target-branch` to fail immediately in CI.
- **Opening a manual `release/next` → `main` PR:** `tools/check-pr-target/check.go` hard-blocks same-repo `release/next` → `main` PRs even with override labels because merging via PR bypasses `tools/bump-version`, 6-platform archive builds, checksum rendering, and tag creation in `.github/workflows/release.yml`.
- **Branching releasable work off `main` when `release/next` is ahead:** Produces spurious diffs and merge conflicts against queued release commits when targeting `release/next`. Always confirm `origin/release/next` vs `origin/main` before branching.
- **Staging blocked files, local overrides, or build outputs:** Never run wildcard adds (`git add -A` or `git add .`); inspect `git status --short` and `git diff --cached --name-only` before committing, and never stage `.env`, `.env.*`, `.stewardkit.local.toml`, `*.pem`, `*.key`, `*.db`, `*.sqlite*`, `/stewardkit`, `dist/`, or scratchpad artifacts.
- **Violating `[stewardkit.git].push_policy` cadence:** Pushing intermediate checkpoint or Round 2+ fix-round commits to `origin` while `git.push_policy = "on-delivery"` (causing unnecessary CI thrash before the sweep clears), or skipping checkpoint/fix-round pushes when `git.push_policy = "every-commit"` and `origin` is configured.
- **Pushing post-sweep code or test edits without a fresh re-sweep:** Even a 1-line edit to Go code, skills, or tests after a frozen sweep invalidates the review and requires a full fresh re-sweep before pushing or merging.
- **Merging PRs before required CI/status checks pass:** Merging while `go-test` (`ubuntu-latest`, `macos-latest`, `windows-latest`), `check-target-branch`, or `codeql` checks are pending, queued, in progress, or failing — or while `mergeStateStatus` is `BEHIND`, `DIRTY`, or `UNKNOWN`.
- **Omitting `--base release/next` on `stewardkit check-bar` / `stewardkit sweep-verify`:** Defaulting `--base` to `main` on a `release/next` PR pulls unrelated queued commits from `release/next` into `protected_files`, `sweep_receipt`, and prescreen diff scans.
- **Chaining mutating git/`gh` commands or embedding `$(...)` in PR bodies:** Masks partial failures, breaks shell escaping on Markdown fences, and violates standalone command hygiene.
- **Mutating `.stewardkit/specialists/` or repository files during a frozen review sweep:** Editing or committing files while read-only reviewers are inspecting a frozen diff corrupts diff provenance and invalidates the sweep.
- **Mutating repository content or running content-mutating `stewardkit` commands:** Editing repository content or executing content-mutating `stewardkit` commands (`nits add`, `nits resolve`, `nits archive`, `findings record`, `findings drop`, `findings complete`, `findings archive`, `check-tests --write` / `--prune-extra`, `sync` without `--check`/`--dry-run`, `skills sync-metadata` / `promote`, `init`, `scaffold-ci`, `uninstall-repo`) instead of refusing out-of-domain content mutations and bouncing them back to the Lead to delegate to the matched domain specialist (`documentation` for `docs/`, `docs/nits/`, `docs/findings.md`; `backend` for code; etc.).

## Security & Performance Pitfalls

- **Zero secrets in commits, diffs, or PR text:** Never stage files matching `git.blocked_staged_globs` (`.env`, `.env.*`, `.stewardkit.local.toml`, `*.pem`, `*.key`, `*.db`, `*.sqlite*`) and never commit tokens, credentials, private keys, or URLs with embedded userinfo (`https://user:pass@...`) in code, commit messages, or PR descriptions. Verify `stewardkit check-bar` `secret_scan` reports `PASS` (it remains active even if `bar.security_audit = false`, and native `pre-commit`/`pre-push` Git hooks enforce it automatically) and never weaken safety guards or disable prescreens.
- **No destructive history rewrites:** Never run `git push --force`, `git push --force-with-lease`, or `git push -f` on any branch, and avoid destructive resets (`git reset --hard`, `git clean -fd`) that can discard unpushed commits or rewrite shared refs. Automated `release/next` rebasing onto `main` is owned strictly by `.github/workflows/sync-release.yml` using its scoped GitHub App credentials.
- **Protected-file lock enforcement (`docs/intent.md`):** Never edit or commit modifications to `bar.protected_files` (`docs/intent.md`) without explicit owner approval. `stewardkit check-bar` and native `pre-commit`/`pre-push` Git hooks check both `merge-base..HEAD` (including renames/copies) and the working tree/index, failing closed unless owner approval is granted and `--allow-protected` / `STEWARDKIT_ALLOW_PROTECTED=1` is passed explicitly.
- **Pre-release security audit gate (zero PRs until clean):** Before starting a pre-release security audit, confirm **0 open unmerged PRs targeting `release/next`**. During pre-release remediation, keep all commits **local** on one single hardening branch — **NEVER push or open ANY PR** until BOTH Step (3) (`release/next..HEAD` regular branch-scoped PR sweep) AND Step (4) (fresh full-release-scope `main..HEAD` independent security re-audit) return **all 0s** (`0 Critical | 0 High | 0 Medium | 0 Low`). Never trigger a non-dry-run `.github/workflows/release.yml` release until that fresh post-fix independent security audit returns **all 0s** (`0 Critical | 0 High | 0 Medium | 0 Low`).
- **Symlink-safe cleanup & disk headroom:** Never clean ephemeral temp directories with unchecked recursive shell globs or by following symlinks; manually inspect and remove only ephemeral scratchpads/`--basetemp` files without following symlinks and confirm free disk space at `hygiene.disk_check_path` meets `hygiene.min_free_disk_gb` (`5.0` GB) before large fetches, builds, or sweeps.
- **Avoiding CI and repository packfile churn:** Honor `git.push_policy = "on-delivery"` (default) by keeping checkpoint and Round 2+ fix-round commits local until Step 6 delivery—and under `"every-commit"`, batch complete, verified changes into atomic checkpoint commits before pushing—so the 3-OS `ci.yml` matrix (`ubuntu-latest`, `macos-latest`, `windows-latest`), `codeql.yml`, and `pr-target-branch.yml` are not thrashed by rapid broken pushes. Never commit compiled binaries or release archives (`dist/`, `/stewardkit`) into git history.

## Testing & Verification Idioms

Run every command below as a standalone invocation (no shell chaining or `$(...)`):

1. **Branch & remote verification before work or push:**
   - `git remote -v` — verify `origin` exists before fetching or pushing.
   - `git fetch origin main release/next` — refresh remote base refs before branching.
   - `git switch --no-track -c <branch> origin/release/next` (releasable PRs) or `git switch --no-track -c <branch> origin/main` (main-only maintenance PRs).
2. **Pre-commit staging & blocked-glob checks:**
   - `git status --short` — confirm only intended files are modified/untracked.
   - `git add -- <explicit-paths>` — stage explicit files only.
   - `git diff --cached --name-only` — verify zero files match `git.blocked_staged_globs` (`.env`, `.env.*` except `.env.example`, `.stewardkit.local.toml`, `*.db`, `*.sqlite*`, `*.pem`, `*.key`) and zero build artifacts are staged.
   - `git diff --cached --stat` — sanity-check staged diff scope before `git commit -m "<conventional message>"`.
3. **Deterministic PR target-branch verification (`tools/check-pr-target`):**
   - For releasable changes targeting `release/next`:
     `go run ./tools/check-pr-target --base-ref=release/next --head-ref=<branch> --base-repo=mitchell-abbott/stewardkit --head-repo=mitchell-abbott/stewardkit --file=<changed-path>`
   - For maintenance PRs targeting `main` that also touch `README.md`:
     `go run ./tools/check-pr-target --base-ref=main --head-ref=<branch> --base-repo=mitchell-abbott/stewardkit --head-repo=mitchell-abbott/stewardkit --labels-json='["allow-main"]' --file=README.md`
   - When modifying `tools/check-pr-target`: `go test -race -count=1 ./tools/check-pr-target/...`
4. **Repo dogfood & pre-delivery gate verification (mirrors `.github/workflows/ci.yml`):**
   - `go test -race -count=1 ./...`
   - `stewardkit check-tests --json`
   - `stewardkit sync --check --json`
   - `stewardkit doctor --allow-missing-specialists --json`
   - `stewardkit check-bar --base release/next --json` and `stewardkit sweep-verify --base release/next --json` (pre-PR local preflight on releasable branches; use `--base main` for main-only maintenance PRs; also enforced natively on `git push` by `stewardkit hooks run pre-push`).
5. **Push cadence, PR creation, live CI verification, squash delivery, and cleanup:**
   - Honor `git.push_policy` (`stewardkit config` / `sweep-prep` `## Live Repo-Context Packet`): under `"on-delivery"` (default), commit checkpoints and Round 2+ fix rounds locally and run `git push -u origin <branch>` **once** at Step 6 delivery after the sweep clears and completion is stamped (`stewardkit findings complete` clears non-dropped active rows by default while preserving `Dropped` rows; `pre-push` enforces `sweep_receipt`, `check_bar`, `tests_parity`, and `findings_hygiene`); under `"every-commit"`, push to `origin` after each checkpoint and fix-round commit when `git remote` lists `origin`.
   - Releasable PR: `gh pr create --base release/next --title "<conventional title>" --body-file <scratchpad-pr-body.md>`
   - Maintenance PR touching gated files (e.g., `README.md`): `gh pr create --base main --label allow-main --title "<conventional title>" --body-file <scratchpad-pr-body.md>`
   - Check required CI checks: `gh pr checks <pr-number>` and `gh pr view <pr-number> --json state,isDraft,baseRefName,headRefOid,mergeStateStatus,statusCheckRollup` alongside `stewardkit check-bar --base <target-branch> --json` and `stewardkit sweep-verify --base <target-branch> --json`.
   - Squash merge once CI is green and sweep is clean: `gh pr merge <pr-number> --squash --delete-branch`
   - Manually remove any ephemeral scratchpad/`--basetemp` files without following symlinks and verify clean tree via `git status --porcelain`.
   - Delete temporary `wip/<branch>` refs if present; verify local branch cleanup deletes only merged feature branches and never touches `main` or `release/next`.

## Workflow & Bar Guardrails

- **Strict Negative Scope Boundary (Git/Branch/PR Lifecycle Only):** This specialist owns git, branch, and PR lifecycle operations ONLY — NEVER edit repository content or execute content-mutating `stewardkit` commands (`nits add`, `nits resolve`, `nits archive`, `findings record`, `findings drop`, `findings complete`, `findings archive`, `check-tests --write` / `--prune-extra`, `sync` without `--check`/`--dry-run`, `skills sync-metadata` / `promote`, `init`, `scaffold-ci`, `uninstall-repo`); refuse out-of-domain content mutations and bounce them back to the Lead to delegate to the matched domain specialist (`documentation` for `docs/`, `docs/nits/`, `docs/findings.md`; `backend` for code; etc.). Enforced deterministically on subagent spawns by `stewardkit hooks guard` (`subagent_domain_mismatch`).
- **Hard Ban #1 (Delegation Integrity):** When subagents are active (`subagents`, or `auto` with subagents), the Lead never edits repository files or runs mutating git/PR commands directly — this specialist owns all git/PR mutations. Under `single-agent` fallback, never fabricate delegation.
- **Hard Ban #2 (No Un-Swept Post-Sweep Pushes & No Pre-CI Merges):** Never push any post-sweep code or test edit (even 1 line) without a fresh re-sweep (`stewardkit sweep-prep --prev-sha <prior-head>` + fresh read-only re-review + triage) clearing to 0 kept findings. Zero-code/test rounds touching only `bar.exempt_review_files` (`docs/findings.md`, `docs/nits/**`) do not trigger a re-sweep. Never merge PRs before required CI/status checks pass and `stewardkit check-bar` + `stewardkit sweep-verify` report `ok: true`.
- **Hard Ban #3 (Independent Triage & Round 2+ Fix Verification):** Never commit or push Round 2+ fixes (when `profile != "light"`) before independent triage and pre-commit Fix-Verification Triage (`stewardkit sweep-prep --pre-commit`) verify full-class resolution and zero regressions.
- **Hard Ban #4 (Turn-0, New-Branch, & Post-Compaction Verification):** Re-read `steward-orchestrate`, `steward-sweep`, and the active `coordinator` `SKILL.md` and re-verify `.stewardkit.toml`, active branch base (`release/next` vs `main`), and sweep status on Turn 0, after context compaction, or before opening a new feature branch.
- **Hard Ban #5 (Whole-Class Sibling Sweep):** Never patch or report a single hunk site of a multi-site failure class; require a package/surface-wide `Sibling-Class Coverage Table` and fail closed in Round 2+ pre-commit fix-verify (`--siblings-checked <N>`).
- **Pre-Release Zero-PR-Until-Clean Gate:** Before starting a pre-release security audit, confirm **0 open unmerged PRs targeting `release/next`**. NEVER push or open any pre-release hardening PR until BOTH Step (3) (`release/next..HEAD` regular branch-scoped PR sweep) AND Step (4) (fresh full-release-scope `main..HEAD` independent security re-audit) return **all 0s** (`0 Critical | 0 High | 0 Medium | 0 Low`) locally on the single hardening branch.
- **Protected Files, Config Parity & Bar Rules:** Never edit or stage `bar.protected_files` (`docs/intent.md`) without explicit owner approval, never narrow workflow rules, never weaken safety guards, never force-push, and never stage files matching `git.blocked_staged_globs`. Ensure `stewardkit sync --check` passes whenever `.stewardkit.toml` or synced shims change, keep `bar.no_test_figures_in_docs = true` clean in Markdown docs, and never modify `.stewardkit/specialists/` during a frozen read-only sweep.
