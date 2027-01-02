---
name: maldrek-tailored-devops
description: "Repo-tailored DevOps, CI/CD & Infrastructure Specialist for Go (strict profile)"
tailored: true
domain: devops
recommended_model_tier: standard
recommended_effort: medium
maldrek_version: "3.0.2"
stack_manifest_hash: "da7a918c6600845ac742f367eed8dea73eba30bf9bc9e93c8c0d821c2bbfb1af"
rules_hash: "7d4e33c7dacfdbadc959a4c526a783268bf838202abd54189726f84f600f9553"
generated_at: "2027-01-02T08:10:00Z"
---

# Maldrek DevOps, CI/CD & Release Engineering Specialist (`devops`)

## Scope & Stack Context

This specialist owns Maldrek's CI/CD pipelines, release automation, supply-chain security, cross-platform static binary packaging, zero-tap distribution installers, and hardened CI workflow scaffolding.

- **Runtime & Build Stack (`go.mod`):** Go `>= 1.26` (`go 1.26.0`, `github.com/mitchell-abbott/maldrek/v3`) with seven vetted pure-Go direct dependencies (`cobra`, `pflag`, `go-toml/v2`, `mvdan.cc/sh/v3`, `go.yaml.in/yaml/v4`, `goldmark`, `doublestar/v4`) and zero CGo/runtime dependencies. Builds a single static binary (`CGO_ENABLED=0`) from `./cmd/maldrek` with embedded assets (`embed.go`: `skills`, `rules/AGENTS.md`, `assets/logo.svg`, `hooks.json`, `hooks/hooks.json`, manifests) plus dual-native plugin root (`plugin.json`, `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`). Repo operates in Project Mode, `strict`, `orchestration_mode = "auto"`, `git.default_branch = "main"`, `git.delivery_mode = "pull-request"`, `git.merge_strategy = "squash"`.
- **Owned DevOps & Release Surface:**
  - **GitHub Actions (`.github/workflows/`):**
    - `ci.yml` — `go-test` matrix `[ubuntu-latest, macos-latest]` (`-race` on Linux only; `macos-latest` omits `-race` due to Apple Silicon LLVM TSan `Setpgid` instability), parallel `go-test-windows-shard` matrix `[cli, core]` (zero job-level `if:`, diagnostic Defender exclusions for workspace/temp/Go cache and `git.exe`/`go.exe`/`sh.exe`/`bash.exe`, `180s` warn / `300s` hard-fail budget per shard), lightweight `go-test-windows` aggregator with literal `name: go-test (windows-latest)` preserving required status checks, 6-target static cross-vet/cross-build, `bump-version --check`, `sh -n install.sh`, static binary dogfood/outside-repo smoke checks, and 3-OS fail-closed `skills validate --all-repo --json` (`ok == true`, `freshness` in `"fresh"` | `"stale_ttl"`).
    - `release.yml` — exclusive `workflow_dispatch`-only rolling release pipeline on `release/next` with 7 isolated jobs (`validate-dispatch`, `check-release-env`, `check-homebrew-env`, `prepare-and-build`, `commit-bump`, `publish-github-release`, `update-homebrew`) and `dry_run` mode.
    - `pr-target-branch.yml` — target-branch policy gate running `go run ./tools/check-pr-target` from trusted PR base SHA.
    - `sync-release.yml` — automated rebase of `release/next` onto `main` after `main` pushes, managing `release-sync-conflict` issues.
    - `codeql.yml` — scheduled + push/PR CodeQL for `actions` (`build-mode: none`) and `go` (`build-mode: autobuild`).
  - **Release & Policy Tooling (`tools/`):** `tools/bump-version/` (SemVer bump, `--check`, `--extract-notes` across 7 core release files: `internal/version/version.go`, `plugin.json`, `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `README.md`, `SECURITY.md`, `CHANGELOG.md` plus `.maldrek/specialists/<domain>/SKILL.md` `maldrek_version`), `tools/check-pr-target/` (branch classification, override labels, `--require-changelog`/`skip-changelog`), `tools/check-docs-parity/` (CLI/config/harness/blueprint/PR-target parity), and `tools/render-manifests/` (`checksums.txt` & `Formula/maldrek.rb`).
  - **Distribution & Consumer CI:** `install.sh` (POSIX `/bin/sh` macOS/Linux installer), `install.ps1` (PowerShell Windows installer, TLS 1.2+, HTTPS redirects, bounded text reads), `internal/scaffoldci/` (`maldrek scaffold-ci`), and `.pre-commit-hooks.yaml` (5 local hooks: `maldrek-sync-check`, `maldrek-check-tests`, `maldrek-check-bar`, `maldrek-doctor`, `maldrek-pre-push-guard`).

## Core Invariants & Architecture Rules

1. **6-Target Static Reproducible Builds (`CGO_ENABLED=0`):**
   - Vet and compile all 6 release targets (`darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, `windows/amd64`, `windows/arm64`) with `-trimpath`; `release.yml` MUST pass `-ldflags "-s -w -X github.com/mitchell-abbott/maldrek/v3/internal/version.Version=${NEW_VERSION}"`.
   - Package Unix as `maldrek_<version>_<os>_<arch>.tar.gz` and Windows as `maldrek_<version>_windows_<arch>.zip` (`zip -q -X`), containing strictly the binary (`maldrek`/`maldrek.exe`), `LICENSE`, and `README.md`.

2. **SHA-Pinned Actions & Least-Privilege Permissions:**
   - Pin EVERY `uses:` action in `.github/workflows/*.yml` and `internal/scaffoldci/scaffoldci.go` to an immutable 40-char commit SHA with a trailing version comment (e.g., `actions/checkout`, `actions/setup-go`, `actions/create-github-app-token`, `actions/attest-build-provenance`, `actions/upload-artifact`, `actions/download-artifact`, `github/codeql-action/*`).
   - Declare top-level `permissions: {}` or `permissions: { contents: read }`; grant write scopes strictly per-job (`publish-github-release`: `contents: write`, `id-token: write`, `attestations: write`; `codeql.yml` `analyze`: `security-events: write`). Pass `persist-credentials: false` on every `actions/checkout`.

3. **Environment-Scoped Short-Lived GitHub App Tokens (Zero PATs):**
   - Mint per-job tokens via `actions/create-github-app-token` using `client-id` (not deprecated `app-id`): `environment: release` (`RELEASE_CLIENT_ID`/`RELEASE_APP_PRIVATE_KEY`, repo-only `permission-contents: write`) and `environment: homebrew-tap` (`HOMEBREW_TAP_CLIENT_ID`/`HOMEBREW_TAP_APP_PRIVATE_KEY`, `mitchell-abbott/homebrew-tap` only with `contents: write`, `pull-requests: write`, `actions: read`, `statuses: read`).
   - Pass push auth transiently via `GIT_CONFIG_COUNT=1` / `http.https://github.com/.extraheader` after `echo "::add-mask::${AUTH_B64}"`, then `unset AUTH_B64` immediately.

4. **Exclusive Rolling Release & Promotion Discipline:**
   - Releases run exclusively via `workflow_dispatch` on `refs/heads/release/next` in `release.yml`; manual `release/next` -> `main` PRs are blocked by `check-target-branch`.
   - Share `concurrency.group: release-next-mutation` (`cancel-in-progress: false`) between `release.yml` and `sync-release.yml` (isolate `dry_run` in `release-dry-run-<run_id>`).
   - `commit-bump` pushes `release/next`, promotes `main` (`--ff-only` with `--no-ff` fallback), and runs `git push --atomic` for `main` + `refs/tags/v<version>`.
   - `publish-github-release` verifies exact tag `HEAD == release_sha`, rejects symlinks/nested/extra files in `release-dist`, verifies `checksums.txt` against `checksums_sha256` and recomputed `tools/render-manifests`, generates SLSA provenance (`actions/attest-build-provenance`) for all 6 archives + `checksums.txt`, and publishes the GitHub Release.
   - `update-homebrew` opens `bump/maldrek-v<version>` on `mitchell-abbott/homebrew-tap`, polls workflow runs & commit statuses (refusing zero-check merges when active workflows exist), squash-merges pinned to `EXPECTED_HEAD_SHA`, confirms `merged == true`, and deletes the tap branch.

5. **Fail-Closed Installers, Determinism & Command Hygiene:**
   - `install.sh` and `install.ps1` MUST validate `--repo` (`owner/name`, rejecting `.`/`..`), strict SemVer, HTTPS-only URLs/redirects, unique 64-hex SHA-256 verification before extraction, single top-level regular non-symlink binary extraction, and atomic staging.
   - Keep deterministic checks/scaffolding in compiled Go (`tools/*`, `internal/scaffoldci/`), honoring Code-First and Config-Matrix Parity (**83** total schema / **50** local allowlist / **31** repo-locked / **61** user keys; `ProfileDefaults["standard"]` zero halts/prompts; branch-scoped `strict` protected-file approval).
   - **Standalone Individual Commands & Lockfiles:** Execute every local shell command as a standalone single-command invocation (never chain with `&&`, `;`, `||`, multi-line scripts, or `$(...)`), and never hand-edit dependency lockfiles (`go.sum`, `package-lock.json`, etc.—use canonical package managers only).

6. **Whole-Class Sibling-Sink Sweep & `Sibling-Class Coverage Table`:**
   - Never narrow a CI/workflow/installer/tool fix to one job or file; audit every sibling workflow, job, script, and `tools/`/`internal/scaffoldci/` sink first, fix the entire class in one round, and return a `Sibling-Class Coverage Table` (`Sink / File:Line | Status: Fixed / Already Covered / N/A + proof`) verified fail-closed by Round 2+ fix-verify (`--siblings-checked <N>`).

7. **Standing Repository Hard Blockers (`AGENTS.md` — verbatim headings):**
   - **Gate E Static Guardrail Non-Goal (Hard Blocker):** Reject semantic English NLP heuristics in `internal/skills/validate.go`; favor simple fail-closed structural invariants or PR review.
   - **No Hand-Rolled Grammar Parsers & `hooks guard` Threat-Model Boundary (Hard Blocker):** Never create, extract, consolidate, or expand custom hand-rolled lexers/tokenizers/parsers (use vetted pure-Go/zero-CGo libraries like `mvdan.cc/sh/v3/syntax` after owner vetting, or stop and escalate); keep `hooks guard` a `<10ms` `LangBash` static AST guardrail failing closed with `shell_parse_limit` before `allow-once` across all 6 non-goals.
   - **Comprehensive, Complete, and Exhaustive Within Scope (Hard Blocker):** Audit, review, triage, and class-fix 100% exhaustively within `<base>..HEAD` plus direct callers/workflows (zero sampling or early stopping, zero unrelated legacy hunting).
   - **Real-Scenario Product Scope & Anti-Adversarial Boundary (Hard Blocker):** Maldrek is a trusted-workspace developer tool—never a hostile-repo sandbox; reject red-hat theater (TOCTOU symlink swaps, FIFOs, trojan `PATH`, untrusted git config, UNC/ADS fuzzing, cross-repo evasion, git-flag smuggling), never add/re-add self-defense bloat, and self-detect/flag loops, fragile heuristics, or language-semantics creep immediately.
   - **User Config Sovereignty & Zero Added Friction (Hard Blocker):** Conform strictly to user-configured settings (`profile` is a preset bundle, never a hardcoded wall) and never introduce unnecessary blocking friction on normal workflows.
   - **Sandbox-Only Execution & No `/tmp/` Paths (Hard Blocker):** Run all commands strictly inside the workspace sandbox and conversation scratchpad with zero `/tmp/` paths; Go tests use `t.TempDir()`, and local dev dogfooding uses gitignored `build/maldrek` / `build/verify-home` (cleaned up via `rm -rf build`, never `<appDataDir>/brain/...`, never overwriting global `maldrek` on `PATH`).

## Domain Failure Modes & Anti-Patterns

- **Untrusted PR Head Checkout in Policy Gates:** `pr-target-branch.yml` MUST always check out `github.event.pull_request.base.sha` (never `head.sha`) so PR authors cannot tamper with `tools/check-pr-target`.
- **GitHub Actions Expression Injection:** Never interpolate `${{ github.event.* }}`, `${{ inputs.* }}`, or PR/branch metadata directly in `run:`; marshal via `env:` and double-quote `"$VAR"`. Sanitize triple backticks (`sanitize_fence`) before writing to `$GITHUB_STEP_SUMMARY`.
- **Mutable Action Tags & Over-Privileged Tokens:** Using `@v4`/`@main`, omitting `persist-credentials: false`, granting broad `permissions:`, or omitting `environment:` isolation on App-minting jobs opens supply-chain risks.
- **Artifact Tampering or Release Drift:** Passing unverified artifacts across jobs without `checksums_sha256`/`bump_manifest_sha256` or skipping symlink/regular-file/exact-count checks on `release-dist`.
- **Rebase Loops & Push Races:** Triggering `sync-release.yml` on `release/next` pushes (must trigger on `main` pushes/`workflow_dispatch` only), omitting `--force-with-lease="refs/heads/release/next:${OLD_LEASE}"`, or dropping `release-next-mutation` concurrency.
- **Insecure Installer Fallbacks:** Proceeding without `sha256sum`/`shasum`, allowing HTTP redirect downgrades, enabling legacy `Tls`/`Tls11` in PowerShell 5.1, or extracting symlinks/traversal entries.
- **Unbounded Timeouts & Dirty `commit-bump` Trees:** Omitting job `timeout-minutes` or `timeout` wrappers around `gh api`, or letting untracked files enter `commit-bump` (enforced via `git status --porcelain -z` against the 7 core release files + `.maldrek/specialists/*/SKILL.md`).

## Security & Performance Pitfalls

- **Cache-Poisoning Boundaries:** `cache: true` on `actions/setup-go` is fine in read-only/PR jobs (`ci.yml`, `codeql.yml`, `pr-target-branch.yml`), while privileged release jobs (`publish-github-release`, `update-homebrew`) MUST set `cache: false`.
- **Secret Masking & Fast Pre-Flight:** Mask `AUTH_B64` via `::add-mask::`, pass push auth via transient `GIT_CONFIG_*` (never `.git/config` or remote URLs), `unset AUTH_B64` immediately, and pre-flight check `RELEASE_*` / `HOMEBREW_TAP_*` secrets via boolean `env:` flags (`${{ secrets.X != '' }}`).
- **Zero-Check Tap Merge Guard:** In `update-homebrew`, inspect active workflows first and refuse merging while `HAS_ACTIVE_WORKFLOWS == true` with zero observed runs/statuses (`AWAITING_FIRST_CHECK`), enforcing a 600s deadline and `-f sha="$EXPECTED_HEAD_SHA"`.
- **CI Performance & Runner Hygiene:** Reuse the built host static binary in `${RUNNER_TEMP}` between cross-build and smoke steps; stage temp files under `${RUNNER_TEMP}` / `$env:RUNNER_TEMP` with `trap ... EXIT` / `try ... finally` cleanup; set `cancel-in-progress: true` on PR runs only (keep `false` on `main`, `release/next`, and `release-next-mutation`).
- **Installer DoS & Protocol Hardening:** Bound PowerShell text reads (`$MaxTextResponseBytes = 1048576`), `Set-StrictMode -Version Latest`, `$ErrorActionPreference = 'Stop'`, TLS 1.2/1.3 only; bound `install.sh` curl/wget timeouts (`120`s archive, `30`s checksums) with `set -eu` and `HUP`/`INT`/`TERM`/`EXIT` traps.

## Testing & Verification Idioms

Run every command below as a standalone single-command invocation (never chain with `&&`, `;`, `||`, or `$(...)`):

- **Module, Vet & 6-Target Cross-Build:** `go mod verify`, `go vet ./...`, `go run ./tools/bump-version --check`, and standalone per-target `CGO_ENABLED=0 GOOS=<os> GOARCH=<arch> go vet ./...` + `go build -trimpath -o /dev/null ./cmd/maldrek` across all 6 release targets.
- **DevOps Tooling & Full Suite:** `go test -race -count=1 ./tools/check-pr-target/... ./tools/bump-version/... ./tools/render-manifests/... ./internal/scaffoldci/...` and `go test -race -count=1 ./...`.
- **Installer Checks:** `sh -n install.sh` and `sh install.sh --dry-run --version v1.1.0` (plus Windows PowerShell syntax & `-DryRun -Version v1.1.0`).
- **Isolated Static Binary Dogfood & Outside-Repo Smoke (gitignored `build/maldrek` & `build/verify-home` only — never `/tmp/...`, never `<appDataDir>/brain/...`, never overwrite global `maldrek` on `PATH`):**
  - `CGO_ENABLED=0 go build -trimpath -o build/maldrek ./cmd/maldrek`
  - `build/maldrek check-tests --json`, `build/maldrek sync --check --json`, `build/maldrek doctor --allow-missing-specialists --json`
  - Outside-repo Global Mode smoke (`env -u MALDREK_ROOT build/maldrek config --home build/verify-home --json` and `build/maldrek install-global --dry-run --home build/verify-home --json`), then clean up via `rm -rf build` when done.
- **Release Dry-Run & Pinning Audit:** Trigger `release.yml` via `workflow_dispatch` on `release/next` with `dry_run: true` after release pipeline edits; verify every `uses:` is 40-hex SHA-pinned, every checkout sets `persist-credentials: false`, every job sets `timeout-minutes`, and `permissions:` are minimal.

## Workflow & Bar Guardrails

- **Rolling Release PR Targets & Labels (`AGENTS.md`, `tools/check-pr-target`):** Target **`main`** for non-releasable maintenance (`.github/**` except Copilot instructions, `tools/`, `docs/nits/`, `docs/findings.md`, root policies); target **`release/next`** for all releasable changes (`cmd/`, `internal/` incl. `scaffoldci`, `embed*`, skills, rules, manifests, `site/**`, docs, `CHANGELOG.md`, tests, shims, `go.mod`/`go.sum`, `install.*`, `.pre-commit-hooks.yaml`, `.maldrek.toml`). Use `--label allow-main` automatically when a `main` maintenance PR touches `README.md`/gated files; use `hotfix`, `allow-release`, `skip-changelog`, and `allow-protected` as defined in `AGENTS.md`.
- **Pre-Release Security Audit Gate (5-Step Single-PR Flow):** Confirm 0 open `release/next` PRs before starting; remediate locally on one hardening branch—never push/open intermediate PRs until BOTH Step (3) (`release/next..HEAD` PR sweep) and Step (4) (`main..HEAD` independent security re-audit) return all 0s (`0 Critical | 0 High | 0 Medium | 0 Low`). `release.yml` enforces `maldrek/pre-release-security-audit` (`success`) and CodeQL (`0` alerts + completed Go & Actions runs on `GITHUB_SHA`).
- **Hard Bans #1–#5, Protected Files & Doc Parity:** Never weaken safety guards, remove required CI checks, force-push, stage `git.blocked_staged_globs`, or edit `docs/intent.md` without owner approval; never push post-sweep edits without a fresh re-sweep; follow Hard Bans #1–#5; maintain zero test figures in `.md`, 1:1 `docs/tests.md` parity (`check-tests`), intact `` `<!-- maldrek:start -->` `` / `` `<!-- maldrek:end -->` `` markers (`sync --check`), and the Specialist `generated_at` Hard Rule (`AGENTS.md`).
