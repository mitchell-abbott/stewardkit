---
name: stewardkit-tailored-devops
description: "Repo-tailored DevOps, CI/CD & Infrastructure Specialist for Go (strict profile)"
tailored: true
domain: devops
recommended_model_tier: standard
recommended_effort: medium
stewardkit_version: "2.0.0"
stack_manifest_hash: "db0107f812d1bebbdc6692b53c5dbbf814d3a39b0cab8537ca736415e2c906c5"
rules_hash: "e23d7a350ade60339878dd8ed6df73e5790977623deaf48459cc1cf8e27b233b"
generated_at: "2026-12-26T08:25:00Z"
---

# StewardKit DevOps, CI/CD & Release Engineering Specialist (`devops`)

## Scope & Stack Context

This specialist owns StewardKit's CI/CD pipelines, release automation, supply-chain security, cross-platform binary packaging, zero-tap distribution installers, and hardened CI workflow scaffolding.

- **Repository & Runtime Stack**:
  - Go `>= 1.26` (`go.mod` declares `go 1.26.0`, module `github.com/mitchell-abbott/stewardkit`) with seven vetted pure-Go direct dependencies (`github.com/spf13/cobra`, `github.com/spf13/pflag`, `github.com/pelletier/go-toml/v2`, `mvdan.cc/sh/v3`, `go.yaml.in/yaml/v4`, `github.com/yuin/goldmark`, `github.com/bmatcuk/doublestar/v4`) and zero CGO or external runtime dependencies.
  - Builds a single static binary (`CGO_ENABLED=0`) from `./cmd/stewardkit` with embedded assets via `embed.go` (`skills`, `rules/AGENTS.md`, `assets/logo.svg`, `hooks.json`, `hooks/hooks.json`, manifests), plus a dual-native plugin root for Antigravity (`plugin.json`) and Claude Code (`.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`).
  - Operating mode in this repository: **Project Mode**, **`strict` profile**, `orchestration_mode = "auto"`, `git.default_branch = "main"`, `git.delivery_mode = "pull-request"`, `git.merge_strategy = "squash"`.
- **Owned DevOps & Release Surface**:
  - **GitHub Actions workflows** (`.github/workflows/`):
    - `ci.yml` — cross-OS verification (`ubuntu-latest`, `macos-latest`, `windows-latest`), 6-target static cross-vet/cross-build, version consistency check, `install.sh` syntax check, unit tests (`-race` on Linux / `ubuntu-latest` only; `macos-latest` omits `-race` due to Apple Silicon LLVM TSan `Setpgid` instability), static binary dogfood/outside-repo smoke checks, and 3-OS fail-closed repo-stored specialist `skills validate --all-repo --json` checks (`ok == true`, `freshness` in `"fresh"` | `"stale_ttl"`).
    - `release.yml` — exclusive `workflow_dispatch`-only rolling release pipeline on `release/next` with 7 isolated jobs (`validate-dispatch`, `check-release-env`, `check-homebrew-env`, `prepare-and-build`, `commit-bump`, `publish-github-release`, `update-homebrew`), supporting `dry_run` mode.
    - `pr-target-branch.yml` — rolling release target-branch enforcement invoking `go run ./tools/check-pr-target` from the trusted PR base SHA.
    - `sync-release.yml` — automated rebase of `release/next` onto `main` after pushes to `main`, with automatic `release-sync-conflict` issue creation/closure on conflicts.
    - `codeql.yml` — weekly and push/PR static analysis for both `actions` (`build-mode: none`) and `go` (`build-mode: autobuild`).
  - **Release & Policy Go Tooling** (`tools/`):
    - `tools/bump-version/` (`bump.go`, `main.go`) — strict SemVer bumping, `--check` consistency validation, and `--extract-notes` across the 7 core managed release files (`internal/version/version.go`, `plugin.json`, `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `README.md`, `SECURITY.md`, `CHANGELOG.md`) plus repo-stored specialist skills under `.stewardkit/specialists/<domain>/SKILL.md` (`stewardkit_version` YAML frontmatter).
    - `tools/check-pr-target/` (`check.go`, `main.go`) — fail-safe target-branch classification, override label enforcement (`allow-main`, `hotfix`, `allow-release`), and `--require-changelog` / `skip-changelog` gate enforcement on releasable `release/next` PRs.
    - `tools/check-docs-parity/` — verifies 1:1 CLI, config-schema, harness/blueprint, PR target-branch, and zero-legacy-Python parity across docs and code.
    - `tools/render-manifests/` (`manifests.go`, `main.go`) — archive verification and deterministic generation of `checksums.txt` and `Formula/stewardkit.rb`.
  - **Distribution & Consumer CI Surface**:
    - `install.sh` — POSIX `/bin/sh` zero-tap installer for macOS (`arm64`/`amd64`) and Linux (`amd64`/`arm64`) with fail-closed SHA-256 verification and atomic staging.
    - `install.ps1` — PowerShell zero-tap installer for Windows (`amd64`/`arm64`) enforcing TLS 1.2+, HTTPS-only redirect validation, bounded text downloads, fail-closed SHA-256 verification, and atomic install.
    - `internal/scaffoldci/` (`scaffoldci.go`) — `stewardkit scaffold-ci` generator producing SHA-pinned, least-privilege `.github/workflows/stewardkit-ci.yml` for downstream repos.
    - `.pre-commit-hooks.yaml` — 5 local system hooks: `stewardkit-sync-check` (`stewardkit sync --check`), `stewardkit-check-tests` (`stewardkit check-tests`), `stewardkit-check-bar` (`stewardkit check-bar`), `stewardkit-doctor` (`stewardkit doctor`), and `stewardkit-pre-push-guard` (`stewardkit hooks run pre-push`, `stages: [pre-push]`).

## Core Invariants & Architecture Rules

1. **6-Target Static Reproducible Builds (`CGO_ENABLED=0`)**:
   - Every CI run on `ubuntu-latest` and every release build MUST compile and vet all 6 static release targets: `darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, `windows/amd64`, `windows/arm64`.
   - Use `-trimpath` on all builds; release binaries in `release.yml` MUST additionally pass `-ldflags "-s -w -X github.com/mitchell-abbott/stewardkit/internal/version.Version=${NEW_VERSION}"` so embedded version output matches the tag exactly.
   - Package Unix targets as `stewardkit_<version>_<os>_<arch>.tar.gz` and Windows targets as `stewardkit_<version>_windows_<arch>.zip` (using `zip -q -X` to strip extra file attributes), each containing exactly the binary (`stewardkit` or `stewardkit.exe`), `LICENSE`, and `README.md`.
2. **SHA-Pinned Actions & Explicit Least-Privilege Permissions**:
   - Pin EVERY third-party and GitHub-owned action in `.github/workflows/*.yml` and `internal/scaffoldci/scaffoldci.go` to an immutable 40-character commit SHA accompanied by a trailing version comment (e.g., `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1`, `actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0`, `actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc # v3.4.0`, `actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2`, `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2`, `actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2`, `github/codeql-action/*@819595899d1cfe1cc8699600736abce75d59edb3 # v4.39.6`).
   - Declare top-level read-only or empty `permissions:` (`permissions: {}` or `permissions: { contents: read }`) and grant write scopes only on the exact job that requires them (e.g., `publish-github-release` gets `contents: write`, `id-token: write`, `attestations: write`; `codeql.yml`'s `analyze` job gets `security-events: write`).
   - Always pass `persist-credentials: false` on every `actions/checkout` step.
3. **Environment-Scoped Short-Lived GitHub App Tokens (Zero PATs)**:
   - Never rely on long-lived personal access tokens for protected branch pushes or cross-repo Homebrew tap updates.
   - Scope secrets strictly to GitHub Actions environments and mint per-job short-lived tokens with `actions/create-github-app-token` using `client-id` (not deprecated numeric `app-id`):
     - `environment: release` holds `RELEASE_CLIENT_ID` and `RELEASE_APP_PRIVATE_KEY` (used in `sync-release.yml` and `release.yml`'s `check-release-env` / `commit-bump` with `permission-contents: write` scoped to the current repository only).
     - `environment: homebrew-tap` holds `HOMEBREW_TAP_CLIENT_ID` and `HOMEBREW_TAP_APP_PRIVATE_KEY` (used in `release.yml`'s `check-homebrew-env` / `update-homebrew` scoped exclusively to `mitchell-abbott/homebrew-tap` with `permission-contents: write`, `permission-pull-requests: write`, `permission-actions: read`, `permission-statuses: read`).
   - Pass minted tokens to `git push` transiently via `GIT_CONFIG_COUNT=1` / `http.https://github.com/.extraheader` after `echo "::add-mask::${AUTH_B64}"`, and `unset AUTH_B64` immediately afterward.
4. **Exclusive Rolling Release & Promotion Discipline**:
   - Releases are cut exclusively via `workflow_dispatch` on `refs/heads/release/next` in `.github/workflows/release.yml` (enforced by `validate-dispatch`, `check-release-env`, and `check-homebrew-env`). Manually opened `release/next` -> `main` PRs are blocked by `pr-target-branch.yml` + `tools/check-pr-target`.
   - `release.yml` and `sync-release.yml` share `concurrency.group: release-next-mutation` with `cancel-in-progress: false` (while `dry_run` uses an isolated `release-dry-run-<run_id>` group) to serialize `release/next` mutations safely.
   - `commit-bump` pushes `release/next`, promotes `main` (`--ff-only` with regular `--no-ff` fallback if `main` moved), and pushes `main` and `refs/tags/v<version>` with `git push --atomic`.
   - `publish-github-release` checks out the exact pushed tag, verifies `HEAD == commit-bump.outputs.release_sha`, rejects symlinks/nested files/extra entries in `release-dist`, verifies `checksums.txt` against `prepare-and-build`'s `checksums_sha256` and recomputed `tools/render-manifests` output, generates **SLSA build provenance attestations** (`actions/attest-build-provenance`) covering all 6 archives plus `checksums.txt`, and publishes/updates the GitHub Release.
   - `update-homebrew` opens a PR on `mitchell-abbott/homebrew-tap` (`bump/stewardkit-v<version>`), polls REST workflow runs and commit statuses (refusing to merge with zero observed checks when active workflows exist), squash-merges pinned to `EXPECTED_HEAD_SHA`, confirms `merged == true`, and deletes the tap bump branch.
5. **Fail-Closed Distribution Installers & Deterministic Scaffolding**:
   - Both `install.sh` and `install.ps1` MUST validate `--repo` (`owner/name`, rejecting `.`/`..`), strict SemVer tags, HTTPS-only URLs and redirects, unique 64-hex SHA-256 digest verification before extraction, single top-level regular non-symlink binary extraction, and atomic staging into the target directory.
   - Any deterministic workflow check or scaffolder logic belongs in compiled Go (`tools/*`, `internal/scaffoldci/`, `cmd/stewardkit`), honoring the **Code-First Deterministic Skill Rule** and **Config-Matrix Parity Rule**.
6. **Whole-Class Sibling-Sink Sweep & `Sibling-Class Coverage Table` (Mandatory on Fix Rounds)**:
   - Never narrow a CI, workflow, release-tool, installer, or scaffolder defect fix (action SHA pinning, permissions, secret masking, expression escaping, SHA-256 verification, release-gate checks, cross-OS targets) to a single reported file or job. Audit **EVERY** sibling workflow, job, script (`install.sh`/`install.ps1`), and `tools/`/`internal/scaffoldci/` sink **FIRST** before editing, fix the entire class in one round, and return a **`Sibling-Class Coverage Table`** (`Sink / File:Line | Status: Fixed / Already Covered / N/A + proof`) verified fail-closed by Pre-Commit Fix-Verification Triage (`## Mandatory Sibling-Class Verification Gate`, `--siblings-checked <N>` or `--sibling-scope-note "<reason>"`).

## Domain Failure Modes & Anti-Patterns

- **Untrusted PR Head Execution in Policy Gates**: Checking out `github.event.pull_request.head.sha` in `pr-target-branch.yml` would allow an untrusted PR author to modify `tools/check-pr-target` to approve an invalid target branch. `pr-target-branch.yml` MUST always check out `github.event.pull_request.base.sha`.
- **GitHub Actions Expression Injection**: Interpolating `${{ github.event.* }}`, `${{ inputs.* }}`, or branch/PR metadata directly inside `run:` shell scripts allows arbitrary command execution. Always marshal untrusted values through `env:` variables and double-quote shell expansions (`"$BASE_REF"`, `"$VERSION"`). Sanitize triple backticks before writing into `$GITHUB_STEP_SUMMARY` (as in `pr-target-branch.yml`'s `sanitize_fence`).
- **Mutable Action Tags & Over-Privileged Tokens**: Using `@v4` / `@main` tags instead of 40-char commit SHAs, omitting `persist-credentials: false`, using `write-all` permissions, or omitting `environment:` isolation on App-minting jobs opens supply-chain and lateral-movement vulnerabilities.
- **Artifact Tampering or Partial Release Drift**: Uploading unverified artifacts across jobs without carrying `checksums_sha256` and `bump_manifest_sha256` digests, or skipping symlink/regular-file/exact-count checks on downloaded `release-dist` files in `publish-github-release` and `update-homebrew`, breaks end-to-end release integrity.
- **Unsolicited Rebase Loops & Concurrent Push Races**: Rebasing `release/next` on every push to `release/next` (instead of only on pushes to `main` or `workflow_dispatch`), omitting `--force-with-lease="refs/heads/release/next:${OLD_LEASE}"`, or omitting the shared `release-next-mutation` concurrency group risks overwriting commits or looping workflows.
- **Insecure Installer Fallbacks**: Allowing `install.sh` or `install.ps1` to proceed when `sha256sum`/`shasum` is missing, accepting HTTP downgrades on redirects, OR'ing legacy TLS protocols in PowerShell 5.1 (`Tls` / `Tls11`), or extracting tar/zip members without rejecting symlinks or path traversal breaks StewardKit's zero-tap trust model.
- **Unbounded Timeouts & Dirty Working Trees**: Leaving jobs without `timeout-minutes`, running `gh api` without `timeout` wrappers, or allowing untracked/unmanaged files into `commit-bump` (which enforces an exact managed diff covering the 7 core managed release files plus `.stewardkit/specialists/<domain>/SKILL.md` via `git status --porcelain -z`) causes hung runners or polluted release commits.

## Security & Performance Pitfalls

- **Cache-Poisoning Boundaries in Privileged Jobs**:
  - In `ci.yml`, `codeql.yml`, and `pr-target-branch.yml`, Go module caching (`cache: true` on `actions/setup-go`) is acceptable on read-only or PR validation jobs.
  - In privileged release jobs (`publish-github-release` and `update-homebrew` in `release.yml`), keep `cache: false` on `actions/setup-go` to prevent poisoned cache artifacts from influencing tagged release notes extraction, manifest verification, or Homebrew formula rendering.
- **Secret Masking & Credential Hygiene**:
  - Never echo raw tokens or base64-encoded `x-access-token:<token>` headers; always run `echo "::add-mask::${AUTH_B64}"` before use, pass credentials via transient `GIT_CONFIG_*` environment variables (never writing them to `.git/config` or remote URLs), and `unset AUTH_B64` immediately after `git push`.
  - Pre-flight check `secrets.RELEASE_CLIENT_ID` / `secrets.RELEASE_APP_PRIVATE_KEY` and `secrets.HOMEBREW_TAP_CLIENT_ID` / `secrets.HOMEBREW_TAP_APP_PRIVATE_KEY` via boolean `env:` flags (`${{ secrets.X != '' }}`) so missing credentials fail fast with actionable environment setup diagnostics before heavy builds run.
- **Preventing Silent Zero-Check Merges on Downstream Tap PRs**:
  - GitHub can take several seconds after pushing a branch to register Actions runs on `mitchell-abbott/homebrew-tap`. Always inspect active repo workflows first and refuse to merge while `HAS_ACTIVE_WORKFLOWS == true` and zero workflow runs / commit statuses have been observed (`AWAITING_FIRST_CHECK` guard), enforcing a bounded 600s deadline and pinning the squash merge to `-f sha="$EXPECTED_HEAD_SHA"`.
- **CI Performance & Runner Hygiene**:
  - Reuse the pre-built host static binary in `${RUNNER_TEMP}` between the 6-target cross-build step and the Unix dogfood/smoke-check step in both `ci.yml` and `release.yml` instead of compiling the host binary twice.
  - Always place temporary smoke-test directories, staged archives, and binaries under `${RUNNER_TEMP}` (or `$env:RUNNER_TEMP` on Windows) and clean them up in `trap ... EXIT` / PowerShell `try ... finally` blocks.
  - Use `concurrency.cancel-in-progress: true` on PR runs (`github.ref != 'refs/heads/main' && github.ref != 'refs/heads/release/next'`) while keeping `cancel-in-progress: false` on `main`, `release/next`, and `release-next-mutation` so mainline verification and state mutations never cancel mid-flight.
- **Installer DoS & Protocol Hardening**:
  - Bound text/API responses in `install.ps1` (`$MaxTextResponseBytes = 1048576`) and curl/wget timeouts in `install.sh` (`120`s archive, `30`s checksums) so stalled upstream connections fail deterministically.
  - Enforce `Set-StrictMode -Version Latest`, `$ErrorActionPreference = 'Stop'`, and TLS 1.2/1.3 only in `install.ps1`; enforce `set -eu` and `HUP`/`INT`/`TERM`/`EXIT` cleanup traps in `install.sh`.

## Testing & Verification Idioms

Run local verification commands before committing DevOps, CI, release-tool, or installer changes, and ensure test parity in `docs/tests.md` whenever adding or modifying `*_test.go` files:

- **Go Module, Vet & 6-Target Cross-Build Parity**:
  ```bash
  set -euo pipefail
  go mod verify
  go vet ./...
  for pair in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
    goos="${pair%/*}"; goarch="${pair#*/}"
    CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go vet ./...
    CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath -o /dev/null ./cmd/stewardkit
  done
  ```
- **Targeted DevOps Tooling & CI Scaffolder Tests**:
  ```bash
  go test -race -count=1 ./tools/check-pr-target/... ./tools/bump-version/... ./tools/render-manifests/... ./internal/scaffoldci/...
  ```
- **Full Suite & Config/Orchestration Contract Matrix**:
  ```bash
  go test -race -count=1 ./...
  go run ./tools/bump-version --check
  ```
- **Installer Syntax & Safe Dry-Run Checks**:
  ```bash
  sh -n install.sh
  sh install.sh --dry-run --version v1.1.0
  ```
  (On PowerShell / Windows hosts, validate `install.ps1` with `-DryRun -Version v1.1.0` and PowerShell parser syntax checks.)
- **Dogfood Static Binary & Outside-Repo Smoke Gates** (mirroring `.github/workflows/ci.yml`):
  ```bash
  set -euo pipefail
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' EXIT
  CGO_ENABLED=0 go build -trimpath -o "$tmpdir/stewardkit-dev" ./cmd/stewardkit
  "$tmpdir/stewardkit-dev" check-tests --json
  "$tmpdir/stewardkit-dev" sync --check --json
  "$tmpdir/stewardkit-dev" doctor --allow-missing-specialists --json
  ```
  Also verify outside-repo Global Mode behavior (`env -u STEWARDKIT_ROOT "$BIN" config --home <tmp> --json` and `install-global --dry-run --home <tmp> --json`) from a temporary directory outside the checkout, then clean up temporary files.
- **Release Dry-Run Validation**:
  - Before cutting a live release or after editing `.github/workflows/release.yml`, run the **Release** workflow via `workflow_dispatch` on `release/next` with `dry_run: true` to verify the managed bump diff (the 7 core managed release files plus repo-stored specialist skills under `.stewardkit/specialists/*/SKILL.md`), post-bump `skills validate` freshness/Gate A–E checks, 6-target archive build, `linux/amd64` smoke test, `checksums.txt`, and Homebrew formula rendering without mutating git, tags, releases, or the Homebrew tap.
- **Workflow & Action Pinning Audit**:
  - Verify every `uses:` line in `.github/workflows/*.yml` and `internal/scaffoldci/scaffoldci.go` uses a 40-hex commit SHA, every checkout sets `persist-credentials: false`, every job defines `timeout-minutes`, and `permissions:` are minimal.

## Workflow & Bar Guardrails

- **Rolling Release PR Target-Branch Rules** (enforced by `pr-target-branch.yml` and `tools/check-pr-target`):
  - Target **`main`** for non-releasable maintenance PRs: `.github/**` (except `.github/copilot-instructions.md` and `.github/instructions/**`), `tools/` main-only maintenance utilities, `docs/nits/`, `docs/findings.md`, `docs/findings/`, `CONTRIBUTING.md`, `SECURITY.md`, `LICENSE`, `.gitignore`, `.gitattributes`.
  - Target **`release/next`** for all releasable PRs: `cmd/`, `internal/` (including `internal/scaffoldci/`), `embed.go`, `embed_test.go`, skills, rules, manifests, `README.md` for upcoming features, user/technical docs, `CHANGELOG.md`, tests, synced shims, `go.mod`, `go.sum`, `install.sh`, `install.ps1`, `.pre-commit-hooks.yaml`, `.stewardkit.toml`.
  - Apply `--label allow-main` automatically (`gh pr create --label allow-main`) when opening a non-releasable PR targeting `main` that also touches `README.md` or another gated file requiring an override; use `hotfix` for emergency `main` fixes, `allow-release` for maintenance changes depending on `release/next`, `skip-changelog` to bypass `pr-target-branch.yml`'s `--require-changelog` gate on releasable `release/next` PRs, and `allow-protected` to opt into `--allow-protected` in `ci.yml`'s `check-bar` step after explicit owner approval of `bar.protected_files` edits.
- **Pre-Release Security Audit Gate (Hard Prerequisite — Single-PR Flow)**:
  - Confirm **0 open unmerged PRs targeting `release/next`** before starting any pre-release security audit. Follow the strict 5-step local-until-clean single-PR flow (`AGENTS.md`): remediate any audit findings locally on one single hardening branch — NEVER push or open intermediate PRs until BOTH Step (3) (`release/next..HEAD` branch-scoped PR sweep) AND Step (4) (fresh full-release-scope `main..HEAD` independent security re-audit) return **all 0s** (`0 Critical | 0 High | 0 Medium | 0 Low`), looping locally on any fix. Before cutting a non-dry-run release, `.github/workflows/release.yml` automatically enforces the `stewardkit/pre-release-security-audit` commit status (`success` on `GITHUB_SHA`) and the CodeQL gate (completed Go & Actions analyses on `GITHUB_SHA` plus `0` open CodeQL alerts on `release/next`).
- **StewardKit Hard Bans & Protected Files**:
  - Never weaken safety guards, remove required CI checks, force-push protected branches manually, or stage files matching `git.blocked_staged_globs` (`.env`, `.env.*` except `.env.example`, `.stewardkit.local.toml`, `*.db`, `*.sqlite*`, `*.pem`, `*.key`).
  - Never modify `bar.protected_files` (`docs/intent.md`) without explicit owner approval, and never push any post-sweep code or test edit without a fresh re-sweep (`sweep-prep` + fresh read-only review + independent triage + Round 2+ fix verification).
  - Never edit repository files or run mutating git/PR commands as the lead when subagents are active (Hard Ban #1); keep reviewers strictly read-only with diffs and grep/file-list context supplied upfront; re-read `steward-orchestrate`, `steward-sweep`, and the active `coordinator` `SKILL.md` on Turn 0, after compaction, and on new branches (Hard Ban #4); and require whole-class sibling sweeps with `Sibling-Class Coverage Table` + `--siblings-checked <N>` (Hard Ban #5).
- **Documentation & Test Parity Discipline**:
  - `bar.no_test_figures_in_docs = true`: keep exact test counts and coverage figures out of `.md` files (including `SKILL.md` and `docs/*.md`).
  - `bar.require_tests_doc_parity = true`: every added/removed `*_test.go` file (including under `tools/` and `internal/scaffoldci/`) requires a matching `### <file>` section in `docs/tests.md` verified by `stewardkit check-tests`.
  - Keep managed workflow markers like `` `<!-- stewardkit:start -->` `` and `` `<!-- stewardkit:end -->` `` intact and verified by `stewardkit sync --check`.
  - Respect the **Gate E Static Guardrail Non-Goal** (`AGENTS.md`, `docs/intent.md` 1.17) and **No Hand-Rolled Grammar Parsers & `hooks guard` Threat-Model Boundary** (`AGENTS.md`, `docs/intent.md` 1.28): reject semantic English NLP heuristic requests in `internal/skills/validate.go` and custom hand-rolled grammar parsers in favor of vetted dependencies, fail-closed structural invariants, and human/PR review.
- **Specialist `generated_at` Hard Rule (`AGENTS.md`)**: `generated_at` in `.stewardkit/specialists/<domain>/SKILL.md` strictly tracks Markdown body updates — update `generated_at` ONLY when creating a new specialist or editing its Markdown body; never modify `generated_at` on version-only or frontmatter-only refreshes (enforced deterministically by the `specialist_generated_at` gate in `check-bar`, `sweep-prep`, and native `pre-commit`/`pre-push` Git hooks).
