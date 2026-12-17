# Contributing to StewardKit

Thank you for your interest in contributing to `stewardkit`. This repository dogfoods its own strict workflow rules defined in [`.stewardkit.toml`](.stewardkit.toml) and [`AGENTS.md`](AGENTS.md).

Participation in this project is governed by our [Code of Conduct](CODE_OF_CONDUCT.md). For details on CLI and documentation accessibility or reporting barriers, see our [Accessibility Statement](ACCESSIBILITY.md).

## Prerequisites

- Go `>= 1.24`
- `git`

## Development Setup

```bash
git clone https://github.com/mitchell-abbott/stewardkit.git
cd stewardkit
go mod verify
go test -race ./...
```

Optionally install the compiled CLI binary from your local checkout onto your `PATH`:

```bash
go install ./cmd/stewardkit
```

## Workflow & Quality Rules

1. **Always work on a feature branch** (for example `feat/<topic>` or `fix/<topic>`). Never commit directly to `main` or `release/next`.
2. **Respect owner intent and locked docs:** [`docs/intent.md`](docs/intent.md) is the source of truth for intended behavior and is protected against unapproved edits. Do not alter `docs/intent.md` without explicit maintainer approval.
3. **Maintain 1:1 test-doc parity:** Every unit test (`*_test.go`) must be documented under its matching `### <path>_test.go` heading in [`docs/tests.md`](docs/tests.md) in the same change.
4. **Keep test figures out of Markdown:** Never place concrete test inputs, expected figures, or assertion outputs in `.md` files—describe behavior in words and keep figures inside unit tests.
5. **Preserve manifest and skill invariants:** Keep `plugin.json`, `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `rules/AGENTS.md` (`< 4,500` bytes, no YAML frontmatter), and all `skills/*/SKILL.md` files valid and compatible across harnesses (strict `name` + `description` frontmatter and the four standard headings: `When to use`, `Procedure`, `Pitfalls`, `Verification`).
6. **Keep user-facing docs current:** Update `README.md`, `docs/how-it-works.md`, `docs/configuration.md`, and `CHANGELOG.md` whenever CLI flags, config keys, or runtime behaviors change.

## Branch Targeting & Release Workflow

`stewardkit` uses a **Rolling Release Branch** model so `main` always matches the latest published release while upcoming work accumulates cleanly on `release/next`:

- **Target `release/next` for releasable PRs:** Product code (`cmd/`, `internal/`, `embed.go`, `embed_test.go`), bundled skills (`skills/`), bundled rules (`rules/`), plugin manifests (`plugin.json`, `.claude-plugin/*`), zero-tap installers (`install.sh`, `install.ps1`), `README.md`, user and technical docs (`docs/intent.md`, `docs/how-it-works.md`, `docs/configuration.md`, `docs/tests.md`, `docs/tests/**`), `CHANGELOG.md`, synced harness shims (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.github/copilot-instructions.md`, `.github/instructions/**`), `.pre-commit-hooks.yaml`, `.stewardkit.toml`, `go.mod`, and `go.sum`.
- **Target `main` for non-releasable maintenance PRs:** All `.github/**` files **except** `.github/copilot-instructions.md` and `.github/instructions/**` (for example `.github/workflows/**`, `.github/dependabot.yml`, and issue/PR templates), plus `tools/**` (maintenance Go CLI utilities), `docs/nits/**`, `docs/findings.md`, `docs/findings/**`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `ACCESSIBILITY.md`, `SECURITY.md`, `LICENSE`, `.gitignore`, and `.gitattributes`. After merge, [`.github/workflows/sync-release.yml`](.github/workflows/sync-release.yml) automatically rebases `release/next` onto `main` (opening a `release-sync-conflict` issue with manual steps if a rebase conflict occurs).

### PR Target-Branch CI Guard (`check-target-branch`)

[`.github/workflows/pr-target-branch.yml`](.github/workflows/pr-target-branch.yml) runs `go run ./tools/check-pr-target` on every pull request (including label updates) to enforce the branch rules above. When an intentional exception is required, apply one of the case-insensitive override labels:

- **`allow-main`** — allows a PR touching `README.md` or another gated file to target `main` directly (for example, updating documentation for the currently released version).
- **`hotfix`** — allows an emergency production fix to land directly on `main`.
- **`allow-release`** — allows a non-releasable maintenance PR to target `release/next` when it specifically depends on unreleased changes queued on `release/next`.

### Cutting a Release (Maintainers)

Preview queued release changes at any time via GitHub's compare view ([`compare/main...release/next`](https://github.com/mitchell-abbott/stewardkit/compare/main...release/next)) rather than opening a permanent Draft preview PR. Any manually opened `release/next` → `main` pull request is unconditionally blocked by `check-target-branch` (even with override labels) so releases flow exclusively through the **Release** workflow ([`.github/workflows/release.yml`](.github/workflows/release.yml)), which promotes `main` directly via git push.

To cut a release:

1. Ensure a fresh independent pre-release security audit has cleared with **all 0s** (`0 Critical | 0 High | 0 Medium | 0 Low`) after the final fix.
2. Open GitHub Actions → **Release** ([`.github/workflows/release.yml`](.github/workflows/release.yml)) → **Run workflow** with branch set to **`release/next`**.
3. Choose `bump` (`patch`, `minor`, or `major`) or provide an explicit `version` (`X.Y.Z`). You can set `dry_run: true` first to validate the bump, Go test suite, 6-target static cross-compilation, checksums, optional Homebrew manifest rendering, and extracted release notes without pushing, publishing, or merging.
4. With `dry_run: false`, the 6-job zero-trust pipeline verifies environment secrets and smoke-mints read-only GitHub App tokens (`check-release-env`, `check-homebrew-env`), bumps versions across all managed files (`go run ./tools/bump-version`), runs full Go verification, cross-compiles all 6 static binaries (`darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, `windows/amd64`, `windows/arm64` with `CGO_ENABLED=0 -trimpath`), builds `checksums.txt`, and renders the optional Homebrew binary tap manifest (`go run ./tools/render-manifests`) inside a secret-free `prepare-and-build` job; commits the verified bump, promotes `release/next` to `main`, and pushes an atomic annotated `v<version>` tag in `commit-bump` (`environment: release`); verifies all 6 release archives + `checksums.txt`, emits GitHub SLSA Build Provenance attestations (`actions/attest-build-provenance`), and creates the GitHub Release from `CHANGELOG.md` in `publish-github-release` (`environment: release`); and updates and merges the optional `mitchell-abbott/homebrew-tap` static binary formula PR in `update-homebrew` (`environment: homebrew-tap`, deferring write-token minting until a formula update is needed, merging via GitHub's REST `PUT /pulls/{number}/merge` with `sha` head-commit guard and `merge_method: squash` after REST workflow runs and commit statuses pass, and deleting the bump branch only after confirming `.merged == true`). PyPI publishing has been completely removed.

Non-dry-run releases use two GitHub Environments and mint short-lived per-job GitHub App installation tokens via `actions/create-github-app-token` (using its `client-id:` input and deferring write-token minting on no-op/retry paths):

- **`release` environment** (deployment branches: `main`, `release/next`) — holds `RELEASE_CLIENT_ID` and `RELEASE_APP_PRIVATE_KEY` for a private GitHub App installed on `mitchell-abbott/stewardkit` (`Contents: Read and write`), added as an `Integration` ruleset bypass actor on `Protect main` and `Enforce PRs on release/next` (never on branch-deletion or tag-immutability rulesets).
- **`homebrew-tap` environment** (deployment branch: `release/next` only) — holds `HOMEBREW_TAP_CLIENT_ID` and `HOMEBREW_TAP_APP_PRIVATE_KEY` for a private GitHub App installed on `mitchell-abbott/homebrew-tap` (`Contents: Read and write`, `Pull requests: Read and write`, `Actions: Read-only`, and `Commit statuses: Read-only`), added as an `Integration` ruleset bypass actor on `homebrew-tap` `Protect main` for automated optional tap PR merges.

## Verification Checklist

Run all checks locally before opening a pull request or running a review sweep:

```bash
# Run static analysis and race-enabled unit tests
go vet ./...
go test -race ./...

# Verify 1:1 parity between Go tests and docs/tests.md (including doc-reader checks)
go run ./cmd/stewardkit check-tests

# Verify managed harness rule blocks have zero drift
go run ./cmd/stewardkit sync --check

# Verify version consistency across managed files
go run ./tools/bump-version --check

# Verify PR target-branch classifier and manifest renderer utilities
go test -race ./tools/...

# Run full environment, manifest, sync, git hygiene, and parity diagnostics
# (install at least one user-level specialist skill, or pass --allow-missing-specialists in headless/CI environments)
go run ./cmd/stewardkit doctor
```

You can also enable the bundled [`pre-commit`](https://pre-commit.com/) hooks from [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml) (`language: system`, running the installed `stewardkit` binary on your `PATH`) to run `sync --check`, `check-tests`, and `doctor` automatically before commits.

## Pull Requests & Sweeps

- Keep pull requests focused on a single feature, fix, or refactor.
- Complete a diff-scoped read-only review sweep (fixing any kept findings by class with regression tests) before merging.
- Never commit `.env`, `.stewardkit.local.toml`, local databases, or private keys.
