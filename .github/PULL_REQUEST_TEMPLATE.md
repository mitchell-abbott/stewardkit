## Summary

<!-- Briefly describe what this pull request changes and why. -->

## Related Issue

Closes #

## Target Branch

- [ ] `release/next` — releasable changes (product code under `cmd/` and `internal/`, `embed.go`, `embed_test.go`, `skills/`, `rules/`, plugin manifests, installers, `README.md`, user/technical docs, `CHANGELOG.md`, synced shims, `go.mod`, `go.sum`, `.pre-commit-hooks.yaml`, `.stewardkit.toml`)
- [ ] `main` — non-releasable maintenance changes (`.github/**` except Copilot instructions, `tools/`, `docs/nits/`, `docs/findings.md`, `docs/findings/`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `ACCESSIBILITY.md`, `SECURITY.md`, `LICENSE`, `.gitignore`, `.gitattributes`)
- [ ] Override label applied if intentionally targeting another branch (`allow-main`, `hotfix`, or `allow-release`)

## Verification Checklist

- [ ] `go vet ./...`
- [ ] `go test -race ./...`
- [ ] `go run ./cmd/stewardkit check-tests`
- [ ] `go run ./cmd/stewardkit sync --check`
- [ ] `go run ./cmd/stewardkit check-bar`
- [ ] `go run ./cmd/stewardkit doctor`
- [ ] `go run ./tools/bump-version --check`
- [ ] No concrete test figures placed in Markdown files
- [ ] No blocked secret or local-config files staged (`.env`, `.stewardkit.local.toml`, keys, databases)
- [ ] Diff-scoped read-only review sweep completed
