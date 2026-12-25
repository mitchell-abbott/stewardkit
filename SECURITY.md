# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `2.0.x` | Yes |
| `< 2.0.0` | No |

## Reporting a Vulnerability

Please report security vulnerabilities privately through [GitHub Security Advisories](https://github.com/mitchell-abbott/stewardkit/security/advisories/new).

Do **not** open public GitHub issues for security bugs, path-containment bypasses, symlink traversal issues, or privilege/config-isolation defects. Include a clear description of the issue, reproduction steps, affected OS/architecture and `stewardkit --version` output, and any suggested fix.

## Supply-Chain & Release Verification

Official `stewardkit` releases ship six static Go binaries (`CGO_ENABLED=0 -trimpath`, zero runtime dependency) for `darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, `windows/amd64`, and `windows/arm64` on GitHub Releases alongside a SHA-256 `checksums.txt` manifest and GitHub SLSA Build Provenance attestations (`actions/attest-build-provenance`). Both `install.sh` and `install.ps1` (as well as `stewardkit scaffold-ci` GitHub Actions workflows) verify SHA-256 checksums fail-closed before extracting or installing the binary.

To independently verify a downloaded release archive or `checksums.txt`:

```bash
# 1. Verify SHA-256 checksum against the release checksums.txt
sha256sum -c checksums.txt --ignore-missing   # macOS: shasum -a 256 -c checksums.txt --ignore-missing

# 2. Verify GitHub SLSA Build Provenance attestation with the GitHub CLI
gh attestation verify stewardkit_<version>_<os>_<arch>.tar.gz --repo mitchell-abbott/stewardkit
gh attestation verify checksums.txt --repo mitchell-abbott/stewardkit
```

## Security Boundaries & Design Guarantees

`stewardkit` operates on local developer repositories and user-level AI harness directories. The following boundaries are enforced in compiled Go code and protected by automated regression tests:

- **Repository containment & symlink/junction blocking (`os.Root` & `fsutil.EnsureContained`):** `config`, `init`, `sync`, `uninstall-repo`, `check-tests`, `check-bar`, `scaffold-ci`, `nits`, `findings`, `sweep-prep`, `check-delivery`, `cleanup`, and `doctor` walk every path component from the repository root using Go `os.Root` and cross-platform symlink/Windows NTFS junction checks, rejecting repository escapes (including cross-platform Windows drive-relative, rooted, and UNC paths) as well as live, dangling, cyclic, or intermediate-directory symlinks and junctions before performing I/O.
- **Home-directory, user-config, & global-rules isolation:** `install-global` never modifies `~/.gemini/config/config.json` or unrelated user plugins/skills, refuses symlinked global rules files on upsert (and skips them on uninstall), and copies strictly a 4-asset allowlist (`plugin.json`, `.claude-plugin/`, `rules/`, `skills/`) from embedded `KitAssets` (`embed.go`) or a verified kit checkout for Antigravity copy mode. Reading user-level `config.toml` supports valid file symlinks (for dotfiles repositories) while rejecting broken/cyclic symlinks and directories with `ConfigError`, whereas writing (`stewardkit user-config init`) always refuses symlinked targets even with `--force`. Explicit custom `--home` calls confine ambient `$XDG_CONFIG_HOME`, `$XDG_STATE_HOME`, `%APPDATA%`, `%LOCALAPPDATA%`, and `$HERMES_HOME` lookups inside `--home`.
- **4-layer config & `.stewardkit.local.toml` boundary:** Local overrides are restricted to 12 personal/machine keys (`orchestration_mode`, `recommended_specialist_catalog`, `git.push_policy`, `docs.timezone`, `docs.clock_format`, `hygiene.min_free_disk_gb`, `hygiene.disk_check_path`, `hygiene.allow_overnight_loops`, `hygiene.allow_agent_allow_once`, `specialists.model_routing`, `specialists.coordinator_model_routing`, and `specialists.tier_map`), and in Project mode user-level `config.toml` supplies fallback defaults only for those same 12 personal/machine keys when omitted in shared `.stewardkit.toml` (never weakening team `profile`, `require_specialist_skills`, `[stewardkit.bar]`, locked `[stewardkit.git]` keys (`default_branch`, `delivery_mode`, `merge_strategy`, `blocked_staged_globs`), `[stewardkit.tests]`, the 6 locked `[stewardkit.specialists]` keys (`tailor_missing`, `storage`, `repo_dir`, `min_match_score`, `ttl_days`, `installed_stale_days`), `[stewardkit.simplify]`, shared doc paths, or `hygiene.max_followups_before_checkin`). Security and policy settings are locked to shared `.stewardkit.toml`, personal/local-only `specialists.tier_map` and `hygiene.allow_agent_allow_once` are strictly rejected fail-closed with `ConfigError` in shared `.stewardkit.toml` (preventing vendor lock-in or team-wide guardrail bypasses in committed repo config), repo-only keys are rejected in user config on `schema_version <= 1`, and `[stewardkit.projectless]` is allowed only in user config. `sync`, `uninstall-repo`, `check-tests`, and `scaffold-ci` load shared config without local or user layers so broken user or local configs never affect team/CI runs. External `hygiene.disk_check_path` values in shared `.stewardkit.toml` are never probed by `doctor` (external paths must come from `.stewardkit.local.toml` or user-level `config.toml`).
- **Linear-time static analysis & zero dynamic code execution:** `stewardkit check-tests`, `check-bar`, and `prescreens` use pure-Go static lexers/parsers across all 27 supported languages and Go's linear-time RE2 `regexp` engine—never importing or executing target repository code and preventing catastrophic backtracking.
- **Blocked secret/local-config staging & mandatory secret redaction:** Default `git.blocked_staged_globs` blocks staging `.env`, `.env.*` (allowing `.env.example` via ordered `!` negation `"!.env.example"`), `.stewardkit.local.toml`, database files, and key/certificate files (`*.pem`, `*.key`), `doctor` flags tracked or unignored `.stewardkit.local.toml` files, and `prescreens` / `sweep-prep` / `delivery` / `nits` unconditionally redact matched secrets and embedded URL credentials before emitting terminal output, JSON payloads, or Markdown handoff bundles.
