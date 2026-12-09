# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.5.x` | Yes |
| `< 0.5.0` | No |

## Reporting a Vulnerability

Please report security vulnerabilities privately through [GitHub Security Advisories](https://github.com/mitchell-abbott/stewardkit/security/advisories/new).

Do **not** open public GitHub issues for security bugs, path-containment bypasses, symlink traversal issues, or privilege/config-isolation defects. Include a clear description of the issue, reproduction steps, affected OS/Python version, and any suggested fix.

## Security Boundaries & Design Guarantees

`stewardkit` operates on local developer repositories and user-level AI harness directories. The following boundaries are enforced in code and protected by automated regression tests:

- **Repository containment & symlink blocking (`assert_contained_path`):** `load_config`, `write_config`, `init`, `sync`, `uninstall-repo`, `check-tests`, `nits`, and `doctor` walk every path component from the repository root and reject repository escapes (including cross-platform Windows drive-relative, rooted, and UNC paths) as well as live, dangling, cyclic, or intermediate-directory symlinks before performing I/O.
- **Home-directory, user-config, & global-rules isolation:** `install-global` never modifies `~/.gemini/config/config.json` or unrelated user plugins/skills, refuses symlinked global rules files on upsert (and skips them on uninstall), and copies strictly a 4-asset allowlist (`plugin.json`, `.claude-plugin/`, `rules/`, `skills/`) for Antigravity copy mode. Reading user-level `config.toml` (`load_user_config_data`) supports valid file symlinks (for dotfiles repositories) while rejecting broken/cyclic symlinks and directories with `ConfigError`, whereas writing (`write_user_config` / `stewardkit user-config init`) always refuses symlinked targets even with `--force`. Explicit custom `--home` calls confine ambient `$XDG_CONFIG_HOME`, `$XDG_STATE_HOME`, `%APPDATA%`, `%LOCALAPPDATA%`, and `$HERMES_HOME` lookups inside `--home`.
- **4-layer config & `.stewardkit.local.toml` boundary:** Local overrides are restricted to seven personal/machine keys (`orchestration_mode`, `recommended_specialist_catalog`, `docs.timezone`, `docs.clock_format`, `hygiene.min_free_disk_gb`, `hygiene.disk_check_path`, `hygiene.allow_overnight_loops`), and in Project mode user-level `config.toml` supplies fallback defaults only for those same seven personal/machine keys when omitted in shared `.stewardkit.toml` (never weakening team `profile`, `require_specialist_skills`, `[stewardkit.bar]`, `[stewardkit.git]`, `[stewardkit.tests]`, shared doc paths, or `hygiene.max_followups_before_checkin`). Security and policy settings are locked to shared `.stewardkit.toml`, repo-only keys are rejected in user config on `schema_version <= 1`, and `[stewardkit.projectless]` is allowed only in user config. `sync`, `uninstall-repo`, `check-tests`, and `nits` load shared config with `include_local=False` and `include_user=False` so broken user or local configs never affect team/CI runs. External `hygiene.disk_check_path` values in shared `.stewardkit.toml` are never probed by `doctor` (external paths must come from `.stewardkit.local.toml` or user-level `config.toml`).
- **No dynamic code execution during parity checks:** `stewardkit check-tests` uses pure static analysis (`ast.parse` for Python and pure-stdlib static lexers/parsers across all 27 supported languages) and never imports or executes target repository code.
- **Blocked secret/local-config staging:** Default `git.blocked_staged_globs` blocks staging `.env`, `.env.*` (allowing `.env.example` via ordered `!` negation `"!.env.example"`), `.stewardkit.local.toml`, database files, and key/certificate files (`*.pem`, `*.key`), and `doctor` flags tracked or unignored `.stewardkit.local.toml` files.
