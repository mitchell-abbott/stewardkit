<p align="center">
  <img src="assets/logo.svg" width="128" height="128" alt="Maldrek logo" />
</p>

# Maldrek

**AI coding agents write code fast. Maldrek makes them ship like a real engineering team.** Maldrek is a local workflow CLI (with rules, skills, and hooks) for the AI coding tools you already use—adding repo-tailored specialist skills, smart model & effort routing, independent pre-merge code reviews, and configurable guardrails.

<p align="center">
  <a href="https://maldrek.dev/"><strong>Read the Docs →</strong></a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#copy-paste-ai-prompts">AI Prompts</a> ·
  <a href="#profiles">Profiles</a> ·
  <a href="https://maldrek.dev/reference/cli/">CLI Reference</a> ·
  <a href="https://maldrek.dev/reference/configuration/">Configuration</a> ·
  <a href="ROADMAP.md">Roadmap</a>
</p>

---

## Why Maldrek

Mixing AI coding tools on the same repo usually means duplicated rules, bloated git history, and inconsistent reviews. Maldrek works alongside your existing editors and terminal agents without getting in your way:

- **Model & effort routing.** Route routine edits to fast, economical models and reserve high-reasoning models for architecture, security, and reviews—with personal fallback chains and minimum safety floors kept privately on your machine.
- **Global skills, lean `AGENTS.md` / `CLAUDE.md` rules.** Install workflow skills once on your machine. Repos stay clean with a small managed block that preserves your own rules verbatim—or use Global Mode (zero repo files).
- **Repo-tailored specialist skills.** Maldrek inspects your repository's languages, dependencies, and rules to build specialist skill files grounded in your actual codebase rather than generic prompts.
- **No-nitpick quality bar.** Separate real bugs, safety gaps, and drifted docs from style nits so independent pre-merge code reviews stay focused and nitpicks never block merges.
- **Fast, local, zero-setup CLI.** Handles setup, diff bundling, review checks, test-doc sync, and hooks right on your machine—with no runtimes, servers, or accounts required.
- **Flexible by default.** Start gently with `standard` (non-blocking warnings, zero surprise halts), stay lightweight with `light`, or opt into `strict` enforcement when a repo demands it.

## Quickstart

**Prerequisite:** `git`. Nothing else required.

```bash
# macOS & Linux (arm64 / amd64, SHA-256 verified)
curl -fsSL https://raw.githubusercontent.com/mitchell-abbott/maldrek/main/install.sh | sh
```

```powershell
# Windows (x64 / ARM64, SHA-256 verified)
irm https://raw.githubusercontent.com/mitchell-abbott/maldrek/main/install.ps1 | iex
```

Or install with Homebrew or Go:

```bash
brew install mitchell-abbott/tap/maldrek
```

```bash
go install github.com/mitchell-abbott/maldrek/v3/cmd/maldrek@latest
```

Then connect your installed AI tools once per machine, onboard a repository, and verify setup:

```bash
# Connect installed AI coding tools globally (once per machine)
maldrek install-global
```

```bash
# Onboard a repository with .maldrek.toml, rule blocks, and hooks
cd your-repo
maldrek init --update-gitignore
```

```bash
# Confirm everything is healthy
maldrek doctor
```

**How you use it:** Once set up, keep working in your AI coding tool as usual—just ask it to build features, fix bugs, or run a pre-merge review sweep. See the [Quickstart guide](https://maldrek.dev/getting-started/quickstart/) for `mise`, optional skills-only installs, and shell completions.

## Copy-Paste AI Prompts

Drop any of these straight into your AI coding agent. For full-repo audits and detailed `v2` → `v3` upgrade steps, see the [AI Prompts guide](https://maldrek.dev/getting-started/ai-prompts/).

<details>
<summary><strong>Global Machine Setup</strong> — install the <code>maldrek</code> CLI, connect your AI tools, and verify with <code>maldrek doctor</code></summary>

Installs the `maldrek` binary, connects your installed AI coding tools, and verifies everything with `maldrek doctor`.

```text
Install `maldrek` (https://github.com/mitchell-abbott/maldrek) globally on this machine and configure my AI coding tools (harnesses):

1. Detect my OS/architecture and install the `maldrek` CLI (macOS/Linux: `curl -fsSL https://raw.githubusercontent.com/mitchell-abbott/maldrek/main/install.sh | sh`; Windows: `irm https://raw.githubusercontent.com/mitchell-abbott/maldrek/main/install.ps1 | iex`; Homebrew: `brew install mitchell-abbott/tap/maldrek`; or `go install github.com/mitchell-abbott/maldrek/v3/cmd/maldrek@latest`).
2. Verify `maldrek --version`.
3. Run `maldrek install-global` to register the plugin, standing rules, bundled workflow skills, and user-level hooks for detected AI coding tools.
4. Ask whether I want Global Mode defaults initialized via `maldrek user-config init` (`--profile`, `--timezone`, `--state-mode chat|external`, `--exclude-path`, and a minimum free disk-space threshold via `--min-free-disk-gb`).
5. Run `maldrek doctor` and summarize detected AI coding tools and health status.
```

</details>

<details>
<summary><strong>Onboard a Repository</strong> — inspect your repo, write <code>.maldrek.toml</code> and starter docs, and verify setup</summary>

Inspects your repo, asks which profile and doc layout you want, writes `.maldrek.toml` and starter docs, and runs health checks.

```text
Onboard this repository onto `maldrek` using the `maldrek-init` skill (on a feature branch for existing repos):

1. Confirm `maldrek --version` is installed and read `maldrek-init`.
2. Run `maldrek init --detect --json` to inspect git state, existing rules, tests, `.gitignore`, and AI coding tools, then ask me concisely which profile (`light`, `standard`, or `strict`) and doc layout to use if unclear.
3. Run `maldrek init --update-gitignore` (adding `--scaffold-docs` for new repos or `--team --update-gitattributes` for multi-developer teams), preserving existing rules outside the managed block.
4. Populate the configured intent, architecture, and (if test documentation checks are enabled) tests docs (`docs/intent.md`, `docs/how-it-works.md`, and `docs/tests.md` by default, or `docs/decisions/`, `docs/architecture/`, and `docs/tests/` with `--team`) from real code, tagging inferred items `(Inferred — confirm)`.
5. Verify with `maldrek config`, `maldrek sync --check`, and `maldrek doctor`, then ask if I want an optional Full-Repo Audit on a separate branch.
```

</details>

<details>
<summary><strong>Upgrade Maldrek</strong> — update the CLI, refresh global assets, and sync an existing repo safely on a feature branch</summary>

Updates your binary, refreshes global skills and hooks, and safely syncs an existing repo on a feature branch.

```text
Upgrade my `maldrek` (or legacy `stewardkit`) installation and sync this repository safely on a feature branch:

1. Detect existing `maldrek` / `stewardkit` install channels and upgrade `maldrek` to the latest release. Verify `maldrek --version`.
2. Run `maldrek install-global` to refresh global skills, rules, and hooks (automatically migrating legacy user assets).
3. On a feature branch, run `maldrek sync --backfill-harnesses --backfill-config` to migrate config, hooks, CI, pre-commit, and managed rule blocks cleanly.
4. Review any flagged legacy doc/nit/rule references substantively—do not blindly find-and-replace historical notes.
5. Verify `maldrek sync --check`, `maldrek doctor`, and `maldrek check-bar`, then run `maldrek-sweep` before opening a PR or merging.
```

</details>

## Workflow at a Glance

### Bundled Skills

| Skill | Purpose |
| --- | --- |
| `maldrek-init` | Onboard a new or existing repository and populate starter project-goal and architecture docs. |
| `maldrek-orchestrate` | Plan work, pick repo-tailored specialist skills, check cross-file consistency, and keep work tidy. |
| `maldrek-sweep` | Run read-only pre-merge code reviews, verify findings separately, fix root causes, re-review, and open a PR or merge. |
| `maldrek-intent-bar` | Keep reviews focused on real bugs, safety, and accuracy while logging style suggestions separately. |
| `maldrek-simplify` | Remove duplication and simplify code without changing behavior. |
| `maldrek-audit` | Run repeatable multi-lane audits in fresh sessions (without prior chat context) using built-in or custom rubrics, carrying unchanged clean lanes forward across rounds. |

### Branch Lifecycle

1. **Branch & plan** — Start a feature branch off your default branch and outline scope before editing.
2. **Implement & test** — Make focused changes using repo-tailored specialist skills and tests covering every affected case.
3. **Pre-merge code review** — Save a local checkpoint commit, run a read-only review on your changes, verify each finding independently, fix root causes (not just one line), and re-review until clean.
4. **Open a PR or merge & clean up** — Confirm checks pass, open or merge the PR (or merge locally in `direct-merge` mode), and let Maldrek clean up temporary review files.

### Profiles

| Profile | Best For | Key Behavior |
| --- | --- | --- |
| `light` | Fast solo experiments | Direct merges, single-pass review, minimal starter docs, no findings or nits files. |
| `standard` *(default)* | Everyday team & solo repos | Pull requests, read-only review sweep, separate nit logs, non-blocking warnings with zero surprise halts. |
| `strict` | High-rigor & regulated repos | Required specialist skill matching, explicit per-branch approval before editing protected files (like `docs/intent.md`), enforced workflow checks, and keeping `docs/tests.md` in sync with every test. |

### Operating Modes

| Mode | Trigger | Files Added to Repo |
| --- | --- | --- |
| `project` | `.maldrek.toml` exists | `.maldrek.toml` + small managed rule blocks |
| `global` | No `.maldrek.toml`, path not excluded | **None** (zero repo files) |
| `excluded` | Matches `projectless.exclude_paths` in your user config (`maldrek user-config path`) | **None** (automation stays silent) |

See the full [Configuration Reference](https://maldrek.dev/reference/configuration/) and [Modes & Profiles](https://maldrek.dev/getting-started/modes-and-profiles/) pages for every option and override layer.

## Supported AI Coding Tools

Maldrek's CLI and config refer to each AI coding tool as a `harness`:

| Harness ID | Name | Harness ID | Name |
| --- | --- | --- | --- |
| `antigravity` | Antigravity | `hermes` | Hermes Agent |
| `claude` | Claude Code | `cursor` | Cursor |
| `codex` | OpenAI Codex | `devin` | Devin Desktop (formerly Windsurf) |
| `copilot` | GitHub Copilot | `cline` | Cline |
| `junie` | JetBrains Junie | `amp` | Amp |
| `opencode` | OpenCode | `kiro` | Kiro |
| `pi` | Pi Coding Agent | `factory` | Factory Droid |
| `qwen` | Qwen Code | | |
| `deepseek` | DeepSeek Harness | | |
| `goose` | Goose | | |

**Also works with:** [**t3code**](https://t3.codes) (automatically via its underlying provider) and [**Odysseus**](https://odysseus-dev.github.io/odysseus/) (an AI coding workspace whose standard `SKILL.md` heading format Maldrek's bundled skills follow). For global paths, instruction files, and lifecycle hook support, see [AI Coding Tools (Harnesses)](https://maldrek.dev/reference/ai-coding-tools/).

## Pre-Commit & CI

Generate a pinned, minimal-permission GitHub Actions workflow (`.github/workflows/maldrek-ci.yml`) that checks rule sync, test documentation parity, and optionally quality-bar checks on every PR:

```bash
maldrek scaffold-ci --with-check-bar
```

Or add Maldrek's hooks to `.pre-commit-config.yaml` (using your installed `maldrek` binary):

```yaml
repos:
  - repo: https://github.com/mitchell-abbott/maldrek
    rev: v3.0.2
    hooks:
      - id: maldrek-sync-check      # Verify managed rule blocks are up to date
      - id: maldrek-check-tests     # Optional: requires a tests doc (or pass args: [--doc-readers-only] when parity is off)
      - id: maldrek-check-bar       # Run quality-bar and secret/duplication checks
      - id: maldrek-doctor          # Check repo and configuration health
      - id: maldrek-pre-push-guard  # Verify a passing pre-merge code review and clean branch before pushing
```

## Documentation

- **[Maldrek Docs Site](https://maldrek.dev/)** — Guides, AI prompts, AI coding tools (harnesses), specialist skill blueprints & workflow presets, CLI reference, and full configuration reference.
- **[Model & Effort Routing](https://maldrek.dev/guides/model-and-effort-routing/)** — Route tasks across fast, standard, and high-reasoning models with fallback chains and minimum floors.
- [docs/how-it-works.md](docs/how-it-works.md) — Maintainer architecture guide (Go packages, managed rule updates, hooks, and release pipeline).
- [docs/intent.md](docs/intent.md) — Maldrek's product decisions, boundaries, and design rules (a live example of the intent doc Maldrek helps you maintain in your own repos).
- [ROADMAP.md](ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md)

## Security, Acknowledgments, & License

Releases publish static binaries for macOS, Linux, and Windows (`amd64` / `arm64`) with SHA-256 checksums and verified GitHub build attestations (**SLSA Build Provenance**). See [SECURITY.md](SECURITY.md) to report vulnerabilities.

Thanks to [Odysseus](https://odysseus-dev.github.io/odysseus/) for the `SKILL.md` heading convention and [pstack](https://github.com/cursor/plugins/tree/main/pstack) by Lauren Tan (`@poteto`) for inspiring Maldrek's multi-agent coordination approach and engineering practices.

Released under the [MIT License](LICENSE).
