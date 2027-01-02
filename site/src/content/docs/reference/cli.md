---
title: CLI Reference
description: Complete reference for maldrek CLI commands, subcommands, and flags covering setup, sync, review sweeps, findings, nits, specs, and hooks.
---

Every `maldrek` command looks upward from `[repo]` (default `.`) to find your repository root. Run `maldrek --version` (`-v`) to check your installed version, `maldrek help` for built-in help, and `maldrek completion` to generate shell completions.

Most day-to-day commands you run yourself are `install-global`, `init`, `config`, `user-config`, `sync`, `doctor`, `clean`, `check-bar`, `check-tests`, and `hooks allow-once`. Commands like `sweep-prep`, `sweep-stamp`, `sweep-verify`, `spec`, `workflow`, and the automatic hook helpers are normally run by your AI assistant, Git hooks, or CI.

## Common Flags

Many commands share these flags; they are listed once here so the tables below stay concise.

| Flag | What it does |
| --- | --- |
| `[repo]` / `--repo <dir>` | Target repository path (defaults to the current directory `.`). |
| `--json` | Prints structured JSON output instead of a terminal table. |
| `--dry-run` | Shows what would change without writing any files. |
| `--base <ref>` | Base branch or commit to compare against (defaults to `git.default_branch`). |
| `--branch <name>` | Branch name override (handy in detached `HEAD` or non-Git folders). |
| `--home <dir>` | Overrides your home directory (useful for isolated tests or sandboxes). |
| `--harness <id>` | Limits the command to specific AI coding tools (see [AI Coding Tools (Harnesses)](../ai-coding-tools/); repeatable or comma-separated). |

---

## Setup & Sync

- **Project Mode vs. Global Mode:** Repos with a `.maldrek.toml` run in **Project Mode** (shared team rules and managed files). Repos without one run in **Global Mode** (zero files added to the repo).
- **Managed rule blocks:** Maldrek writes only between `<!-- maldrek:start -->` and `<!-- maldrek:end -->` inside instruction files, leaving all of your own rules untouched.

### `maldrek install-global`

Installs Maldrek's global plugin, bundled workflow skills, and user-level hooks for your detected AI coding tools, and automatically migrates `~/.config/maldrek/config.toml` (stripping retired keys, adding `#:schema`, and backfilling missing defaults on upgrade). Run this once per machine (and again after upgrading).

```bash
maldrek install-global
```

| Flag | What it does |
| --- | --- |
| `--harnesses <id>` | Installs for specific tools instead of auto-detecting them. |
| `--all` | Installs for every supported AI coding tool. |
| `--kit-root <dir>` | Points to a local Maldrek checkout instead of using embedded files. |
| `--mode <mode>` | Install strategy: `auto` (copies embedded files, or symlinks on macOS/Linux with `--kit-root`), `copy`, or `symlink`. |
| `--with-global-rules` | Also adds Maldrek's managed rule block to global tool instruction files. |
| `--no-hooks` | Installs skills only, skipping user-level native tool hooks. |
| `--uninstall` | Removes Maldrek's global plugin, workflow skills, and managed global rule blocks. |

### `maldrek init [repo]`

Sets up a repository for Project Mode by creating `.maldrek.toml`, adding managed rule blocks to your tool instruction files, and installing Git and tool hooks.

```bash
maldrek init --profile standard
```

| Flag | What it does |
| --- | --- |
| `--detect` | Read-only scan that recommends init flags without writing anything. |
| `--profile <p>` | Starting preset: `light`, `standard`, or `strict`. |
| `--team` | Switches docs to folders (`docs/decisions`, `docs/architecture`, `docs/tests`) to avoid merge conflicts, clears single-file `docs.findings`, and sets `git.delivery_mode = "pull-request"`. |
| `--harnesses <id>` | AI coding tools to configure, or `all`. |
| `--test-roots <dir>` | Folder(s) containing your tests (defaults to `tests`; run `--detect` to auto-detect). |
| `--scaffold-docs` | Creates starter intent, architecture, and test index docs. |
| `--scaffold-ci` | Generates a GitHub Actions workflow matching `.maldrek.toml`. |
| `--update-gitignore` | Adds `.maldrek.local.toml` (your personal local overrides file) to `.gitignore`. |
| `--update-gitattributes` | Adds merge-friendly settings for nits logs to `.gitattributes`. |
| `--no-hooks` | Skips installing native Git hooks and repo-level tool hooks. |
| `--full` | Writes all profile-governed settings explicitly into `.maldrek.toml` instead of keeping the file minimal (does not scaffold docs, CI, `.gitignore`, or `.gitattributes` — pass those flags explicitly if you want them). |
| `--force` | Overwrites an existing `.maldrek.toml` (run from your own terminal in `strict` mode). |

### `maldrek config [repo]`

Shows your active configuration, mode (`project`, `global`, or `excluded` when matched by `projectless.exclude_paths`), resolved timezone, local overrides, out-of-sync rule blocks, and where each setting comes from (`default`, `user`, `shared`, or `local`).

### `maldrek user-config`

Manages your personal settings file (`~/.config/maldrek/config.toml`; `%APPDATA%\maldrek\config.toml` on Windows — run `maldrek user-config path` to locate), which holds Global Mode defaults and your private model mappings (see [Model & Effort Routing](../../guides/model-and-effort-routing/)).

```bash
maldrek user-config set-tier --harness claude --tier standard --model claude-sonnet-5-6
```

| Subcommand | What it does | Key flags |
| --- | --- | --- |
| `maldrek user-config init` | Creates `~/.config/maldrek/config.toml` (`%APPDATA%\maldrek\config.toml` on Windows; run `maldrek user-config path` to locate) with your personal defaults. | Supports flags matching personal settings in [Configuration](../configuration/) (such as `--profile`, `--timezone`, `--model-routing`, `--exclude-path`) plus `--force`; run `maldrek user-config init --help` for the full list. |
| `maldrek user-config path` | Prints where your user config file lives (and whether it exists with `--json`). | `--home`, `--json` |
| `maldrek user-config show` | Displays your validated user config settings and any warnings. | `--home`, `--json` |
| `maldrek user-config backfill` | Migrates your user config by stripping retired keys, adding the `#:schema` header, and safely adding missing default keys without overwriting your custom values. | `--dry-run`, `--home`, `--json` |
| `maldrek user-config set-tier` | Sets or removes an ordered fallback list of models for a tool tier or specialist domain (see [Specialist Skill Blueprints & Workflow Presets](../skill-blueprints/)). | `--harness` (required), `--tier` (`lightweight`, `standard`, `flagship`, `frontier`) or `--domain`, repeatable `--model` or `--remove` |

### `maldrek sync [repo]`

Updates Maldrek's managed rule blocks across your enabled AI coding tools without touching your own rules outside those markers. Plain `maldrek sync` also automatically cleans up retired config keys and adds the `#:schema` directive to `.maldrek.toml` (and `.maldrek.local.toml` if present).

```bash
maldrek sync --check
```

| Flag | What it does |
| --- | --- |
| `--check` | Checks for drift without writing and exits non-zero if files are out of sync. |
| `--backfill-config` | Also adds newly introduced optional default keys to `.maldrek.toml` (retired-key cleanup and `#:schema` run automatically even without this flag). |
| `--backfill-harnesses` | Migrates an older default `harnesses` list to `"all"` while keeping custom subsets. |
| `--strict-canonical` | Fails instead of warning if rules are duplicated across secondary assistant files. |

### `maldrek scaffold-ci [repo]`

Creates or checks `.github/workflows/maldrek-*.yml` GitHub Actions workflows that match your `.maldrek.toml` settings.

| Flag | What it does |
| --- | --- |
| `--with-check-bar` | Includes a `maldrek check-bar` step (sets full git history checkout). |
| `--base-branch <ref>` | Branch used for workflow triggers and checks (defaults to `git.default_branch`). |
| `--pin-version <tag>` | Pins the downloaded Maldrek binary to a specific release tag (or `current`). |
| `--check` | Checks whether committed workflows match `.maldrek.toml` without writing (pass the same generation flags—such as `--with-check-bar` or `--pin-version`—used when scaffolding). |
| `--force` | Overwrites existing workflow files when their contents differ. |

### `maldrek uninstall-repo [repo]`

Removes Maldrek's managed rule blocks from a repository without touching your own rules. Pass `--remove-config` to also delete `.maldrek.toml`. To remove native Git hooks, run `maldrek hooks uninstall`.

---

## Reviews & Quality Checks

**The Bar** defines what blocks a merge (bugs, safety gaps, wrong docs, doc-reading tests, and avoidable manual steps). A **review sweep** runs read-only checks on your branch before delivery, and **triage** filters raw findings against your project's intent doc and the Bar.

### `maldrek check-bar [repo]`

Runs Maldrek's quality checks on your branch: protected files, blocked new files, hardcoded test counts or coverage numbers in Markdown docs, tests that read docs, specialist timestamps (`generated_at`), secret scanning, Python version compatibility, and static performance or duplication checks.

```bash
maldrek check-bar
```

| Flag | What it does |
| --- | --- |
| `--staged` | Checks only staged changes (used by `pre-commit` hooks). |
| `--allow-protected` | Downgrades approved `protected_files` and `blocked_new_globs` failures to warnings. |
| `--no-prescreens` | Skips all static checks (secrets, Python compatibility, performance, and duplication). |

### `maldrek check-tests [repo]`

Checks that every test file matches an entry in your test index doc (`docs.tests`, default `docs/tests.md`) when enabled, and catches tests that read repo Markdown docs instead of testing real behavior.

```bash
maldrek check-tests --scaffold
```

| Flag | What it does |
| --- | --- |
| `--tests-doc <path>` | Overrides the `docs.tests` path for this run. |
| `--test-roots <dir>` | Overrides `tests.roots` (supports multiple directories). |
| `--ignore-globs <glob>` | Excludes matching files from test scanning. |
| `--no-doc-reader-check` | Skips checking for tests that read Markdown docs. |
| `--doc-readers-only` | Runs only the doc-reading test check without checking `docs.tests` parity. |
| `--scaffold` | Prints starter `docs.tests` entries for any missing tests. |
| `--write` | Writes missing starter entries into `docs.tests` (requires `--scaffold`; Project Mode only; add `--dry-run` to preview). |
| `--prune-extra` | Removes stale entries from `docs.tests` that no longer match real tests (requires `--scaffold --write`). |

### `maldrek sweep-prep [repo]`

*Normally run by your AI assistant.* Prepares a self-contained review bundle with your diff, checks, symbol references, and specialist routing—and can lock edits while reviews run.

| Flag | What it does |
| --- | --- |
| `--prev-sha <ref>` | Diffs only new fixes since the previous checkpoint commit. |
| `--pre-commit` | Bundles uncommitted changes for follow-up fix verification. |
| `--baseline` | Splits tracked files into chunks for a full-repo audit branch. |
| `--simplify`, `--scope <path>` | Runs code simplification analysis; `--scope` limits it to specific paths (requires `--simplify`). |
| `--max-bytes <n>` / `--context-tokens <n>` | Tunes chunk size or token budget for splitting large diffs. |
| `--freeze` / `--unfreeze` | Locks edits while reviewers read the same commit, or clears the lock afterward. |
| `--allow-dirty` / `--allow-protected` | Downgrades dirty-tree or approved protected-file failures to warnings (preview only for `--allow-dirty`). |
| `--ack-non-convergence` | Lets you proceed after reviewing repeated rounds hitting the same files. |
| `--out <path>` | Writes the rendered Markdown review bundle to a file. |
| `--grep <pattern>` | Includes fixed-string repo search results in the bundle (repeatable). |
| `--arch-spec <path>` / `--no-arch-spec` | Attaches an explicit design spec or omits the saved branch spec. |
| `--no-auto-refs` | Skips automatically searching the repo for callers of changed symbols. |
| `--no-skills` | Omits specialist skill routing from the bundle. |
| `--no-prescreens` | Skips static secret, Python compatibility, performance, and duplication checks (cannot combine with `--freeze` or `--baseline`). |
| `--skip-checks` | Skips pre-review repo checks (disk space, sync, tests, `check-bar` quality checks, and branch checks). |
| `--force-security-audit`, `--force-performance-audit`, `--force-docs-clarity-audit`, `--force-verifier-audit`, `--force-release-audit` | Forces that review pass even when `auto` detection would skip it. |
| `--run-tests`, `--test-cmd <cmd>`, `--test-timeout <sec>` | Runs your test command and captures its output inside the bundle. |

### `maldrek sweep-stamp [repo]`

*Normally run by your AI assistant.* Records that a review, audit, triage, or fix-verification pass finished on the current commit.

| Flag | What it does |
| --- | --- |
| `--pass <name>` | Required pass name: `code-review`, `security-audit`, `performance-audit`, `docs-clarity`, `refactoring`, `verifier`, `release-manager`, `triage`, or `fix-verify`. |
| `--findings <n>` / `--severity-tally <c/h/m/l>` | Reports how many findings remained and their severity tally (for example `0/0/0/0`). |
| `--agent-id <id>` / `--loaded-skill <name>` | Records which assistant run and specialist skill completed the pass. |
| `--model-tier <t>` / `--effort <e>` | Records the model tier and effort used for the pass. |
| `--fallback-reason <text>` | Explains why `--model-tier fallback` or `--effort fallback` was used. |
| `--pre-commit` | Marks a pre-commit fix-verification stamp on follow-up fix rounds (Round 2+). |
| `--siblings-checked <n>` / `--sibling-scope-note <text>` | Records how many similar sites were checked for the same bug (note required when `0`). |
| `--architect-required` | Flags that triage found a structural issue needing a revised design spec. |

### `maldrek sweep-verify [repo]`

*Normally run by Git hooks or your AI assistant.* Confirms every required review pass cleared cleanly on the current commit (`--base`, `--head`).

### `maldrek audit`

*Normally run by your AI assistant.* Runs repeatable multi-lane audits in fresh sessions (without prior chat context) using built-in rubrics (`spec-conformance`, `docs-clarity`, `security`, `performance`) or a custom rubric file, carrying unchanged clean lanes forward across rounds.

| Subcommand | What it does | Key flags |
| --- | --- | --- |
| `maldrek audit prep [repo]` | Splits the target scope into audit lanes, carries unchanged clean lanes forward, and writes the bundle. | `--rubric <name\|path>` (required); `--base <ref>`, `--scope <glob>`, or `--baseline`; `--arch-spec`, `--out`, `--context-tokens`, `--max-bytes` |
| `maldrek audit stamp [repo]` | Records the verdict for one completed audit lane. | `--rubric`, `--lane` (required); `--findings`, `--severity-tally`, `--summary`, `--agent-id`, `--loaded-skill`, `--model-tier`, `--effort`, `--fallback-reason` |
| `maldrek audit status [repo]` | Shows lane progress and convergence status for saved audit sessions. | `--rubric`, `--branch` |
| `maldrek audit clear [repo]` | Removes saved audit session state for one rubric or the whole branch. | `--rubric` or `--all`; `--branch` |

---

## Findings & Nits

**Findings** are must-fix issues caught during reviews (or explicitly marked `Dropped` with a reason so they aren't re-raised later). **Nits** are non-blocking polish items filed separately by category so they never hold up a PR.

### `maldrek findings`

Keeps your findings log tidy with properly formatted timestamps, escaped tables, and preserved `Dropped` reasons.

| Subcommand | What it does | Key flags |
| --- | --- | --- |
| `maldrek findings record [repo]` | Adds or updates a finding row in your findings log. | `--id`, `--status` (for example `Open`, `Fixed`), `--summary` (required); `--triage` (for example `Keep`), `--bar` (merge-blocking category), `--real-case` (dated source citation when `bar.real_cases_only` is on) or `--guard-invariant` (safety/intent exemption), `--branch-status`, `--step` (optional heading/label) |
| `maldrek findings drop [repo]` | Marks a finding `Dropped` with a required reason instead of deleting it. | `--id`, `--reason` (required); `--summary` |
| `maldrek findings complete [repo]` | Stamps branch completion and clears active non-dropped rows by default while keeping `Dropped` rows. | `--summary` (required); `--merge-commit`, `--keep-active` (or `--clear-active`), `--force` (overrides open-finding and findings-log blockers) |
| `maldrek findings archive [repo]` | Moves completed branch history to an archive file (or deletes a per-branch file in directory mode). | `--keep-recent <n>` (keeps recent rows), `--delete` (directory mode only) |
| `maldrek findings list [repo]` | Lists and summarizes findings with open follow-up and findings-log checks. | `--status` (`all`, `open`, `closed`, `dropped`, `followup`) |

### `maldrek nits`

Tracks non-blocking polish items in separate category files under your nits folder (`docs.nits_dir`, default `docs/nits` — for example `docs.md` or `style.md`).

```bash
maldrek nits add --category docs --location README.md --note "Clarify install flag"
```

| Subcommand | What it does | Key flags |
| --- | --- | --- |
| `maldrek nits add [repo]` | Appends a timestamped nit to `<nits_dir>/<category>.md`. | `--category`, `--location`, `--note` (required); `--status`, `--issue`, `--no-new-nits` (blocks logging new nits during cleanup passes), `--allow-duplicate`, `--nits-dir` |
| `maldrek nits resolve <id> [repo]` | Marks a nit `Resolved` or `Closed`. | `--category`, `--status`, `--issue`, `--note`, `--nits-dir` |
| `maldrek nits lint [repo]` | Checks nit tables for formatting errors, duplicates, and `bar.exempt_review_files` setup issues. | `--strict` (fails on warnings too), `--nits-dir` |
| `maldrek nits archive [repo]` | Moves resolved and closed nits into `<nits_dir>/archive/<category>.md`. | `--category`, `--nits-dir` |
| `maldrek nits list [repo]` | Lists and filters active (and optionally archived) nits. | `--status` (`all`, `open`, `resolved`), `--category`, `--include-archive`, `--unlinked` (shows open nits without a linked GitHub issue), `--nits-dir` |

---

## Design Specs & Workflow State

### `maldrek spec`

*Normally run by your AI assistant.* Saves and checks per-branch design specs outside your repository so your working tree stays clean.

| Subcommand | What it does | Key flags |
| --- | --- | --- |
| `maldrek spec save [repo]` | Validates and saves a design spec file for the current branch (no stdin). | `--file <path>` (required); `--reason`, `--model-tier`, `--effort`, `--agent-id` |
| `maldrek spec validate [repo]` | Checks a spec file or the saved branch spec for required structure. | `--file <path>` or `--branch <name>` |
| `maldrek spec show [repo]` | Prints the saved design spec for the active branch. | `--meta-only` (metadata summary only) |
| `maldrek spec clear [repo]` | Removes the saved design spec for one branch or all branches. | `--branch <name>` or `--all` |

### `maldrek workflow`

*Normally run by your AI assistant.* Tracks step-by-step branch progress, tasks, and plan approval outside your repository:
- **Modes:** `detailed` follows the full plan-build-review-deliver track; `discovery` is for research and exploration before coding.
- **Task slots & drift:** `pre_loop` runs before the review cycle, `in_loop` runs inside review-and-fix rounds, and `post_loop` runs at delivery. `--reconcile` syncs workflow state with live Git history if commits moved outside Maldrek.

| Subcommand | What it does | Key flags |
| --- | --- | --- |
| `maldrek workflow init [repo]` | Starts workflow tracking for the current branch. | `--mode <detailed\|discovery>` (required); `--plan` or `--plan-file`, repeatable `--task` |
| `maldrek workflow plan [repo]` | Attaches or updates the branch plan. | `--mode` (required unless `--base` is set), `--plan` or `--plan-file`, `--base` |
| `maldrek workflow confirm [repo]` | Records your approval after you approve the plan in chat (run by your AI assistant; you do not need to run it yourself). | `--owner-approved` (required); `--note` |
| `maldrek workflow status [repo]` | Shows current workflow phase, tasks, and any Git drift. | `--reconcile`, `--base` |
| `maldrek workflow advance [repo]` | Moves the branch to the next workflow phase (see [Day-to-Day Workflow](../../guides/day-to-day-workflow/)). | `--to <phase>` (required target phase); `--event` (optional history label), `--reason`, `--architect-required`, `--no-clean` (skips cleanup at final delivery) |
| `maldrek workflow task add [repo]` | Adds a planned task to the branch checklist. | `--id`, `--slot` (`pre_loop`, `in_loop`, `post_loop`), `--title` (required); `--domain` |
| `maldrek workflow task record [repo]` | Records the result of a running or finished task. | `--id`, `--status` (`running`, `clean`, `failed`) (required); `--findings`, `--severity-tally`, `--agent-id`, `--loaded-skill`, `--note` |
| `maldrek workflow task remove [repo]` | Removes a task from the checklist with a reason. | `--id`, `--reason` (required) |
| `maldrek workflow reset [repo]` | Clears workflow state for the branch (run from your own terminal). | `--reason` (required) |

---

## Specialist Skills

### `maldrek skills`

Discovers, matches, builds, validates, and manages repo-tailored specialist skills (see [Specialist Skill Blueprints & Workflow Presets](../skill-blueprints/)).

```bash
maldrek skills match --from-diff
```

| Subcommand | What it does | Key flags |
| --- | --- | --- |
| `maldrek skills list` | Lists installed global specialist skills on your machine. | `--harness`, `--include-managed` |
| `maldrek skills blueprints` | Lists built-in specialist skill blueprints with live status and presets. | `--kind` (`role` for workflow roles, `stack` for engineering domains, `sdlc` for on-demand roles), `--presets` |
| `maldrek skills match [query...]` | Matches skills to a query, your current diff, or a workflow skill preset. | `--from-diff`, `--preset`, `--domain`, `--prev-sha` (compares against prior review commit), `--round` (active review round number), `--limit`, `--cache-dir` |
| `maldrek skills tailor-brief` | Builds a briefing packet for creating a repo-tailored specialist skill. | `--domain` (required); `--file`, `--task`, `--storage` (`cache` or `repo`), `--out` |
| `maldrek skills validate` | Checks a specialist skill file (`SKILL.md`) for required sections, stack grounding, and safety rules. | `<path>` or `--all-repo` / `--all-cache` (required); `--domain`, `--no-repo` (skip repo-context checks), `--strict-fingerprint` (fail if version or hashes are stale) |
| `maldrek skills promote <domain\|path>` | Copies a validated specialist skill to global folders (`--to global`) or repo storage (`--to repo`). | `--to` (destination: `global` default, or `repo`), `--storage` (source to read from: `cache` or `repo`), `--harness`, `--force` |
| `maldrek skills sync-metadata` | Refreshes version and hash fields in repo specialist skills without changing their body or date. | `--dry-run`, `--json` |
| `maldrek skills cache list` | Shows cached repo-tailored specialist skills stored outside your repo. | `--cache-dir`, `--json` |
| `maldrek skills cache prune` | Removes expired or invalid entries from the specialist skill cache (run `maldrek clean --cache --dry-run` to preview first). | `--cache-dir`, `--json` |
| `maldrek skills cache clear` | Clears the external specialist skill cache. | `--cache-dir`, `--json` |

---

## Hooks & Overrides

### Overrides & Hook Management

Commands you run to install, inspect, or temporarily override Git and AI tool hooks.

```bash
maldrek hooks allow-once --repo . --action protected-file --reason "Approved intent update"
```

**Available `--action` values for `maldrek hooks allow-once`:**
- `protected-file` — Allows editing a file in `bar.protected_files` or creating files matching `bar.blocked_new_globs` for the current branch (cleaned up by `maldrek clean`).
- `lead-edit` — Allows the main AI session (coordinator) to edit a repo file once when subagents are active.
- `git-mutate` — Allows the main AI session (coordinator) to run a single mutating Git/PR command when subagents are active.
- `architect-spec` — Skips a missing design spec check once.
- `model-inherit` — Lets a single subagent launch inherit the current session model instead of naming one explicitly.
- `workflow-override` — Bypasses a workflow-state gate once (**must always be run from your own terminal**).
- `all` — Default; grants a single-use bypass for standard hook checks (never unlocks `workflow-override`).

| Subcommand | What it does | Key flags |
| --- | --- | --- |
| `maldrek hooks allow-once [repo]` | Grants a temporary exception for a blocked hook guardrail. | `--reason` (required); `--action` (see list above), `--ttl` (default `10m`, max `60m`) |
| `maldrek hooks install [repo]` | Installs Maldrek-managed `pre-commit`, `pre-push`, and `commit-msg` Git hooks. | `--hooks`, `--force`, `--bin <path>` (optional local binary path; falls back to `maldrek` on `PATH` when absent) |
| `maldrek hooks uninstall [repo]` | Removes Maldrek-managed Git hooks from the repo. | `--hooks` |
| `maldrek hooks status [repo]` | Shows which Maldrek Git hooks are installed. | `--repo`, `--json` |
| `maldrek hooks harness list` | Lists supported AI tools and their native hook support. | `--json` |
| `maldrek hooks harness install [repo]` | Installs native hooks for **one** supported AI tool (writes repo-level hooks unless `--user` is set; `--harness windsurf` aliases to `devin`). | `--harness <id>` (single tool ID, default `claude`), `--user`, `--settings <path>`, `--json` |
| `maldrek hooks harness check [repo]` | Checks whether installed native hooks match what Maldrek expects for **one** supported AI tool (`--harness windsurf` aliases to `devin`). | `--harness <id>` (single tool ID, default `claude`), `--user`, `--settings <path>`, `--json` |

### Automatic Hook Helpers

*Called automatically by Git or your AI coding tool (see [Hooks & Session Recovery](../../guides/hooks-and-session-recovery/))—you rarely need to invoke these directly.*

| Subcommand | What it does | Key flags |
| --- | --- | --- |
| `maldrek hooks run <hook>` | Runs a native Git hook (`pre-commit`, `pre-push`, or `commit-msg`). | `--repo`, `--base` |
| `maldrek hooks guard [repo]` | Checks tool calls and shell commands against active rules and locks. | `--event` (hook event name), `--format` (coding tool payload format) |
| `maldrek hooks compact-reminder [repo]` | Re-injects active branch reminders after context compaction (when a long chat gets shortened). | `--repo`, `--home` |
| `maldrek hooks persist-task [repo]` | Saves a compact branch task summary outside your repo for compaction recovery. | `--repo`, `--home` |
| `maldrek hooks check-compaction [repo]` | Checks whether context compaction happened and whether a recovery summary exists. | `--repo`, `--home` |

---

## Health & Cleanup

### `maldrek doctor [repo]`

Checks your Maldrek install, binary version, config layers, rule sync, AI tools, specialist skills, hooks, free disk space, and available CLI updates.

```bash
maldrek doctor
```

| Flag | What it does |
| --- | --- |
| `--kit-root <dir>` | Checks against an explicit local Maldrek checkout. |
| `--min-free-disk-gb <n>` | Overrides the configured free disk space threshold (`0` disables). |
| `--allow-missing-specialists` | Prevents CI runners without personal skills from failing the specialist skill check. |
| `--cache-dir <dir>` | Overrides the external specialist skill cache location. |

### `maldrek clean [repo]`

Removes stale external review state, expired specialist skill cache entries, and leftover temp files. When you omit `--state`, `--cache`, and `--temps`, all three are cleaned by default.

```bash
maldrek clean --dry-run
```

| Flag | What it does |
| --- | --- |
| `--state` | Prunes stale external branch state (reviews, specs, workflows, recovery summaries). |
| `--cache` | Removes expired or invalid cached specialist skills. |
| `--temps` | Deletes leftover temporary files created by Maldrek. |
| `--temp-path <path>` | Explicitly removes a validated temp file or directory (repeatable). |
| `--cache-dir <dir>` | Overrides the external specialist skill cache location. |
