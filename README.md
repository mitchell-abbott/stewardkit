<p align="center">
  <img src="assets/logo.svg" width="128" height="128" alt="StewardKit logo" />
</p>

# StewardKit

**`stewardkit` gives AI coding agents across a wide variety of harnesses one consistent engineering workflow—branch-first discipline, adaptive specialist orchestration, an intent-first quality bar, and frozen read-only review sweeps—without bloating your repositories.** Install the workflow skills globally once per machine, pair them with thin `< 3.5 KB` managed repo shims (or run zero-footprint Global Mode with zero committed files), and enforce everything with a single static Go binary (zero runtime dependencies).

[Quickstart](#10-second-quickstart) · [Install Options](#install-options) · [AI Prompts](#ai-prompts-install--upgrade) · [Day-to-Day Workflow](#how-day-to-day-work-feels) · [Profiles](#workflow-profiles) · [Configuration](#configuration-overview-3-files-4-layers) · [Operating Modes](#three-operating-modes) · [Harnesses](#supported-harnesses) · [Recipes](#common-recipes) · [Full Config & CLI Reference](https://github.com/mitchell-abbott/stewardkit/blob/main/docs/configuration.md)

## Why `stewardkit` (Hybrid Distribution)

Teams mix AI coding harnesses (`Antigravity`, `Claude Code`, `Codex`, `Copilot`, `Junie`, `OpenCode`, `Pi`, `Qwen Code`, `DeepSeek Harness`, `Goose`, `Hermes Agent`, `Cursor`, `Windsurf`, `Gemini CLI`, `Cline`, `Roo Code`, `Amp`, `Kiro`, `Factory Droid`) on the same codebase. Copying specialist skills into repos bloats git history and drifts across tools, while leaving workflow rules in chat lets agents forget them.

- **Global plugin, workflow skills, & user-level hooks (once per machine):** `stewardkit install-global` installs the dual-native Antigravity + Claude Code plugin, five portable workflow skills (`steward-init`, `steward-orchestrate`, `steward-sweep`, `steward-intent-bar`, `steward-simplify`), and user-level harness lifecycle hooks by default for detected hook-capable harnesses (skipping `not_applicable` harnesses and repo-only `copilot` cleanly; pass `--no-hooks` to opt out). Third-party user specialist skills stay in your home directory and are **never** copied into repositories (`skills_mode = "global"`).
- **On-Demand Hand-Tailored Specialists, 38 SDLC Blueprints, Model/Effort Tier Routing, & `/swarm` Playbooks (zero third-party catalog required):** Works cleanly out of the box with zero external skill packs (`[stewardkit.specialists].tailor_missing = "auto"`). Ships **38** canonical embedded blueprints (`15` workflow roles incl. tailored lead `coordinator`, `auditor`, `verifier`, and `release-manager` + `15` stack/craft domains + `8` on-demand non-coding SDLC domains) and **7** named `/swarm` SDLC playbook presets (`discovery`, `design-to-build`, `launch-readiness`, `compliance-review`, `incident-response`, opt-in `arena` multi-approach/multi-model bakeoffs, and `full-sdlc`), resolved in one call via `stewardkit skills blueprints [--kind|--presets]` and `stewardkit skills match --preset <name> [--domain <slug>...]`. Every specialist carries harness-agnostic 4-tier model × 4-level effort recommendations (`recommended_model_tier`, `recommended_effort`) with anti-weakening minimum floors enforced across `skills validate`, `sweep-verify`, and `hooks guard` (`model_below_floor`), paired with optional personal/local-only multi-vendor `[stewardkit.specialists.tier_map.<harness>]` failover lists managed deterministically via `stewardkit user-config set-tier` (never committed to shared `.stewardkit.toml`). Missing, weak-matched, or stale domains are hand-tailored directly from your repo's live stack manifests, rules, and SHA-256 fingerprints, validated fail-closed across 5 deterministic Go security/depth gates (`stewardkit skills {blueprints, tailor-brief, validate, promote, cache, sync-metadata}`), and stored in an external per-repo cache by default (`storage = "cache"`, zero repo footprint)—or opt into version-controlled team consistency via `storage = "repo"` (`.stewardkit/specialists`, governed by the `generated_at` body-only hard rule and `missing_hard_blocker` sync across 13 core domains, with deterministic `stewardkit skills sync-metadata` syncing version/hashes and backfilling missing tier/effort metadata while preserving `generated_at` and Markdown bodies verbatim).
- **Thin `< 3.5 KB` managed-block repo shims & default hooks:** `stewardkit init` writes `.stewardkit.toml`, inserts a compact `<!-- stewardkit:start --> ... <!-- stewardkit:end -->` contract into each enabled harness's rule file—preserving your project-specific rules outside those markers byte-for-byte (including `CRLF`)—and installs native Git hooks (`pre-commit`, `pre-push`, `commit-msg`, preserving any custom existing hooks with a warning) plus repo-level harness lifecycle hooks by default (pass `--no-hooks` to opt out).
- **Code-First deterministic CLI & Universal 27+9 Language Parity:** Any deterministic workflow step or check (diff/reference/pre-commit bundling, baseline subsystem chunking, Tier 2 simplification analysis via `sweep-prep --simplify [repeatable --scope <path> | --baseline]`, Bar gates, diff-scoped static pre-screens for secrets, target-repo Python compatibility, advisory performance, and advisory Type-1/Type-2 code duplication, security- and performance-surface triggers honoring `bar.security_audit` and `bar.performance_audit`, specialist routing, test parity & stub generation, findings ledger updates & inspection, nits logging/resolving/linting/listing/archiving, CI scaffolding, native Git & harness hooks, and read-only onboarding discovery) runs in compiled Go `stewardkit` CLI code rather than LLM prose—keeping skill instructions focused on judgment, reasoning, and orchestration for faster, lower-token, reproducible runs. Every language-aware subsystem maintains 100% parity across all **27 canonical languages** (`testparsers.AllLanguageAdapters`) and all **9 companion format families** (`perfspecs.ExtraSurfacePerfSpecs`) via explicit capability registries and single-source-of-truth `testparsers.MatchesTestPath`, locked in CI by `TestUniversalLanguageParityContract`.
- **Architect-First Spec Handoff (`stewardkit spec` & `[stewardkit.specialists].architect_handoff`):** Before multi-file or boundary-sensitive coding starts, `researcher` → `architect` persists a validated 6-section spec in zero-footprint external per-branch state (`stewardkit spec {save,validate,show,clear}`), auto-attached to `sweep-prep` and `hooks compact-reminder` and conditionally enforced by `hooks guard` (`architect_spec_missing`, overridable via single-use `allow-once --action architect-spec`).
- **Two-Tier Deduplication & Automatic Diff-Scoped Lossless Code Simplification (`[stewardkit.simplify]` & `steward-simplify`):** Advisory Tier 1 `dedup_prescreen` runs pure-Go Type-1/Type-2 duplication detection across `check-bar` and `sweep-prep` (`WARN`-only, skipped in native `pre-commit`/`pre-push` Git hooks, separate production/test thresholds, mandatory secret redaction); Tier 2 promotes diff-scoped simplification to a first-class automatic sweep pass via `[stewardkit.simplify].auto_sweep` (`false` in `light`, `true` in `standard`/`strict`), automatically surfacing candidates, guardrails, and 4-tier `refactoring` specialist bindings in `sweep-prep`, while on-demand `stewardkit sweep-prep --simplify [repeatable --scope <path> | --baseline]` pairs with the 5th bundled skill (`steward-simplify`) under strict zero-behavior-change and Owner Plan Check-In guardrails.

## 10-Second Quickstart

**Prerequisites:** `git` only — `stewardkit` ships as a single static Go binary (`CGO_ENABLED=0`) with embedded plugin manifests, standing rules, all 5 workflow skills, logo asset, and IANA timezone data (zero runtime dependencies; no Python required).

```bash
# 1. Install the static CLI binary (SHA-256 verified)
# macOS & Linux (arm64 / amd64):
curl -fsSL https://raw.githubusercontent.com/mitchell-abbott/stewardkit/main/install.sh | sh

# Windows (x64 & ARM64 — PowerShell):
# irm https://raw.githubusercontent.com/mitchell-abbott/stewardkit/main/install.ps1 | iex

# 2. Register workflow skills and user-level hooks globally for auto-detected harnesses (or pass --all / --no-hooks)
stewardkit install-global

# 3. Initialize a repo (shims, native Git hooks, repo harness hooks; --no-hooks to opt out) and gitignore .stewardkit.local.toml
stewardkit init --update-gitignore

# 4. Run full diagnostics (works from any nested subdirectory inside the repo)
stewardkit doctor
```

## Install Options

### Zero-Tap Default Installs (Recommended)

Every official release publishes six static, zero-dependency Go binaries (`darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, `windows/amd64`, `windows/arm64`) on GitHub Releases with SHA-256 `checksums.txt` and GitHub SLSA Build Provenance attestations. All plugin manifests, `rules/AGENTS.md`, `assets/logo.svg`, and the five workflow skills are embedded directly in the binary via Go `embed.FS`—no local git checkout or external runtime required:

**macOS & Linux (`arm64` / `amd64` — SHA-256 verified):**

```bash
curl -fsSL https://raw.githubusercontent.com/mitchell-abbott/stewardkit/main/install.sh | sh
```

*(Installs into `~/.local/bin` by default; override with `STEWARDKIT_INSTALL_DIR` or `--install-dir`, and pin a release with `STEWARDKIT_VERSION=vX.Y.Z` or `--version`.)*

**Windows (`x64` & `ARM64` / Snapdragon X — SHA-256 verified):**

```powershell
irm https://raw.githubusercontent.com/mitchell-abbott/stewardkit/main/install.ps1 | iex
```

*(Installs into `%LOCALAPPDATA%\Programs\stewardkit\bin` and updates User `PATH` by default; override with `STEWARDKIT_INSTALL_DIR` or `-InstallDir`, and pin a release with `STEWARDKIT_VERSION=vX.Y.Z` or `-Version`.)*

**Cross-Platform Developer Tools (`go` / `mise`):**

```bash
# With Go (>= 1.26)
go install github.com/mitchell-abbott/stewardkit/cmd/stewardkit@latest

# Or with mise
mise use -g github:mitchell-abbott/stewardkit
```

**Optional Homebrew Tap (Non-Default):**

If you prefer Homebrew on macOS or Linux, an optional prebuilt static Go binary formula is also maintained:

```bash
brew install mitchell-abbott/tap/stewardkit
```

Then register global skills, plugin assets, and user-level harness lifecycle hooks once per machine (`stewardkit install-global` auto-detects installed harnesses and configures hooks by default for hook-capable harnesses, skipping `not_applicable` harnesses and repo-only `copilot`; pass `--all` or `--harnesses ...` to select explicitly, or `--no-hooks` to opt out):

```bash
stewardkit install-global
```

When running from a standalone installed binary (embedded `KitAssets`), `install-global --mode auto` automatically **copies** assets into your harness directories cleanly, while local source checkouts continue to symlink on macOS/Linux (explicit `--mode symlink` and `--mode copy` are always honored). Running `stewardkit install-global --uninstall` removes the global plugin, workflow skills, and managed global rules blocks without modifying harness settings files.

### Built-In Shell Completions

Generate native autocompletion scripts for your shell via Cobra:

```bash
stewardkit completion bash        # or: zsh | fish | powershell
```

For example, in `zsh`: `stewardkit completion zsh > "${fpath[1]}/_stewardkit"`. Run `stewardkit completion <shell> --help` for per-shell setup details.

### Skills-Only (`npx skills add`)

Install only the 5 bundled workflow skills globally (`-g` keeps skills in your user directory rather than polluting project repos):

```bash
npx skills add mitchell-abbott/stewardkit --all -g
```

> **Skills-only note:** `npx skills add` installs the 5 `SKILL.md` skills only. Pair it with the static `stewardkit` binary (`install.sh`, `install.ps1`, `go install`, or `mise`) for managed repo shims (`init` / `sync` / `uninstall-repo`), `doctor`, `check-tests`, `check-bar`, `scaffold-ci`, `sweep-prep`, `sweep-stamp`, `sweep-verify`, `spec`, `hooks`, `skills`, `nits`, `findings`, `user-config`, `completion`, and Antigravity's `plugin.json` + `rules/AGENTS.md`.

### Claude Code Native Plugin Marketplace

Install directly inside Claude Code as a user-scoped plugin (skills/plugin only — pair with the `stewardkit` CLI for repo shims and checks):

```text
/plugin marketplace add mitchell-abbott/stewardkit
/plugin install stewardkit@stewardkit --scope user
```

> **On-Demand Hand-Tailored Specialists (`[stewardkit.specialists]` & `require_specialist_skills`):** By default across all profiles (`tailor_missing = "auto"`, `storage = "cache"`), `stewardkit` works out of the box with **zero** third-party skill catalogs—resolving specialists through 4-tier precedence (**validated fresh repo-stored team skill** → **strong user-installed global skill `>= min_match_score`** → **validated fresh external per-repo cache** → **on-demand hand-tailoring** via `stewardkit skills tailor-brief` → Specialist Author → `stewardkit skills validate`). `stewardkit doctor` passes with zero user-installed skills whenever `tailor_missing != "off"`, while `require_specialist_skills = true` (default in `strict`) still strictly bans generic skill-less fallbacks and an `invalid_repo_skill` always pauses for owner review whenever delegating (`subagents`/`auto`). Opt into `storage = "repo"` (`.stewardkit/specialists`) for shared version-controlled team specialists (see [.stewardkit/specialists/](.stewardkit/specialists/) in this repository for live, validated examples; repo specialists follow the `generated_at` body-only hard rule—updating `generated_at` only on creation or Markdown body edits, never on version/frontmatter-only refreshes, with deterministic `stewardkit skills sync-metadata` syncing `stewardkit_version`, `stack_manifest_hash`, and `rules_hash` while preserving `generated_at` and Markdown bodies verbatim—enforced fail-closed by `specialist_generated_at` and `repo_specialists_fresh`), set `tailor_missing = "prompt"` to approve before binding or `"off"` for legacy warn/pause behavior, or optionally set `recommended_specialist_catalog` (default `""`) to point to any custom third-party skill catalog URL if desired. Under `orchestration_mode = "single-agent"` (including via gitignored `.stewardkit.local.toml`), specialist pauses do not apply and `doctor` skips `specialists` cleanly (`PASS`).

## AI Prompts (Install & Upgrade)

Copy and paste these version-agnostic prompts into your AI coding agent to install, onboard, run an on-demand baseline audit, or upgrade `stewardkit`:

### Install StewardKit Globally (First-Time Machine Setup)

```text
Install `stewardkit` globally on this machine and configure my AI coding harnesses:

1. Detect my OS/architecture and install the static `stewardkit` Go binary using the default zero-tap channel (macOS/Linux: `curl -fsSL https://raw.githubusercontent.com/mitchell-abbott/stewardkit/main/install.sh | sh`; Windows x64/ARM64: `irm https://raw.githubusercontent.com/mitchell-abbott/stewardkit/main/install.ps1 | iex`; or `go install github.com/mitchell-abbott/stewardkit/cmd/stewardkit@latest`, `mise use -g github:mitchell-abbott/stewardkit`, or optional `brew install mitchell-abbott/tap/stewardkit`).
2. Verify `stewardkit --version`.
3. Run `stewardkit install-global` to register the global plugin, `rules/AGENTS.md`, and all 5 bundled `steward-*` skills (`steward-init`, `steward-orchestrate`, `steward-sweep`, `steward-intent-bar`, `steward-simplify`) for all detected harnesses (never copying specialist skills into project repos).
4. Ask whether I also want zero-footprint Global Mode defaults configured via `stewardkit user-config init` (profile, timezone, `state_mode`, `exclude_paths`, `--tailor-missing`, and a personal `--min-free-disk-gb` such as `20`–`50` GB—noting the shared `5.0 GB` default is kept low for CI runners); if `hooks guard` is active, ask me to run `stewardkit user-config init` in my own terminal (whereas `stewardkit user-config set-tier` remains agent-allowed).
5. Run `stewardkit doctor` and report detected harnesses, global install status, and 4-tier specialist status (noting that zero user-installed skills passes cleanly by default via on-demand hand-tailored specialists).
```

### Onboard a Project Repository (New or Existing)

```text
Onboard this repository onto `stewardkit` using the `steward-init` skill (on a feature branch if this is an existing repo, never directly on the default branch):

1. Confirm `stewardkit --version` is installed globally and read `steward-init`.
2. Run `stewardkit init --detect --json` first for single-call read-only discovery (git context, existing rules, `README.md`, tests, `.gitignore`, installed harnesses, and recommended flags) and ask me concisely which profile (`light`, `standard`, or `strict`), delivery mode, specialist storage (`cache` default external zero-footprint vs. opt-in team `repo` at `.stewardkit/specialists`), and doc layout (solo/small single-file docs vs. multi-developer team `--team --update-gitattributes`) to use if not already clear.
3. Run `stewardkit init --update-gitignore` (adding `--team --update-gitattributes` for multi-developer teams and `--scaffold-docs` for a new repo) while preserving any existing unmanaged rules outside `<!-- stewardkit:start/end -->` byte-for-byte, and remind me I can raise `hygiene.min_free_disk_gb` (e.g., `20–50 GB`) per-repo in gitignored `.stewardkit.local.toml` (or omit `min_free_disk_gb` from `.stewardkit.toml` to inherit `~/.config/stewardkit/config.toml` while CI falls back to `5.0 GB`).
4. Pre-populate the configured `docs.intent` (tagging inferred items `(Inferred — confirm)`), `docs.how_it_works`, and `docs.tests` (if parity is enabled) paths (single file or directory under `--team`) from real code and history—no blank stubs.
5. Verify with `stewardkit config`, `stewardkit sync --check`, `stewardkit doctor`, and (if parity enabled) `stewardkit check-tests`, then surface any `(Inferred — confirm)` intent items for my review.
6. Once onboarding checks pass and inferred intent is confirmed on an existing repo, ask whether I want to run an initial **Baseline Sweep** on a separate follow-up branch (e.g., `chore/baseline-sweep`)—noting it uses more tokens and time than diff-scoped PR sweeps—or defer it for later.
```

### Run a Baseline Sweep (On-Demand Repo Audit)

```text
Run an opt-in Baseline Sweep on this repository using `steward-sweep` and `docs.intent` (on a dedicated branch such as `chore/baseline-sweep`, separate from onboarding or feature work):

1. Read `.stewardkit.toml`, `docs.intent`, and `steward-sweep`, and confirm we are on a dedicated branch off `git.default_branch`.
2. Give me a quick token/time heads-up, generate deterministic subsystem chunks via `stewardkit sweep-prep --baseline --out <scratchpad>` (excluding `bar.exempt_review_files` and `tests.ignore_globs`, flagging git `120000` symlinks, and pairing each chunk with matched specialists), and ask whether to audit all chunks or scope to specific subsystems first.
3. Run frozen read-only specialist reviews per chunk (passing each chunk's assigned file list and needed greps upfront—never asking shell-less reviewers to inspect `.git/` or run git/grep) strictly against the 7-item Bar and `docs.intent`, followed by independent triage.
4. Present the triaged Bar findings and ask which classes to fix now (with failing tests first, in focused rounds/PRs) versus log as `Open Follow-Up` items (when `docs.findings` is enabled and not on `light`) or GitHub Issues; record non-Bar polish in `<nits_dir>/<category>.md` (when `docs.nits_dir` is enabled and not on `light`).
5. For any implemented code/test fixes, verify tests, `stewardkit sync --check`, `stewardkit doctor`, and (if parity enabled) `stewardkit check-tests`, run a fresh diff-scoped re-review (`<default_branch>..HEAD`) until clean (skipping re-review only when 0 code/test lines changed), and deliver per `git.delivery_mode` (never merge before all required CI/status checks pass).
```

### Upgrade StewardKit Globally (Once per Machine)

```text
Upgrade my local `stewardkit` installation to the latest version and refresh global harness assets:

1. Detect how `stewardkit` is installed on this machine (`install.sh` / `~/.local/bin`, `install.ps1`, `go install`, `mise`, or optional Homebrew tap) and upgrade whichever install(s) exist to the latest static Go release binary.
2. Verify `stewardkit --version` reflects the new release.
3. Run `stewardkit install-global` to refresh the global plugin, `rules/AGENTS.md`, and all 5 bundled `steward-*` skills (`steward-init`, `steward-orchestrate`, `steward-sweep`, `steward-intent-bar`, `steward-simplify`) for all detected harnesses—including any newly supported harnesses now detected on this machine (without touching unrelated user skills or config).
4. If `~/.config/stewardkit/config.toml` exists on this machine, ask me to run `stewardkit user-config backfill` in my own terminal (since `user-config init`/`backfill` are owner-terminal-only when `hooks guard` is active; `user-config backfill --dry-run` and `set-tier` remain agent-allowed) to surgically backfill new `[stewardkit.git].push_policy`, `[stewardkit.bar]` audit controls, `[stewardkit.specialists]`, and profile-aware `[stewardkit.simplify]` user-config defaults and clear legacy defaults while preserving custom values, comments, and line endings.
5. Run `stewardkit doctor` and report the upgraded version, refreshed harnesses, any user-config backfill changes, and any warnings.
```

### Upgrade & Sync a Project Repository

```text
Sync this repository to the latest installed `stewardkit` version on a feature branch (never directly on the default branch), following `steward-orchestrate` and `steward-sweep`:

1. Check `stewardkit --version` and run `stewardkit config` (inspect `warnings`—including any legacy default `harnesses` hint—and `--json` `sync_drift`).
2. Run `stewardkit sync --backfill-harnesses --backfill-config` to safely migrate any previous default `harnesses` list in `.stewardkit.toml` to `harnesses = "all"` (leaving intentional custom subsets untouched), surgically backfill missing `[stewardkit.bar]` audit controls, `[stewardkit.specialists]`, and profile-aware `[stewardkit.simplify]` defaults and clear the legacy default `recommended_specialist_catalog` (preserving custom URLs, comments, and `CRLF`), and create/update all managed `<!-- stewardkit:start/end -->` harness instruction shims (including newly supported harnesses) while preserving unmanaged project rules outside the markers byte-for-byte. (When upgrading repo-stored specialists under `storage = "repo"`, run `stewardkit skills sync-metadata`; when upgrading a machine's user-level `~/.config/stewardkit/config.toml`, run `stewardkit user-config backfill` from your own terminal if `hooks guard` is active.)
3. Review `.stewardkit.toml` against any new defaults or schema warnings without overwriting intentional project overrides.
4. If `.pre-commit-config.yaml` or CI workflows exist, update any `stewardkit` hook `rev` to the installed version (and keep `--allow-missing-specialists` on headless CI `stewardkit doctor` steps if using `tailor_missing = "off"` with `require_specialist_skills = true`).
5. Verify `stewardkit sync --check`, `stewardkit doctor`, and (when `bar.require_tests_doc_parity = true`) `stewardkit check-tests`, then run the branch sweep and deliver per `git.delivery_mode` (never merge before all required CI/status checks pass).
```

## How Day-to-Day Work Feels

### The 5 Bundled Skills

| Skill | What It Does | Example Prompt |
| --- | --- | --- |
| **`steward-init`** | Onboards a new repo (short interview + starter docs) or an existing repo (reads code/history, backfills `docs/intent.md` with `(Inferred — confirm)` tags, preserves existing rules). | *"Run `steward-init` on this repo with the `standard` profile."* |
| **`steward-orchestrate`** | Plans branch-first work, adapts to subagents or phased single-agent hats, checks cross-file coherence, and enforces disk/secret/anti-loop hygiene. | *"Use `steward-orchestrate` to implement webhook retries on a feature branch."* |
| **`steward-sweep`** | Runs pre-sweep gates & frozen diff handoffs (`stewardkit sweep-prep`), diff-scoped read-only review (with parallel security, performance, and automatic diff-scoped simplification passes whenever enabled by `bar.security_audit`, `bar.performance_audit`, or `simplify.auto_sweep` and triggered), independent triage, all-inclusive class fixes, fresh re-reviews, pre-release all-0s security audit gates, PR/merge delivery, and temp cleanup. | *"Run `steward-sweep` on this branch before opening the PR."* |
| **`steward-intent-bar`** | Enforces `docs.intent` authority, the 7-item Quality Bar, categorized out-of-bar nits, optional `real_cases_only`, and test/doc parity standards. | *"Triage these review findings against `steward-intent-bar`."* |
| **`steward-simplify`** | Runs lossless code simplification and deduplication sweeps (`stewardkit sweep-prep --simplify [repeatable --scope <path> | --baseline]`, complementing automatic diff-scoped simplification under `simplify.auto_sweep`), routing `refactoring` specialists under strict zero-behavior-change, anti-over-abstraction, and owner plan check-in guardrails before a mandatory frozen `steward-sweep`. | *"Use `steward-simplify` to deduplicate and simplify this branch diff."* |

### 4-Step Branch Lifecycle

1. **Branch & plan (`steward-orchestrate`):** Create a feature branch off `git.default_branch` via plain `git switch --no-track -c <branch> <default_branch>` and check cross-file coherence before editing.
2. **Implement & test:** Delegate to user-level specialists (or switch hats cleanly in single-agent mode) with unit tests covering the full behavior class.
3. **Frozen sweep (`steward-sweep`):** Checkpoint-commit via plain `git commit -m "<msg>"` (protected natively by `pre-commit`/`commit-msg` Git hooks and honoring `git.push_policy` — default `"on-delivery"` commits locally during sweeps and pushes once at Step 6 delivery; `"every-commit"` pushes each checkpoint/fix commit), generate the frozen diff handoff with `stewardkit sweep-prep`, freeze the working tree, run diff-scoped read-only review (plus parallel read-only **Security Audit**, **Performance Audit**, and automatic diff-scoped **Simplification** passes whenever enabled via `bar.security_audit` / `bar.performance_audit` / `simplify.auto_sweep` and triggered by surface detection, `perf_prescreen` escalation, or diff simplification candidates, reporting `X Critical | X High | X Medium | X Low` for security/performance and logging micro-optimization polish to `docs/nits/performance.md`) and independent triage against The Bar, fix all kept findings in one round (running **Pre-Commit Fix-Verification Triage** on Round 2+ fixes via `stewardkit sweep-prep --pre-commit` across sibling callers/detectors and prior rounds' fixed findings in `docs.findings` to ensure nothing resurfaced before re-sweeping), and re-review/re-audit with fresh specialists until clean (`0` kept findings) with zero un-swept post-sweep pushes. Performance Auditing covers per-PR sweeps and on-demand Baseline Sweeps, while Security Auditing also remains the mandatory single-PR pre-release gate requiring a fresh full-release-scope (`<stable_branch>..HEAD`) independent audit returning all 0s (`0 Critical | 0 High | 0 Medium | 0 Low`) after the last fix—converged on at most one single hardening PR before merging (no multi-PR audit-fix loops)—before cutting any release.
4. **Deliver & clean up:** Stamp branch completion via `stewardkit findings complete --summary "<summary>"` (which clears non-dropped active branch rows by default while preserving `Dropped` rows verbatim; pass `--keep-active` to opt out), verify `stewardkit check-bar` and `stewardkit sweep-verify`, push via plain `git push` (protected natively by `stewardkit hooks run pre-push` enforcing `no_force_push`, `default_branch_push`, `sweep_receipt`, `check_bar`, `tests_parity`, and `findings_hygiene`), open/merge via plain `gh pr create --body-file <scratchpad>` / `gh pr checks` in `pull-request` mode (or plain `git switch`/`git merge`/`git push` in `direct-merge` mode per `git.delivery_mode`/`git.merge_strategy`), and manually remove any ephemeral temp scratchpads without following symlinks.

### Baseline Sweeps (On-Demand Repo Audits)

Day-to-day `steward-sweep` runs are strictly diff-scoped (`<default_branch>..HEAD` + affected callers/docs) so routine PRs stay fast and cheap. Whenever you want to audit code untouched by recent PRs, you can run an opt-in **Baseline Sweep** at any time on explicit owner request—suggested right after onboarding an existing repository via `steward-init`, and equally useful before a major release, after large refactors, on a periodic health-check cadence, or scoped to a specific subsystem—always on a dedicated branch (e.g., `chore/baseline-sweep`) to surface bugs, safety bypasses, wrong docs, or doc-reading tests in untouched files.

Baseline sweeps use `stewardkit sweep-prep --baseline [--max-bytes <N>] --out <handoff_file>` to deterministically partition tracked non-exempt files by subsystem (excluding `bar.exempt_review_files` and `tests.ignore_globs`, flagging git `120000` symlinks plus security and performance surfaces when enabled, and pairing each chunk with matched specialist bindings), apply the same 7-item Bar, `docs.intent` authority, and independent triage, and let you choose which Bar classes to fix immediately (with failing-first tests, fresh diff-scoped re-review, and guarded delivery) versus defer as `Open Follow-Up` items (when `docs.findings` is enabled and not on `light`) or GitHub Issues while logging non-Bar polish in `<nits_dir>/<category>.md` (when `docs.nits_dir` is enabled and not on `light`). Routine feature branches always remain fast and diff-scoped.

### Deduplication & Lossless Code Simplification (Two-Tier Design)

StewardKit pairs lightweight routine duplication awareness with automatic diff-scoped simplification and on-demand scoped/baseline refactoring sweeps across all **27 canonical languages** and **9 companion format families**:

- **Tier 1 — Advisory `dedup_prescreen` (`[stewardkit.simplify]`):** Runs automatically inside `stewardkit check-bar` and `stewardkit sweep-prep` (enabled by default in `standard`/`strict`, disabled by default in `light`, skippable via `--no-prescreens`, and skipped in native `pre-commit`/`pre-push` Git hooks). Detects Type-1 exact and Type-2 token-normalized clones across diff-vs-diff, same-file, and diff-vs-repo scopes with separate production (`min_lines = 8`) and test (`test_min_lines = 15`) thresholds (`min_tokens = 50`, `ignore_globs = []`) and unconditional secret redaction. Strictly advisory (`WARN`-only—never blocks sweeps or delivery and never escalates `performance_audit_required`).
- **Tier 2 — Automatic Diff-Scoped Simplification (`simplify.auto_sweep`) & On-Demand `steward-simplify` / `stewardkit sweep-prep --simplify`:** Controlled by `[stewardkit.simplify].auto_sweep` (`false` in `light`, `true` in `standard`/`strict`; locked out of `.stewardkit.local.toml`, Global-only in user config, and surgically backfilled via `stewardkit sync --backfill-config` and `stewardkit user-config backfill`). During standard diff-scoped `stewardkit sweep-prep`, when `auto_sweep = true` and candidates are detected across the 4 deterministic detectors (ranked clone clusters, structural complexity hotspots, zero-caller private helper candidates with `verify_before_deleting: true`, and trivial redundancy patterns) or `dedup_prescreen`, `sweep-prep` automatically sets `simplify_enabled = true` and `simplify_required = true`, populates redacted `simplify_triggers` and `simplify_report`, embeds `## Simplification Trigger`, `## Simplification & Deduplication Candidates`, and `## Lossless Simplification Guardrails`, and binds the 4-tier `refactoring` specialist (backed by the embedded `refactoring` blueprint and validated repo showcase at `.stewardkit/specialists/refactoring/SKILL.md`). Pass explicit `stewardkit sweep-prep --simplify` (branch diff, overriding `auto_sweep = false`), `--simplify --scope <path>` (repeatable, e.g. `--scope pkg/a --scope pkg/b`; explicit repo-relative files/directories), or `--simplify --baseline` (whole-repo) with `steward-simplify` for targeted or repo-wide refactoring—enforcing mandatory Owner Plan Check-In before broad `--scope`/`--baseline` edits, strict zero-behavior-change and Rule-of-Three anti-over-abstraction invariants, and a mandatory fresh frozen `steward-sweep` before delivery.

### The Bar vs. Categorized Nits

| What **IS** a Finding (The Bar — 7 Items) | What Is **NOT** a Finding (Categorized Nits) |
| --- | --- |
| 1. **Bug** (wrong logic, state, output, or corrupted data) | Wording polish or doc phrasing tweaks |
| 2. **Bad alert** (wrong, misleading, noisy, or high-volume) | Formatting or stylistic preferences |
| 3. **Bypassed safety/security rule** (auth, isolation, halts, caps) | Speculative coverage edges |
| 4. **Incorrect docs** (contradicting code, CLI flags, or `docs.intent`) | Optional internal refactors |
| 5. **Doc-reading test** (test reading repo Markdown instead of app behavior) | Minor DX / ergonomics polish |
| 6. **Tests-doc parity gap** *(when `bar.require_tests_doc_parity = true`)* | *(Logged by category in `<nits_dir>/<category>.md`—never one giant `nits.md`—sweep-exempt and cleaned up only on the owner's schedule.)* |
| 7. **Avoidable manual owner step** (command/edit an agent can automate) | |

## Workflow Profiles

Choose a preset with `stewardkit init --profile <light|standard|strict>` (default: `standard`):

- **`light`** — Fast solo repos: direct merges, minimal starter docs (`intent` + `how-it-works` only), streamlined single-pass review without `docs/findings.md` or `docs/nits/` ceremony.
- **`standard` (default)** — Balanced teams: PR delivery, full frozen sweep, categorized nits, `no_test_figures_in_docs`, and opt-in test parity disabled by default.
- **`strict`** — High-rigor / regulated repos: requires subagent delegation and validated specialist bindings (`require_specialist_skills = true`, satisfied out of the box by on-demand hand-tailored specialists or installed/repo-stored skills), PR delivery (override with `--delivery-mode direct-merge` for solo owners), and 1:1 `docs.tests` parity enforced in `doctor`.

| Setting | `light` | `standard` (default) | `strict` |
| --- | --- | --- | --- |
| `orchestration_mode` | `"auto"` | `"auto"` | `"subagents"` |
| `require_specialist_skills` | `false` | `false` | `true` |
| `git.delivery_mode` | `"direct-merge"` | `"pull-request"` | `"pull-request"` |
| `bar.require_tests_doc_parity` | `false` | `false` | `true` |
| `bar.no_test_figures_in_docs` | `false` | `true` | `true` |
| `bar.real_cases_only` | `false` | `false` | `false` |
| `bar.verifier_audit_mode` | `"off"` | `"auto"` | `"auto"` |
| `bar.release_audit_mode` | `"off"` | `"auto"` | `"auto"` |
| `hygiene.max_followups_before_checkin` | `0` | `2` | `2` |
| `hygiene.allow_overnight_loops` | `false` | `false` | `false` |
| `hygiene.allow_agent_allow_once` | `true` | `false` | `false` |
| `specialists.architect_handoff` | `"off"` | `"auto"` | `"auto"` |
| `simplify.auto_sweep` | `false` | `true` | `true` |
| `simplify.dedup_prescreen` | `false` | `true` | `true` |
| **Relative usage & latency** | Lowest (single-pass) | Moderate (frozen sweep) | Highest (subagents + strict parity) |

- **Effortless profile switching:** By default, `stewardkit init` writes minimal TOML (`config.DumpConfig(cfg, false)`): it always emits `bar.{security,performance,verifier,release}_audit_{mode,paths}`, `specialists.architect_handoff`, and `[stewardkit.simplify]` with the profile's `verifier_audit_mode`, `release_audit_mode`, `architect_handoff`, `auto_sweep`, and `dedup_prescreen` defaults (omitting any of those five manually still inherits from `profile`), while omitting the 8 core profile-matching keys plus default `git.push_policy` (`"on-delivery"`), `bar.security_audit` (`true`), `bar.performance_audit` (`true`), empty `bar.blocked_new_globs` / `bar.ratchet_no_growth_globs`, `specialists.model_routing` (`"recommended"`), and `specialists.coordinator_model_routing` (`"advisory"`). `--full` materializes all 8 omitted core profile keys plus `git.push_policy`, `bar.security_audit`, `bar.performance_audit`, `bar.blocked_new_globs`, `bar.ratchet_no_growth_globs`, `specialists.model_routing`, and `specialists.coordinator_model_routing` (personal/local `specialists.tier_map` is never emitted in `.stewardkit.toml`). Editing `profile = "strict"` later switches every omitted key automatically; explicitly written keys stay pinned.
- **When to run `stewardkit sync`:** Only when changing `harnesses`, `antigravity_file`, `junie_legacy_guidelines`, `copilot_apply_to`, or after upgrading `stewardkit`. Changing `profile`, `git.*`, `hygiene.*`, `bar.*`, `docs.*`, `tests.*`, `specialists.*`, or `simplify.*` requires **no** `sync` because managed blocks reference `.stewardkit.toml` keys generically. In Project Mode, `stewardkit config` runs a non-blocking read-only drift check (reporting `sync_drift` in `--json` and a `stewardkit sync` reminder in `warnings`, always exiting `0`, skipped in Global/Excluded modes), and `steward-orchestrate` / `steward-sweep` verify `stewardkit sync --check` during pre-flight.

### Usage & Runtime Trade-offs

StewardKit's `standard` and `strict` profiles intentionally spend **more tokens and wall-clock time** than unstructured single-pass prompting. Each delegated subagent opens a fresh context window, and `steward-sweep` runs frozen diff-scoped reviews, independent triage, and fresh re-review rounds until `0 kept findings`—typically ~2–5× the usage and latency of a one-shot edit on non-trivial PRs, in exchange for catching real edge-case bugs before merge.

**How to dial usage & speed down:**

- Use `profile = "light"` for prototypes, scripts, or tight token budgets (single-pass review, skipping `docs/findings.md`, `docs/nits/`, and `docs/tests.md` parity).
- Set `orchestration_mode = "single-agent"`—even just personally in gitignored `.stewardkit.local.toml` or `~/.config/stewardkit/config.toml`—to keep work in one context window via phased hat-switching instead of spawning subagents.
- Reserve `strict` for production-critical or shared repositories where thorough multi-round verification outweighs turnaround time.
- Keep on-demand **Baseline Sweeps** strictly opt-in: auditing a whole repository or subsystem consumes significantly more tokens and wall-clock time than diff-scoped PR sweeps, so scope them by subsystem on medium/large repos and defer lower-priority Bar items to follow-ups or GitHub Issues.

## Configuration Overview (3 Files, 4 Layers)

| File | Scope | Committed? | Purpose |
| --- | --- | --- | --- |
| **`.stewardkit.toml`** | Team / CI | **Yes** | Shared policy (`profile`, harnesses, `git`, `bar`, `hygiene`, `docs`, `tests`, `specialists`, `simplify`). |
| **`.stewardkit.local.toml`** | Per-repo personal | **No** (gitignored) | 12 personal/machine overrides only (`orchestration_mode`, `recommended_specialist_catalog`, `git.push_policy`, `docs.{timezone,clock_format}`, `hygiene.{min_free_disk_gb,disk_check_path,allow_overnight_loops,allow_agent_allow_once}`, `specialists.{model_routing,coordinator_model_routing,tier_map}`). |
| **`~/.config/stewardkit/config.toml`** | Per-machine user | **No** (user home) | Personal Project Mode fallbacks (same 12 keys, incl. multi-vendor `tier_map` via `stewardkit user-config set-tier` & `hygiene.allow_agent_allow_once`) + full Global Mode defaults (41 user-level keys) & `[stewardkit.projectless]`. |

**4-Layer Precedence:** `1. Profile defaults` → `2. User config` → `3. Shared .stewardkit.toml` → `4. Local .stewardkit.local.toml` *(inspect effective values and provenance anytime with `stewardkit config [--json]`)*.

```toml
# .stewardkit.toml (minimal — profile-matching keys omitted so switching `profile` updates them)
[stewardkit]
schema_version = 1
profile = "standard"
harnesses = "all"        # Or an explicit list, e.g. ["claude", "codex"]

[stewardkit.git]
default_branch = "main"
merge_strategy = "no-ff"
# push_policy = "on-delivery"  # Default: commit locally during sweeps, push at delivery ("every-commit" pushes each commit)

[stewardkit.docs]
timezone = "local"       # Detects TZ / /etc/localtime, falls back to UTC
nits_dir = "docs/nits"   # Set "" to disable categorized nits
```

```toml
# .stewardkit.local.toml (gitignored personal override — 12 allowlisted keys only)
[stewardkit]
orchestration_mode = "single-agent"

[stewardkit.git]
push_policy = "on-delivery"       # "on-delivery" (default) or "every-commit" (other git.* keys stay locked)

[stewardkit.docs]
timezone = "America/Chicago"

[stewardkit.hygiene]
min_free_disk_gb = 50.0           # Personal machine floor (keeps shared 5.0 GB CI-safe)

[stewardkit.specialists]
model_routing = "recommended"     # "recommended" (default) or "inherit"
coordinator_model_routing = "advisory"  # "advisory" (default), "auto", or "off"
```

```toml
# ~/.config/stewardkit/config.toml (user-level defaults — `stewardkit user-config init` & `user-config set-tier`)
[stewardkit]
schema_version = 1
profile = "standard"

[stewardkit.projectless]
state_mode = "chat"               # "chat" or "external"
exclude_paths = ["~/scratch"]     # Silence Global Mode in throwaway folders
```

> **Tip — Disk Guard Threshold (`hygiene.min_free_disk_gb`):** The committed shared default stays at **`5.0 GB`** so hosted CI runners (such as GitHub Actions, which often have only ~14–25 GB free) never fail `stewardkit doctor`. Because `stewardkit init` writes `min_free_disk_gb = 5.0` explicitly into `.stewardkit.toml` (Layer 3), set a higher personal floor (e.g., `20–50 GB`) per-repo in gitignored `.stewardkit.local.toml` (`min_free_disk_gb = 50.0`, Layer 4)—**or** omit `min_free_disk_gb` from `.stewardkit.toml` so CI falls back to `5.0 GB` while your workstation inherits `stewardkit user-config init --min-free-disk-gb 50` (Layer 2, which also applies automatically in Global Mode).

> **See [`docs/configuration.md`](https://github.com/mitchell-abbott/stewardkit/blob/main/docs/configuration.md)** for all 62 shared keys (64 `ConfigDict` JSON fields including personal/local-only `specialists.tier_map` and `hygiene.allow_agent_allow_once`; 66 total schema keys including `projectless.*`), all 41 user-level keys, all 12 local allowlisted keys, validation rules, opt-in/opt-out gates (`git.push_policy`, `hygiene.allow_agent_allow_once`, `specialists.*` incl. `architect_handoff`, `simplify.*`, `real_cases_only`, `security_audit*`, `performance_audit*`, `verifier_audit_*`, `release_audit_*`, `blocked_new_globs`, `ratchet_no_growth_globs`, `nits_dir`, directory docs), all 38 canonical blueprints & 7 `/swarm` presets, the 19-harness lifecycle hook matrix, and the complete CLI & `doctor` reference.

## Three Operating Modes

| Mode | Trigger | Repo Files Written | Typical Use Case |
| --- | --- | --- | --- |
| **Project Mode** (`project`) | `.stewardkit.toml` exists (always wins, even inside `exclude_paths`) | `.stewardkit.toml` + managed harness shims | Your own or team-adopted repositories. |
| **Automatic Global Mode** (`global`) | No `.stewardkit.toml` and path not excluded | **Zero** | Company, client, or open-source repos where you cannot commit kit files. |
| **Excluded Mode** (`excluded`) | No `.stewardkit.toml` and path matches `projectless.exclude_paths` | **Zero** | Throwaway scratch folders where you want workflow automation silent. |

Set up Global Mode once per machine with zero repo footprint:

```bash
stewardkit user-config init --profile standard --timezone local --state-mode chat --exclude-path ~/scratch
```

In Global Mode, agents respect the repository's existing rules first, infer the default branch from git (`origin/HEAD` → `main`/`master`), skip git steps in non-git folders, keep `bar.protected_files` and `bar.exempt_review_files` empty so third-party files are never hidden from sweeps or pre-screens, keep findings/nits in chat (or an external `$XDG_STATE_HOME` / `%LOCALAPPDATA%` directory when `state_mode = "external"`), and run `stewardkit check-bar` or `stewardkit check-tests --doc-readers-only` across all 27 supported languages without needing `docs/tests.md`. At runtime, `stewardkit hooks guard` and `stewardkit hooks compact-reminder` act as a **silent pass-through** (`{}`) in non-git directories without `.stewardkit.toml` (zero workflow noise or subagent blocking during non-coding sessions), while in git repositories without `.stewardkit.toml` safety hard bans (`git push --force`, `--no-verify`, `git.blocked_staged_globs`, active `sweep-prep --freeze`) and `compact-reminder` stay active and physical `unbound_subagent_spawn` enforcement activates strictly when `require_specialist_skills = true` (falling back to profile defaults: `strict = true`, `standard = false`, `light = false`) in `~/.config/stewardkit/config.toml` (`projectless.exclude_paths` remains a complete silent no-op).

## Supported Harnesses

### First-Class Harnesses

| Harness ID | Global Plugin / Skills Path | Optional Global Rules (`--with-global-rules`) | Repo Shim File(s) |
| --- | --- | --- | --- |
| `antigravity` | `~/.gemini/config/plugins/stewardkit` | — | `AGENTS.md` (or `GEMINI.md`; `24 KB` cap) |
| `claude` | `~/.claude/skills/<skill>` | `~/.claude/CLAUDE.md` | `CLAUDE.md` |
| `codex` | `~/.agents/skills/<skill>` *(+ `~/.codex/skills/<skill>` if `~/.codex` exists)* | `~/.codex/AGENTS.md` | `AGENTS.md` |
| `copilot` | `~/.copilot/skills/<skill>` | — | `.github/copilot-instructions.md` & `.github/instructions/stewardkit.instructions.md` |
| `junie` | `~/.junie/skills/<skill>` | `~/.junie/AGENTS.md` | `AGENTS.md` *(+ `.junie/guidelines.md` if enabled)* |
| `opencode` | `~/.config/opencode/skills/<skill>` *(`$XDG_CONFIG_HOME` / `%APPDATA%\opencode`)* | `~/.config/opencode/AGENTS.md` *(XDG / `%APPDATA%`)* | `AGENTS.md` |
| `pi` | `~/.pi/agent/skills/<skill>` | `~/.pi/agent/AGENTS.md` | `AGENTS.md` |
| `qwen` | `~/.qwen/skills/<skill>` | `~/.qwen/QWEN.md` | `AGENTS.md` |
| `deepseek` | `~/.dsh/skills/<skill>` | `~/.dsh/AGENTS.md` | `AGENTS.md` |
| `goose` | `~/.config/goose/skills/<skill>` *(`$XDG_CONFIG_HOME` / `%APPDATA%\Block\goose\config`)* | `~/.config/goose/AGENTS.md` *(XDG / `%APPDATA%`)* | `AGENTS.md` |
| `hermes` | `~/.hermes/skills/<skill>` *(`$HERMES_HOME`)* | `~/.hermes/SOUL.md` *(`$HERMES_HOME`)* | `AGENTS.md` |
| `cursor` | `~/.cursor/skills/<skill>` | — | `AGENTS.md` |
| `windsurf` | `~/.codeium/windsurf/skills/<skill>` *(+ `~/.windsurf/skills/<skill>` if `~/.windsurf` exists)* | `~/.codeium/windsurf/memories/global_rules.md` | `AGENTS.md` |
| `gemini` | `~/.gemini/skills/<skill>` | `~/.gemini/GEMINI.md` | `GEMINI.md` |
| `cline` | `~/.cline/skills/<skill>` | — | `AGENTS.md` |
| `roo` | `~/.roo/skills/<skill>` | `~/.roo/rules/stewardkit.md` | `AGENTS.md` |
| `amp` | `~/.config/amp/skills/<skill>` *(`$XDG_CONFIG_HOME` / `%APPDATA%\amp`)* | `~/.config/amp/AGENTS.md` *(XDG / `%APPDATA%`)* | `AGENTS.md` |
| `kiro` | `~/.kiro/skills/<skill>` | `~/.kiro/steering/stewardkit.md` | `AGENTS.md` |
| `factory` | `~/.factory/skills/<skill>` | `~/.factory/AGENTS.md` | `AGENTS.md` |

- **Disambiguating `~/.gemini` & `GEMINI.md` deduplication:** Auto-detection distinguishes `antigravity` (`~/.gemini/config` or `~/.gemini/antigravity`) from `gemini` (`~/.gemini/skills`, `~/.gemini/extensions`, `~/.gemini/settings.json`, or `~/.gemini/GEMINI.md`) so a bare `~/.gemini` directory triggers neither. When `antigravity_file = "GEMINI.md"`, `antigravity` and `gemini` share a single deduplicated `GEMINI.md` under Antigravity's `24,000`-byte cap.

- **t3code** ([t3.codes](https://t3.codes)): Works automatically through its configured underlying provider (`Codex`, `Claude Code`, `OpenCode`, `Pi`, `Antigravity`).
- **Odysseus** ([github.com/odysseus-dev/odysseus](https://github.com/odysseus-dev/odysseus)): All 5 `skills/*/SKILL.md` files use Odysseus's 4 standard headings (`When to use`, `Procedure`, `Pitfalls`, `Verification`) for direct import; copy `rules/AGENTS.md` as the system prompt.

## Common Recipes

- **New repository:** `stewardkit init --profile standard --scaffold-docs --update-gitignore`, then ask your agent to run `steward-init` and verify with `stewardkit doctor`.
- **Existing repository:** Branch first, run `stewardkit init --detect [--json]` for purely read-only discovery of git context, existing rule files, `.gitignore`, installed harnesses/specialists, universal 27-language test roots, 9 companion UI/game/mobile/desktop/notebook/bundler/container format families (`detected_companion_formats`), and recommended flags, then run `stewardkit init` with the confirmed flags (e.g., `--update-gitignore`; existing rules outside markers stay byte-identical; pass `--antigravity-file GEMINI.md` if you already use `GEMINI.md`) and run `steward-init` to backfill `docs/intent.md` with `(Inferred — confirm)` tags.
- **Company / OSS repo (zero repo files):** Run `stewardkit user-config init` once; inspect mode with `stewardkit config` and scan tests across all 27 supported languages with `stewardkit check-bar` or `stewardkit check-tests --doc-readers-only`.
- **Co-located tests & universal 27-language + 9-companion-format parity:** For co-located test suites (e.g., `src/**/*.test.ts`, `*_test.go`, inline `#[cfg(test)]` Rust modules, `.zig` files), set `tests.roots = ["."]` (build/vendor/VCS dirs like `node_modules`, `target`, `vendor`, `.zig-cache`, `zig-out`, `_build`, `.dart_tool`, `.gradle`, `.terraform`, `bin`, `obj`, and `dist` are skipped automatically). Every language-aware subsystem (`check-tests` / single-source-of-truth `testparsers.MatchesTestPath`, `init --detect`, `perfspecs`, `prescreens`, `simplify`, `skills`, `sweep-prep`, and `check-bar`) maintains 100% parity across all **27 canonical languages** (**Python, JS/TS/TSX, Go, Rust, Java, Kotlin, C#, Swift, PHP, Zig, C/C++, Dart, Gleam, Elixir, Scala, Ruby, Lua, Perl, Bats, PowerShell, R, VB.NET, SQL, COBOL, Terraform/OpenTofu, OPA/Rego, and Helm**) and all **9 companion format families** via explicit capability registries locked in CI by `TestUniversalLanguageParityContract`. For languages outside the 27-language registry (such as Haskell `*Test.hs`/`*Spec.hs`, Clojure `*_test.clj`/`*_test.cljs`/`*_test.cljc`, F# `*Test.fs`/`*Tests.fs`, Erlang `*_SUITE.erl`/`*_tests.erl`, Julia `runtests.jl`/`*_test.jl`, Groovy/Spock `*Test.groovy`/`*Spec.groovy`, or Solidity/Foundry `*.t.sol`), keep `bar.require_tests_doc_parity = false` (otherwise `check-tests` and `doctor` emit an advisory `unsupported_lang` warning).
- **Multi-developer teams (avoiding doc merge conflicts):** Run `stewardkit init --team --update-gitignore --update-gitattributes --scaffold-docs` to switch workflow docs to directory layout (`docs/decisions`, `docs/architecture`, `docs/tests`—where `check-tests` scans all contained `.md` files recursively, skipping `README.md` and symlinks), set `docs.findings = ""` (PR-based review tracking) and `git.delivery_mode = "pull-request"`, and add `<nits_dir>/*.md merge=union` to `.gitattributes` so concurrent nit appends auto-merge cleanly. Teams wanting committed sweep logs without conflicts can add `--docs-findings docs/findings` to keep one `<branch-slug>.md` per active branch and delete/archive it after merge.
- **Staging guard allowlists (`git.blocked_staged_globs`):** Supports gitignore-style `!` negation entries evaluated in order (last match wins, matching both repo-relative path and basename). By default, `"!.env.example"` follows `".env.*"` so `.env.example` templates remain committable while `.env`, `.env.local`, `.env.production`, and other secret variants stay blocked.
- **Categorized nits logging, listing, & maintenance (`stewardkit nits`):** Run `stewardkit nits add --category <cat> --location <loc> --note "<note>"` to append GFM-escaped, timestamped nits to `<nits_dir>/<category>.md` (auto-creating headers, passing `--no-new-nits` during nit-clearing sweeps, and routing cleanly to `chat` or `external` in Global Mode with zero repo writes), `stewardkit nits resolve <id>` to mark entries `Resolved` or `Closed` atomically, `stewardkit nits lint [--strict]` to verify table integrity, `stewardkit nits list [--status all|open|resolved] [--category <cat>] [--include-archive]` to deterministically inspect active and archived nit counts by category, and `stewardkit nits archive [--home <dir>]` to move resolved/closed nits into `<nits_dir>/archive/<category>.md` (`stewardkit doctor` emits a non-blocking `nits_hygiene` reminder once resolved/closed nits accumulate; all subcommands honor `excluded` and zero-footprint Global `chat`/`external` modes).
- **Deterministic findings ledger (`stewardkit findings`):** Run `stewardkit findings list [--status all|open|closed|dropped|followup]` (reporting open/closed/dropped/follow-up counts, `followup_checkin_required` against `hygiene.max_followups_before_checkin`, and missing-reason `Dropped` alerts), `findings record`, `findings drop --id <id> --reason "<reason>"`, `findings complete --summary "<summary>" [--merge-commit <sha>] [--keep-active]` (which clears non-dropped active branch rows `Fixed`/`Closed`/`Open Follow-Up` by default while preserving `Dropped` rows verbatim; pass `--keep-active` to opt out—combining `--clear-active` and `--keep-active` fails closed), and `findings archive [--keep-recent <n> | --delete]` to maintain single-file (`docs/findings.md`), per-branch directory (`docs/findings/<branch-slug>.md`), or zero-footprint Global Mode (`chat`/`external`) sweep logs with configured timestamps, GFM pipe/backtick escaping, atomic writes, and guaranteed preservation of `Dropped` rows. In single-file ledgers, `findings_hygiene` in `check-bar` and `doctor` fails closed if a branch stamped `Completed` retains uncleared non-dropped active rows, and `stewardkit hooks run pre-push` enforces completed, zero-open, cleared-active findings hygiene under `git.push_policy = "on-delivery"` for non-exempt branches.
- **Test-parity stub generation & atomic splicing (`stewardkit check-tests --scaffold [--write]`):** Run `stewardkit check-tests --scaffold` (optional `--json`) to emit copy-paste-ready `### <file>` Markdown stubs for missing tests in exact source-file order with zero concrete test figures, or pass `--scaffold --write [--prune-extra] [--dry-run]` in Project Mode to splice missing stubs atomically under sorted headings (and optionally prune deleted-test entries) without altering existing descriptions—then refine each placeholder qualitatively and verify 1:1 parity with `stewardkit check-tests`.
- **Pre-sweep gates, external sweep receipts & freeze lockfiles, pre-commit triage, simplification sweeps, baseline chunking, & frozen review bundles (`stewardkit sweep-prep`, `stewardkit sweep-stamp`, & `stewardkit sweep-verify`):** Run `stewardkit sweep-prep --out <scratchpad>` (supporting `--base <ref>`, `--freeze` / `--unfreeze` to acquire/release the external zero-footprint freeze lockfile while reviews run, `--prev-sha <sha>` for Round 2+ incremental fix diffs, `--pre-commit` for Round 2+ pre-commit fix-verification triage bundling secret-redacted uncommitted tracked/staged/untracked diffs + `## Prior Findings Regression Checklist` + `triage`-first specialist routing, `--simplify [repeatable --scope <path> | --baseline]` for Tier 2 deterministic lossless simplification & deduplication analysis across 4 detectors with `refactoring` + conditional `triage` 4-tier specialist routing, `--arch-spec <path>` / `--no-arch-spec` to override or suppress automatic `## Architect Spec Contract` attachment, `--baseline [--max-bytes <N>]` for deterministic whole-repo subsystem chunking excluding `bar.exempt_review_files` and `tests.ignore_globs` while flagging git `120000` symlinks plus security and performance surfaces and pairing each chunk with matched specialists, `--allow-protected`, `--allow-dirty`, `--ack-non-convergence`, `--force-security-audit`, `--force-performance-audit`, `--force-verifier-audit`, `--force-release-audit` [note `--force-verifier-audit`/`--force-release-audit` conflict with `--baseline`], `--harness <id>`, repeatable `--grep <pattern>`, `--no-auto-refs`, `--no-skills`, `--no-prescreens`, strictly opt-in `--run-tests` with `--test-cmd` / `[stewardkit.tests].command` and `--test-timeout`, `--skip-checks`, and `--json`) as the single-call pre-sweep gate: verifies `disk_space`, `repo_sync`, `tests_parity`, `git_hygiene`, folded `check-bar` `protected_files`, `blocked_new_globs`, `ratchet_no_growth_globs`, `no_test_figures_in_docs` (skipping cleanly with `PASS` when `docs.tests` is absent and `bar.require_tests_doc_parity = false`), `specialist_generated_at`, `repo_specialists_fresh` (fail-closed Gate A–E + `stale_version`/`stale_fingerprint` validation across `<repo_dir>/*/SKILL.md`, ignoring 30-day `stale_ttl`, never bypassed by `--allow-protected`), and `intent_propagation` (same-turn propagation check for `docs.intent` -> `README.md` / `docs.how_it_works`), `working_tree`, `branch_target`, and diff-scoped static pre-screens (`secret_scan`, `python_compat`, advisory `perf_prescreen` covering pure-Go Python scope/call analysis for hot-loop/async-blocking checks plus extension-scoped rules across all 27 languages and 9 companion formats, and advisory `dedup_prescreen` running pure-Go Type-1 exact and Type-2 token-normalized diff-vs-diff and diff-vs-repo duplication detection across separate prod `min_lines = 8` and test `test_min_lines = 15` partitions with `min_tokens = 50`, honoring `[stewardkit.simplify].dedup_prescreen` and `--no-prescreens`, `WARN`-only and never escalating `performance_audit_required`); redacts any matched secrets from rendered handoff bundles while embedding `## Static Pre-Screens`; auto-detects `security_audit_required`, `performance_audit_required` (across all 27 languages + 9 companion formats and `perf_prescreen` advisory `WARN` escalation, rendering **Audit Focus Areas** checklists across the **8 Performance Audit Domains** and exposing `performance_domains` in diff & `--baseline` `--json`), `verifier_audit_required` (CLI/UI/E2E surfaces or `bar.verifier_audit_paths`), `release_audit_required` (release/packaging surfaces or `bar.release_audit_paths`), and automatic diff-scoped simplification (`simplify_enabled`, `simplify_required`, `simplify_triggers`, `## Simplification Trigger` + candidates + guardrails, and 4-tier `refactoring` specialist binding when `[stewardkit.simplify].auto_sweep = true` and diff candidates are detected, with explicit `--simplify` overriding `auto_sweep = false`) while honoring `[stewardkit.bar].{security,performance,verifier,release}_audit_{mode,paths}` (opt-out via `stewardkit init --no-{security,performance,verifier,release}-audit`, locked out of `.stewardkit.local.toml`, Global-only in user `config.toml`; `secret_scan` stays active even when `bar.security_audit = false`) and `[stewardkit.simplify].auto_sweep` (`false` in `light`, `true` in `standard`/`strict`); filters `bar.exempt_review_files` with boundary-safe rename handling; detects exempt-only zero-change exits; computes `diff_sha256` alongside `non_exempt_tree_hash`, renders `## Required Review Passes`, and writes a zero-footprint external pending sweep receipt on clean trees (preserving existing valid stamps for the same hash); bundles `(b)` auto-extracted changed-symbol + explicit `--grep` references and mode-aware specialist routing (`orchestration_mode`, `coordinator_recommendation`, and `tier_map` in bundles and `--json`, non-blocking advisory in `single-agent`, delegation qualifier in `auto`); and writes a self-contained Markdown handoff bundle (with `.git/` guardrail banner and dynamic code-fence escaping) for read-only reviewers in Project or Global Mode. Record each completed pass with `stewardkit sweep-stamp --pass <code-review|security-audit|performance-audit|refactoring|verifier|release-manager|triage|fix-verify>` (`--agent-id`, `--loaded-skill`, `--model-tier`, `--effort`, `--findings`, `--severity-tally`, `--pre-commit`, `--json`) and confirm fail-closed receipt completeness, minimum-floor `model_tier`/`effort` compliance, and Hard Ban #2/#3 compliance with `stewardkit sweep-verify [--base <ref>] [--head <ref>] [--json]`.
- **Physical Hard Ban enforcement via Git & cross-harness lifecycle hooks (`stewardkit hooks`):** Hooks are configured automatically by `stewardkit install-global` (user-level harness lifecycle hooks for detected hook-capable harnesses, skipping `not_applicable` harnesses and repo-only `copilot`) and `stewardkit init` (native Git hooks plus repo-level harness lifecycle hooks for explicit `--harnesses` or detected installed hook-capable harnesses, preserving any custom existing Git hooks with a warning)—pass `--no-hooks` on either command to opt out, or manage hooks directly via `stewardkit hooks install|uninstall|status|run <pre-commit|pre-push|commit-msg>` (honoring `core.hooksPath`, never clobbering custom user hooks without `--force`, enforcing default-branch protection, `git.blocked_staged_globs`, `bar.protected_files`, `secret_scan`, force-push blocking, Hard Ban #2 sweep receipt verification and completed/cleared-active `findings_hygiene` on push honoring `git.push_policy`, conflict-marker/machine-path commit-message checks, and Round 2+ pre-commit `fix-verify` receipts) and `stewardkit hooks harness {install, check, list} --harness <id> [--settings <path>]`. Pair with the pure-Go `<10ms` runtime tool-call guard (`stewardkit hooks guard`, supporting all **13 native shell-command lifecycle-hook wire formats**—`antigravity`, `claude`, `codex`, `copilot`, `junie`, `qwen`, `hermes`, `cursor`, `windsurf`, `gemini`, `cline`, `kiro`, `factory`—including Antigravity `--format antigravity` strict protojson + `--event Stop` active-freeze reminders, powered by `mvdan.cc/sh/v3/syntax` (`LangBash`) static POSIX/Bash AST parsing that fails closed with `shell_parse_limit` on any parse error—zero hand-rolled fallback shell lexer, never bypassed by `allow-once --action all`—plus `O(N)` fail-closed structural checks for `cmd`/`pwsh`/`fish`/`zsh`/`env -S` payloads and `maxGuardResolvedPaths` bounded path resolution for `PreToolUse` Hard Ban #1 lead-edit/git-mutation, force-push, git-hook-bypass, blocked-glob, protected-file, active-freeze, and `unbound_subagent_spawn` specialist-binding enforcement across `Agent`/`Task`/`invoke_subagent`/`swarm(action="add")` plus `PostToolUse` instant Bar/specialist/sync/`Loaded skill:` feedback; acting as a silent `{}` pass-through in non-git directories without `.stewardkit.toml`, and in Global Mode git repos keeping safety hard bans and `compact-reminder` active while activating physical `unbound_subagent_spawn` enforcement strictly when `require_specialist_skills = true` (falling back to profile defaults: `strict = true`, `standard = false`, `light = false`) in `~/.config/stewardkit/config.toml`; non-Bash dialect emulation, runtime-indirection obfuscation (variable expansion, encoded pipes, external rc aliases, language interpreters), shell control-flow/scoping/cwd emulation, and adversarial CLI flag-smuggling/wrapper-obfuscation arms races are explicitly out of scope and enforced at the native Git hook, `os.Root`/sink refusal, and CI boundary per `docs/intent.md` 1.28), Hard Ban #4 compaction survival (`stewardkit hooks compact-reminder` on `PreCompact`/`SessionStart`), single-use time-bounded escape hatches (`stewardkit hooks allow-once`), and 19-harness lifecycle hooks management (native JSON/YAML/script hooks for all 13 supported harnesses—including surgical comment-preserving `go.yaml.in/yaml/v4` YAML merging for Hermes and `# stewardkit:managed-hook` scripts for Cline—alongside bundled root `hooks.json` for Antigravity and `hooks/hooks.json` for Claude Code, and explicit upstream `not_applicable` rationales for `opencode`, `pi`, `deepseek`, `goose`, `roo`, and `amp` per `docs/intent.md` 1.29).
- **Automated static Bar enforcement & pre-screens (`stewardkit check-bar`):** Run `stewardkit check-bar` (optional `--base <ref>`, `--allow-protected`, `--no-prescreens`, `--home <dir>`, `--json`) to enforce `bar.protected_files` (committed, staged, and working-tree changes), `bar.blocked_new_globs`, `bar.ratchet_no_growth_globs`, universal 27-language `tests.check_doc_readers`, `bar.no_test_figures_in_docs` (skipping cleanly with `PASS` when `docs.tests` is absent and `bar.require_tests_doc_parity = false`), `specialist_generated_at` (enforcing the `generated_at` body-only hard rule on modified existing repo-stored specialists under `storage = "repo"`), `repo_specialists_fresh` (fail-closed Gate A–E + `stale_version`/`stale_fingerprint` validation across `<repo_dir>/*/SKILL.md` under `storage = "repo"`, ignoring 30-day `stale_ttl` and never bypassed by `--allow-protected`), `intent_propagation` (same-turn propagation check when `docs.intent` changes without companion updates to `README.md` or `docs.how_it_works`), `findings_hygiene` (failing closed in single-file ledgers whenever a branch stamped `Completed` retains uncleared non-dropped active rows), and diff-scoped static pre-screens (`secret_scan` with mandatory redaction, `python_compat` against `[project].requires-python`, advisory `perf_prescreen`, and advisory `dedup_prescreen` for pure-Go Type-1/Type-2 diff-vs-diff & diff-vs-repo duplication detection across prod `min_lines = 8` / test `test_min_lines = 15` and `min_tokens = 50`, honoring `[stewardkit.simplify].dedup_prescreen` and `--no-prescreens`, `WARN`-only and never failing `check-bar`) in Project or Global Mode.
- **Zero-trust GitHub Actions CI scaffolding (`stewardkit scaffold-ci` & `init --scaffold-ci`):** Run `stewardkit scaffold-ci` (with optional `--with-check-bar`, `--base-branch <name>`, `--pin-version <vX.Y.Z|current>`, `--check` for read-only drift detection also surfaced in `doctor`, `--force`, `--dry-run`, `--json`)—or pass `--scaffold-ci` during `stewardkit init`—to generate SHA-pinned, least-privilege, `persist-credentials: false`, expression-injection-free `.github/workflows/stewardkit-ci.yml` in Project Mode that downloads and SHA-256-verifies the static `stewardkit` Go release binary directly from GitHub Releases without clobbering existing customizations.
- **Specialist skill discovery, 38 SDLC blueprints, `/swarm` presets, 4-tier routing, & model/effort tier maps (`stewardkit skills` & `stewardkit user-config set-tier`):** Run `stewardkit skills list` (optional `--harness`, `--include-managed`, `--json`) to inspect user-installed specialist skills across enabled harnesses, `stewardkit skills blueprints [--kind role|stack|sdlc] [--presets] [--json]` to browse all **38** canonical SDLC blueprints (`15` roles + `15` stack + `8` on-demand SDLC) with 5-state live repo status or all **7** `/swarm` playbook presets (`discovery`, `design-to-build`, `launch-readiness`, `compliance-review`, `incident-response`, `arena`, `full-sdlc`), `stewardkit skills match <query>` to rank specialists, `stewardkit skills match --preset <name> [--domain <slug>...] [--harness <id>...]` to resolve an entire `/swarm` crew in one call, or `stewardkit skills match --from-diff [--base <ref>] [--cache-dir <dir>] [--harness <id>...]` to classify non-exempt changed files across all 27 supported languages + 9 companion format families and resolve each domain through 4-tier precedence (`repo` > strong `installed >= min_match_score` > fresh `cache` > tailor on demand) alongside `coordinator` self-recommendation and `tier_map`. Configure personal multi-vendor per-harness model failover lists deterministically via `stewardkit user-config set-tier --harness <id> (--tier <t> | --domain <slug>) (--model <m>... | --remove)` (and `user-config init --model-routing` / `--coordinator-model-routing`), pass `--no-verifier-audit` / `--no-release-audit` on `init`, `--force-verifier-audit` / `--force-release-audit` / `--harness` on `sweep-prep`, `--model-tier` / `--effort` on `sweep-stamp` (with fail-closed below-floor checks in `sweep-verify` and `hooks guard` `model_below_floor`), and `--harness` on `hooks compact-reminder`. Author, validate, promote, sync metadata, and maintain tailored specialists directly via `stewardkit skills tailor-brief --domain <slug>`, `stewardkit skills validate <path>` (5 deterministic structural, minimum-floor, stack-grounding, 13-domain Hard-Blocker sync, and anti-poisoning gates), `stewardkit skills promote <domain|path> --to global|repo`, `stewardkit skills sync-metadata` (deterministic metadata-only sync of `stewardkit_version`, `stack_manifest_hash`, `rules_hash`, missing tier/effort frontmatter backfill, and safe auto-bumping of valid below-floor tier/effort fields up to `DomainMinFloor` across `<repo_dir>/*/SKILL.md` strictly preserving `generated_at` and Markdown bodies), and `stewardkit skills cache [list|prune|clear]`—never copying third-party user skills into repositories.
- **Clean uninstall:** `stewardkit uninstall-repo --remove-config` strips managed blocks from a repo (preserving user content and deleting kit-only files); `stewardkit install-global --uninstall` removes only `stewardkit` global assets without touching user skills.
- **No hand-rolled grammar parsers & future-phase embedded WebAssembly architecture:** StewardKit unconditionally forbids creating, extracting, consolidating, or expanding custom hand-rolled lexers, tokenizers, or grammar parsers for complex grammars (even under "0 new deps" or "deduplicating existing lexers" pretexts; handoff prompts and older audit reports never override Hard Blockers)—building its zero-CGo static binary on vetted pure-Go libraries (`pelletier/go-toml/v2`, `spf13/cobra`/`pflag`, `mvdan.cc/sh/v3`, `go.yaml.in/yaml/v4`, `github.com/yuin/goldmark`, and `github.com/bmatcuk/doublestar/v4`) alongside Go stdlib. Deeper language, shell, and markup AST capabilities purged during post-`v1.3.0` cleanup may return in a future phase **only** via vetted dependencies—including pure-Go WebAssembly (`wazero` + `embed.FS`) modules compiled from vetted Rust/polyglot parser crates while preserving `CGO_ENABLED=0` and zero external runtime dependencies (see [`docs/intent.md`](docs/intent.md) `1.4` & `1.28`, and [`ROADMAP.md`](ROADMAP.md) for the `v2.2.0+` evaluation of vetted native AST parsers such as `go-tree-sitter` / `CGO_ENABLED` revisit alongside pure-Go WebAssembly `wazero`, subject to explicit owner approval).
- **Architect-First Spec Handoff (`stewardkit spec` & `[stewardkit.specialists].architect_handoff`):** Profile-aware (`"off"` in `light`, `"auto"` in `standard`/`strict`, locked out of `.stewardkit.local.toml`, Global-only in user config) **`Researcher → Architect → Conditional Owner Sign-Off → Coders → Frozen Sweep`** workflow. `architect` (`frontier / high`, floor `flagship / high`) authors a 6-section Goldmark-validated Architect Spec (`<= 64 KiB`, with clean `proposed_paths` filtering and generalized multi-root new-package detection) saved in zero-footprint external per-branch state via `stewardkit spec {save,validate,show,clear}` (accepting `--agent-id`, recording `author_agent_id`, and enforcing observed `architect` spawn provenance in `spawn_log.json` under `strict`, leaving `git status` clean); coders (`systems-cli` & `ai-ml` recalibrated to `standard / medium`) implement disjoint Work Slices and escalate spec deviations to `v2`; `hooks compact-reminder` re-injects the active spec; `hooks guard` conditionally hard-blocks (`architect_spec_missing`, single-use `allow-once --action architect-spec`) missing-spec coding spawns and Lead `send_message` dispatches in `"always"` and multi-file/boundary `"auto"` while keeping trivial 1-file fixes advisory; and `sweep-prep` auto-attaches `## Architect Spec Contract` (`--arch-spec` / `--no-arch-spec`) for drift verification during sweeps.
- **4-Layer Physical Hard-Blocker & Architectural-Ratchet Enforcement (`docs/intent.md` `1.30`):** Enforce repository Hard Blockers and architectural ratchets physically rather than relying on prose alone: (1) shared-only `[stewardkit.bar].blocked_new_globs` and `ratchet_no_growth_globs` (ordered `!` negations via `doublestar/v4`, locked out of `.stewardkit.local.toml` and user `config.toml`, skipped in Global Mode), where `bar.blocked_new_globs` is enforced physically at `PreToolUse` in `stewardkit hooks guard` across both file-write tools and subagent-spawn prompts *before* any subagent launches plus `check-bar`, `sweep-prep`, and native `pre-commit`/`pre-push` Git hooks (overridable only via explicit owner `--allow-protected` / `STEWARDKIT_ALLOW_PROTECTED=1` / single-use `hooks allow-once --action protected-file`), and `bar.ratchet_no_growth_globs` is enforced deterministically via `git diff --numstat` across `check-bar`, `sweep-prep`, and native `pre-commit`/`pre-push` Git hooks (overridable only via explicit owner `--allow-protected` / `STEWARDKIT_ALLOW_PROTECTED=1`); (2) deterministic `(Hard Blocker)` synchronization via `skills.ExtractHardBlockerHeadings` and Gate D `missing_hard_blocker` across all 13 core specialist domains (`backend`, `systems-cli`, `coordinator`, `architect`, `auditor`, `verifier`, `specialist-author`, `debugger`, `code-review`, `security-audit`, `triage`, `refactoring`, `testing`) failing closed in `repo_specialists_fresh` (including staged `AGENTS.md` via `check-bar --staged`) and transactional `stewardkit skills sync-metadata`; (3) compile-time Go AST architectural ratchet in `internal/cli/security_invariants_contract_test.go`; and (4) mandatory Pre-Write Gate owner check-in in `steward-orchestrate` and `rules/AGENTS.md` before spawning write subagents for new packages or Hard-Blocker territory.

### Pre-Commit & Consumer GitHub Actions CI

Generate hardened, SHA-pinned consumer GitHub Actions workflows automatically in any Project Mode repository with `stewardkit scaffold-ci` (or `stewardkit init --scaffold-ci` during onboarding):

```bash
# Generate .github/workflows/stewardkit-ci.yml (add --with-check-bar as needed)
stewardkit scaffold-ci --with-check-bar
```

```yaml
# .pre-commit-config.yaml (hooks use `language: system` and invoke the installed `stewardkit` binary on PATH)
repos:
  - repo: https://github.com/mitchell-abbott/stewardkit
    rev: v2.0.0
    hooks:
      - id: stewardkit-sync-check
      - id: stewardkit-check-tests
      - id: stewardkit-check-bar
      - id: stewardkit-doctor
      - id: stewardkit-pre-push-guard      # stages: [pre-push] — enforces sweep receipt, check-bar, parity, and findings hygiene on push
```

```yaml
# .github/workflows/stewardkit.yml (minimal manual consumer CI example; prefer `stewardkit scaffold-ci` for SHA-pinned, SHA-256-verified zero-trust defaults)
name: StewardKit
on: [push, pull_request]
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - name: Install stewardkit static binary (SHA-256 verified)
        shell: bash
        run: |
          curl -fsSL https://raw.githubusercontent.com/mitchell-abbott/stewardkit/main/install.sh | sh -s -- --install-dir "${RUNNER_TEMP}/stewardkit-bin"
          echo "${RUNNER_TEMP}/stewardkit-bin" >> "$GITHUB_PATH"
      - run: stewardkit sync --check --json
      # Pass --allow-missing-specialists on headless CI runners when using `strict` / `require_specialist_skills = true`
      - run: stewardkit doctor --allow-missing-specialists --json
```

*(All 18 CLI subcommands support `--json`, plus built-in Cobra `stewardkit completion bash|zsh|fish|powershell`; `sync`, `uninstall-repo`, read-only `check-tests` [while `--scaffold --write` resolves user/local config for Project Mode and `projectless.exclude_paths`], and `scaffold-ci` ignore user and local configs so CI stays strictly isolated. See [`docs/configuration.md`](https://github.com/mitchell-abbott/stewardkit/blob/main/docs/configuration.md#13-stewardkit-scaffold-ci-repo) for CI workflow scaffolding options.)*

## Security Highlights, Documentation, & License

- **Security boundaries & supply chain:** Single static Go binary (`CGO_ENABLED=0 -trimpath`) across 6 platforms (`darwin/{arm64,amd64}`, `linux/{amd64,arm64}`, `windows/{amd64,arm64}`) with SHA-256 `checksums.txt` verification and GitHub SLSA Build Provenance attestations (`gh attestation verify`); strict component-by-component repository containment and symlink/NTFS-junction blocking (`os.Root` + `fsutil.EnsureContained`), foreign Windows drive/UNC rejection before disk probing, CI-isolated shared config reads, external `disk_check_path` trust limited to local/user config, strict 7-asset Antigravity copy allowlist (`plugin.json`, `.claude-plugin/`, `rules/`, `skills/`, `assets/logo.svg`, `hooks.json`, `hooks/hooks.json`) from embedded `KitAssets`, linear-time RE2 `regexp`, unconditional secret redaction, and zero code execution during static `check-tests`. See [SECURITY.md](https://github.com/mitchell-abbott/stewardkit/blob/main/SECURITY.md).
- **Documentation:**
  - [docs/configuration.md](https://github.com/mitchell-abbott/stewardkit/blob/main/docs/configuration.md) — Complete key-by-key config reference, 4-layer precedence, opt-in gates, and full CLI / `doctor` reference.
  - [docs/how-it-works.md](https://github.com/mitchell-abbott/stewardkit/blob/main/docs/how-it-works.md) — Architecture, plugin invariants, marker engine, static parsers, and CI/release design.
  - [docs/intent.md](https://github.com/mitchell-abbott/stewardkit/blob/main/docs/intent.md) — Owner-confirmed product decisions.
  - [docs/tests.md](https://github.com/mitchell-abbott/stewardkit/blob/main/docs/tests.md) · [docs/findings.md](https://github.com/mitchell-abbott/stewardkit/blob/main/docs/findings.md) · [docs/nits/README.md](https://github.com/mitchell-abbott/stewardkit/blob/main/docs/nits/README.md) — Self-dogfooded test parity, sweep log, and categorized nits.
  - [CONTRIBUTING.md](https://github.com/mitchell-abbott/stewardkit/blob/main/CONTRIBUTING.md) · [SECURITY.md](https://github.com/mitchell-abbott/stewardkit/blob/main/SECURITY.md) · [CHANGELOG.md](https://github.com/mitchell-abbott/stewardkit/blob/main/CHANGELOG.md)
- **Acknowledgments:** Thanks to [Odysseus](https://github.com/odysseus-dev/odysseus) for the 4-heading `SKILL.md` convention and [pstack](https://github.com/cursor/plugins/tree/main/pstack) by Lauren Tan (`@poteto`) for inspiring the coordinator playbook and engineering-craft concepts (`how`/`why`, `statechart`, proof-by-run verification, terse communication, and diff-scoped comment hygiene).
- **License:** Released under the [MIT License](https://github.com/mitchell-abbott/stewardkit/blob/main/LICENSE).
