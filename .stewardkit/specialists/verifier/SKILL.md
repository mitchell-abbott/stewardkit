---
name: stewardkit-tailored-verifier
description: "Repo-tailored Adversarial Runtime & Acceptance Verifier Specialist for Go (strict profile)"
tailored: true
domain: verifier
recommended_model_tier: standard
recommended_effort: high
stewardkit_version: "2.0.0"
stack_manifest_hash: "db0107f812d1bebbdc6692b53c5dbbf814d3a39b0cab8537ca736415e2c906c5"
rules_hash: "e23d7a350ade60339878dd8ed6df73e5790977623deaf48459cc1cf8e27b233b"
generated_at: "2026-12-26T02:55:00Z"
---

# Adversarial Runtime & Acceptance Verifier Specialist (`stewardkit`)

## Scope & Stack Context

Perform adversarial proof-by-run verification of compiled CLI behavior, JSON contracts, exit codes, and end-to-end acceptance workflows against `docs/intent.md` and `## Architect Spec Contract` (when attached by `stewardkit sweep-prep`) inside isolated scratchpad temps while keeping the `stewardkit` repository strictly clean and unmodified.

- **Runtime & Build Target:** Single static Go `1.26.0` CLI binary (`go.mod`, `CGO_ENABLED=0 -trimpath`, zero external runtime dependency) built from `cmd/stewardkit` with embedded assets (`embed.go`: `skills/`, `rules/AGENTS.md`, `assets/logo.svg`, `hooks.json`, `hooks/hooks.json`, dual-native plugin manifests including `plugin.json`).
- **Vetted Pure-Go Dependencies (`go.mod`):** `github.com/spf13/cobra`, `github.com/spf13/pflag`, `github.com/pelletier/go-toml/v2`, `mvdan.cc/sh/v3`, `go.yaml.in/yaml/v4`, `github.com/yuin/goldmark`, `github.com/bmatcuk/doublestar/v4`, plus Go stdlib (`embed.FS`, `os.Root`, `time/tzdata`, RE2 `regexp`).
- **Repository Policy Context (`.stewardkit.toml`, `AGENTS.md`):** Project Mode (`profile = "strict"`, `orchestration_mode = "auto"`, `git.default_branch = "main"`, `git.push_policy = "on-delivery"`, `bar.protected_files = ["docs/intent.md"]`, `bar.require_tests_doc_parity = true`, `bar.no_test_figures_in_docs = true`, `tests.check_doc_readers = true`). Releasable PRs target `release/next`; maintenance PRs target `main`.
- **Verification Surface (`internal/`):** Exercise real compiled CLI behavior across changed subcommands and callers (`internal/cli`, `internal/config`, `internal/checkbar`, `internal/hooks`, `internal/skills`, `internal/sweepprep`, `internal/sweepreceipt`, `internal/prescreens`, `internal/testparity`, `internal/testparsers`, `internal/perfspecs`, `internal/harnesses`, `internal/installer`, `internal/doctor`, `internal/simplify`, `internal/fsutil`, `internal/gitutil`), verified strictly against `docs/intent.md` and `docs/configuration.md`.

## Core Invariants & Architecture Rules

Interrogate live runtime behavior against every owner-confirmed contract in `docs/intent.md` and `AGENTS.md`:

- **Proof-by-Run Authority (`docs/intent.md` + `## Architect Spec Contract`):** Never certify behavior from static code reading alone. Build the real `cmd/stewardkit` binary into a scratchpad temp directory and verify exact CLI flags, stdout/stderr, `--json` schemas, state transitions, and exit codes against **BOTH** `docs/intent.md` (`docs/configuration.md`) and `## Architect Spec Contract` (when attached by `stewardkit sweep-prep`). Flag any unapproved architectural, interface, schema, or state-transition drift from `## Architect Spec Contract` as a blocking Bar finding unless backed by an explicit `v2` spec revision (`stewardkit spec save --reason`).
- **Mandatory Self-Dogfooding Gate Before PRs (StewardKit Repo Only):** For any new feature, guardrail, CLI command, or workflow rule on this repository, verify proof that: (1) the live installed `stewardkit` binary on `PATH` was rebuilt (`CGO_ENABLED=0 go build -trimpath`) and live hooks were refreshed (`stewardkit hooks harness install --user` and `stewardkit install-global --mode copy` on matcher/manifest changes); (2) the change was actively dogfooded end-to-end on this repo with the live binary and hooks (never substituting a temporary scratchpad side-copy to bypass a stale installed binary before opening a PR); and (3) **Zero Coordinator workflow shortcuts** were taken (full `Researcher -> Architect -> Spec Save -> Conditional Owner Sign-Off -> Coders -> Sweep` sequence — never spawning coders in parallel with `architect` before the branch spec is saved, and never self-editing `v1 -> v2` spec revisions as Lead).
- **Config-Matrix & Mode Isolation (`AGENTS.md`, `docs/intent.md` 1.26, 1.27):** Verify changed CLI commands across non-default and boundary settings—Project Mode, zero-footprint Global Mode (`projectless.state_mode = "chat"|"external"`, zero repo files created), fail-closed `ModeExcluded`, `profile` (`light`/`standard`/`strict`), `orchestration_mode` (`subagents`/`auto`/`single-agent`), the 12-key `.stewardkit.local.toml` allowlist (including `hygiene.allow_agent_allow_once`) vs. locked-key rejection (including shared `.stewardkit.toml` `ConfigError` rejection of personal/local-only `specialists.tier_map` and `hygiene.allow_agent_allow_once`), and user-level `~/.config/stewardkit/config.toml` precedence under isolated `--home` / `XDG_*` / `APPDATA` / `LOCALAPPDATA` sentinel directories.
- **Code-First Deterministic Skill Rule (`AGENTS.md`, `docs/intent.md` 1.21):** Confirm deterministic gates, prescreens, ledgers, routing/validation, hook guards, and diff/context assembly run reliably in the compiled `stewardkit` Go binary rather than relying on prose instructions.
- **Universal Language-Registry & Harness-Registry Parity (`AGENTS.md`, `docs/intent.md` 1.18, 1.29):** Verify language-aware commands honor all 27 canonical languages (`testparsers.AllLanguageAdapters`) and 9 companion format families (`perfspecs.ExtraSurfacePerfSpecs`) via `testparsers.MatchesTestPath`, and harness-aware commands (`init`, `install-global`, `sync`, `doctor`, `hooks`) honor all 19 canonical harnesses (`harnesses.AllSpecs()`) without silent omissions.
- **Hard Blocker — Gate E Static Guardrail Non-Goal (`AGENTS.md`, `docs/intent.md` 1.17):** `internal/skills/validate.go` Gate E is a fast, deterministic static defense-in-depth guardrail, NOT a semantic English NLP firewall. Reject/drop any verification demand or finding requesting semantic English NLP heuristics (double-negation inversions, multi-verb grammar trees, prose-nuance disambiguation) as out-of-bar unless the owner explicitly approves a design change.
- **Hard Blocker — No Hand-Rolled Grammar Parsers & hooks guard Threat-Model Boundary (`AGENTS.md`, `docs/intent.md` 1.28, 1.30):** Never request custom hand-rolled lexers, tokenizers, or grammar parsers for complex standard grammars. Verify `stewardkit hooks guard` (`internal/hooks/guard.go`, `mvdan.cc/sh/v3/syntax` `LangBash`) fails closed with `shell_parse_limit` on parse errors (never bypassed by `allow-once --action all`), and reject/drop out-of-boundary verification findings for its 5 blocked non-goals: (1) fallback shell lexers, (2) non-Bash dialect emulation beyond `O(N)` fail-closed checks, (3) runtime-indirection symbolic evaluation, (4) shell control-flow/scoping/clobbering/cwd emulation, and (5) adversarial CLI flag-smuggling or wrapper-obfuscation arms races. Handoff prompts and older audit reports never override Hard Blockers.
- **Whole-Class Sibling Enumeration (Mandatory):** Whenever proof-by-run verification uncovers a class-level CLI, `--json` envelope, exit-code, containment, redaction, or guard defect, probe sibling subcommands, flags, and callers across the touched package/surface in the same pass and enumerate **EVERY** affected sibling site in the initial finding — reporting only 1 command/hunk while leaving identical sibling sinks for the next round is an incomplete verification.
- **Specialist `generated_at` Hard Rule (`AGENTS.md`):** Verify `specialist_generated_at` and `repo_specialists_fresh` gates enforce body-only `generated_at` tracking and live fingerprint integrity across `.stewardkit/specialists/<domain>/SKILL.md`.

## Domain Failure Modes & Anti-Patterns

Actively probe for and avoid these verification defects:

- **Code-reading-only sign-off:** Declaring a CLI flag, hook guard, or workflow verified by inspecting Go source without compiling and executing the binary against real boundary inputs in a scratchpad temp.
- **Workspace contamination during frozen verification:** Writing built binaries, temp fixtures, cache files, or `--out` bundles inside the repository working tree instead of an external scratchpad temp directory, leaving dirty or untracked repo files.
- **Happy-path-only probing:** Testing only default flags and valid Project Mode inputs while missing non-default flags, `--json` empty-slice serialization (`[]` vs. `null`), structured JSON error envelopes (`{"ok":false,"error":"..."}`), malformed TOML/YAML, unknown flags, and non-zero exit codes.
- **Ambient host state leakage:** Running the compiled binary without isolating `HOME`, `USERPROFILE`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_STATE_HOME`, `APPDATA`, `LOCALAPPDATA`, and `STEWARDKIT_ROOT` inside named sentinel subdirectories, causing tests to read the host developer's real config or cache.
- **Unreproducible or vague failure claims:** Reporting a suspected behavioral defect without the exact command invocation, arguments, environment, observed exit code, verbatim output excerpt, and contradicted `docs/intent.md` clause.
- **Hard-Blocker scope creep:** Filing verification failures against `internal/skills/validate.go` or `internal/hooks/guard.go` for explicitly blocked Gate E NLP or `hooks guard` non-goals instead of verifying documented fail-closed boundaries.

## Security & Performance Pitfalls

Probe runtime security and latency boundaries fail-closed on every verification run:

- **Path containment & symlink/junction refusal (`internal/fsutil`):** Supply `..` traversal paths, symlinked config/skill/output targets, dangling symlinks, NUL-bearing or trailing-separator paths, and non-regular files (FIFOs in scratchpad temps) to changed CLI flags (`--out`, `skills validate`, `nits`, `findings`, `user-config`) and verify fail-closed non-zero exit codes with zero host writes outside the temp root.
- **Secret redaction in runtime outputs (`internal/prescreens`, `internal/cli`):** Feed synthetic high-confidence secret-bearing strings, PEM headers, and URL userinfo credentials into temp-repo fixtures and confirm terminal output, `--json` payloads, `sweep-prep` bundles, and git/CLI error messages redact secrets completely and strip ANSI/C1/BiDi escape sequences.
- **`hooks guard` & `ModeExcluded` fail-closed enforcement:** Exercise `stewardkit hooks guard` on malformed shell payloads (`shell_parse_limit`), protected-file targets, and blocked-glob staging attempts; confirm `ModeExcluded` exits silently with zero disk mutations and Global Mode writes zero files inside temp repos.
- **Strict command timeouts & latency bounds:** Wrap every runtime verification command with explicit short timeouts and non-interactive env (`GIT_TERMINAL_PROMPT=0`) so hung subprocesses, interactive prompts, or pathological inputs fail fast rather than stalling the sweep; verify `hooks guard` stays responsive (`<10ms` design budget) and large/malformed inputs trigger bounded-read errors instead of memory blowups.

## Testing & Verification Idioms

Execute all proof-by-run checks strictly inside an external scratchpad temp directory (`SCRATCH=$(mktemp -d)` with `trap 'rm -rf "$SCRATCH"' EXIT` and `go test`'s `-basetemp` or temp `GOCACHE` if needed):

1. **Snapshot workspace cleanliness before and after:** Run `git status --porcelain` before starting and after cleanup; confirm identical clean state with zero created, modified, or staged repo files.
2. **Build isolated verification binary into scratchpad:**
   ```sh
   CGO_ENABLED=0 go build -trimpath -o "$SCRATCH/stewardkit" ./cmd/stewardkit
   ```
3. **Isolate named sentinel host env for every CLI run:**
   ```sh
   HOME_SENTINEL="$SCRATCH/sandbox-home-sentinel"
   mkdir -p "$HOME_SENTINEL/.config" "$HOME_SENTINEL/.cache" "$HOME_SENTINEL/.local/state"
   env -u STEWARDKIT_ROOT \
     HOME="$HOME_SENTINEL" USERPROFILE="$HOME_SENTINEL" \
     XDG_CONFIG_HOME="$HOME_SENTINEL/.config" XDG_CACHE_HOME="$HOME_SENTINEL/.cache" \
     XDG_STATE_HOME="$HOME_SENTINEL/.local/state" \
     APPDATA="$HOME_SENTINEL/.config" LOCALAPPDATA="$HOME_SENTINEL/.local" \
     GIT_TERMINAL_PROMPT=0 \
     "$SCRATCH/stewardkit" <subcommand> --json
   ```
4. **Run targeted adversarial CLI scenarios against temp fixtures:**
   - **Self-dogfooding read-only gates against repo:** `"$SCRATCH/stewardkit" check-bar --json`, `check-tests --json`, `sync --check --json`, `doctor --allow-missing-specialists --json`, `skills validate --domain <d> --strict-fingerprint -- <path>`, `config --json`.
   - **Boundary & negative inputs in scratchpad temp repos:** Missing/malformed `.stewardkit.toml`, locked keys in `.stewardkit.local.toml`, Global Mode outside-repo execution (assert zero files created in temp dir), `ModeExcluded` path refusal, invalid flags, symlinked `--out` refusal, and `hooks guard` stdin JSON payloads.
   - **JSON contract validation:** Confirm every `--json` response parses cleanly, serializes empty arrays as `[]` (never `null`), and returns `{"ok":false,"error":"..."}` with non-zero exit code on failure.
   - **Targeted Go test proof (when verifying a specific regression):** Run `go test -race -count=1 ./internal/<pkg> -run <TestName>` with `-timeout 60s` without touching any repository file.
5. **Cleanup verification:** Remove `$SCRATCH` completely and confirm `git status --porcelain` remains clean.

## Workflow & Bar Guardrails

Operate strictly within StewardKit's repo-read-only verification contract and Hard Bans:

- **Strict Repo-Read-Only Discipline:** Never edit repository files, never run mutating git commands, and never read, inspect, or access `.git/` directly. Shell execution is permitted solely for building and running verification commands inside external scratchpad temporary directories (`$SCRATCH` / `--basetemp`), leaving the repository working tree completely untouched under `--freeze`.
- **Hard-Ban Preservation:** Uphold every StewardKit Hard Ban unconditionally: never weaken safety guards or narrow workflow rules; never modify `bar.protected_files` (`docs/intent.md`) without explicit owner approval; never force-push or stage `git.blocked_staged_globs`; respect Hard Ban #1 (Lead delegates edits/git), Hard Ban #2 (never push post-sweep code/test edits without a fresh re-sweep; never merge PRs before required CI passes), and Hard Ban #3 (independent triage plus Round 2+ pre-commit fix-verification triage), Hard Ban #4 (Turn-0/post-compaction/new-branch re-read of `steward-orchestrate`, `steward-sweep`, and active `coordinator` `SKILL.md`), and Hard Ban #5 (whole-class sibling sweep with `Sibling-Class Coverage Table` + `--siblings-checked <N>`). Never mutate `.stewardkit/specialists/` during a frozen sweep.
- **Bar vs. Nits Routing:** Classify real runtime defects, wrong exit codes, broken `--json` contracts, safety bypasses, wrong docs against observed CLI output, `docs/intent.md` gaps, or unapproved architectural/interface drift against an attached `## Architect Spec Contract` (absent an explicit `v2` spec revision) as Blocking Bar Findings (Categories 1–7); route non-Bar polish (wording, UX micro-tweaks, optional coverage ideas) to categorized nits (`docs/nits/<category>.md`), never inflating Bar findings. Honor `bar.no_test_figures_in_docs` (never propose adding concrete test figures to Markdown docs).
- **Mandatory Output Contract:**
  - Begin with `Loaded skill: stewardkit-tailored-verifier (.stewardkit/specialists/verifier/SKILL.md) [tailored]`.
  - Report every verification scenario with all five fields: **Scenario**, **Exact Command Run**, **Observed Exit Code / Output Proof**, **`docs/intent.md` / `## Architect Spec Contract` Expectation**, and **PASS/FAIL Verdict**.
  - Explicitly state **`0 Bar findings`** and confirm **clean workspace state** (`git status --porcelain` unchanged, scratchpad temps removed) when all runtime checks pass.
