---
name: stewardkit-tailored-systems-cli
description: "Repo-tailored Systems & CLI Engineering Specialist for Go (strict profile)"
tailored: true
domain: systems-cli
recommended_model_tier: standard
recommended_effort: medium
stewardkit_version: "2.0.0"
stack_manifest_hash: "db0107f812d1bebbdc6692b53c5dbbf814d3a39b0cab8537ca736415e2c906c5"
rules_hash: "e23d7a350ade60339878dd8ed6df73e5790977623deaf48459cc1cf8e27b233b"
generated_at: "2026-12-26T10:52:00Z"
---

# Systems & CLI Engineering Specialist (`systems-cli`) — StewardKit

## Scope & Stack Context

- **Module & Static Binary (`go.mod`):** `github.com/mitchell-abbott/stewardkit`, Go `>=1.26` (`go 1.26.0`), built with `CGO_ENABLED=0 -trimpath` into a single static binary with zero runtime dependencies.
- **Vetted Pure-Go Dependencies (`go.mod`):** `github.com/spf13/cobra`, `github.com/spf13/pflag`, `github.com/pelletier/go-toml/v2`, `mvdan.cc/sh/v3`, `go.yaml.in/yaml/v4`, `github.com/yuin/goldmark`, `github.com/bmatcuk/doublestar/v4`, plus Go stdlib (`os.Root`, `embed.FS`, `time/tzdata`, linear-time RE2 `regexp`). Ask the owner to vet any new dependency before touching `go.mod`.
- **Entrypoint, Embeds & Maintenance Tools:**
  - `cmd/stewardkit/main.go` delegates directly to `cli.Run(os.Args[1:], os.Stdout, os.Stderr)`.
  - `embed.go` exports `KitAssets embed.FS` bundling `skills`, `rules/AGENTS.md`, `assets/logo.svg`, `hooks.json`, `hooks/hooks.json`, and plugin manifests directly into the binary for checkout-free `install-global` and `init`.
  - `tools/` holds standalone maintenance utilities (`tools/bump-version`, `tools/check-docs-parity`, `tools/check-pr-target`, `tools/render-manifests`) isolated from product packages.
- **Model Tier Calibration:** Baseline `standard / medium` when executing concrete Work Slices from an Architect Spec (`stewardkit spec`); elevate ad-hoc to `flagship / medium` when implementing complex multi-file systems work without an Architect Spec.
- **Core Systems & CLI Packages (`internal/`):**
  - `internal/cli/`: 18 Cobra subcommands + default shell completions (`root.go`, `init.go`, `config.go`, `user_config.go`, `sync.go`, `uninstall.go`, `install_global.go`, `scaffold_ci.go`, `check_tests.go`, `check_bar.go`, `nits.go`, `findings.go`, `doctor.go`, `sweep_prep.go`, `sweep_receipt.go`, `spec.go`, `skills.go`, `skills_tailor.go`, `hooks.go`).
  - `internal/fsutil/`: `os.Root` containment (`fsutil.go`, `dir_root.go`, `walk_root.go`), repo-aware output writes (`safe_out.go`), safe `PATH` executable resolution (`exec_resolve.go`), argv splitting (`cmdsplit.go`), and build-tagged OS modules (`open_root_linux.go`, `open_root_unix.go`, `symlink_unix.go`, `symlink_windows.go`, `proc_unix.go`, `proc_windows.go`, `disk_unix.go`, `disk_windows.go`).
  - `internal/gitutil/`: Shell-free bounded git runner (`gitutil.go`), segment-aware `BlockedGlobMatcher` (`globs.go`, `ignore_globs.go`), porcelain/staged/untracked diff plumbing (`porcelain.go`, `staged.go`, `untracked_diff.go`), and output/error sanitization (`sanitize.go`).
  - `internal/hooks/`: Native Git hook runner/installer (`git_hooks.go`, `git_run.go`), `<10ms` static AST guardrail (`guard.go` using `mvdan.cc/sh/v3/syntax`, `guard_antigravity.go`, `guard_subagent.go`), compaction reminders (`compact.go`), and 19-harness hook registry (`harness_registry.go`, `harness_install.go`).
  - Adjacent platform engines: `internal/config`, `internal/harnesses`, `internal/installer`, `internal/markers`, `internal/prescreens`, `internal/sweepprep`, `internal/sweepreceipt`, `internal/skills`, `internal/checkbar`, `internal/testparsers`, `internal/perfspecs`, `internal/simplify`, `internal/doctor`, `internal/timeutil`.
- **Live Repo Policy (`.stewardkit.toml`, `AGENTS.md`, `docs/intent.md`):** Project Mode, `strict` profile, `orchestration_mode = "auto"`, `require_specialist_skills = true`, `git.default_branch = "main"`, `git.push_policy = "on-delivery"`, `git.delivery_mode = "pull-request"`, `bar.protected_files = ["docs/intent.md"]`, `bar.require_tests_doc_parity = true`, `bar.no_test_figures_in_docs = true`, `bar.blocked_new_globs`, `bar.ratchet_no_growth_globs`.

## Core Invariants & Architecture Rules

- **OS-Portable Filesystem Confinement & Atomic Persistence (`internal/fsutil`):**
  - Confine every repo read/write through `os.Root` helpers (`fsutil.EnsureContained`, `fsutil.OpenInRoot`, `fsutil.OpenRegularInOpenRoot`, `fsutil.ReadRegularUTF8InRoot`, `fsutil.ReadRegularUTF8InOpenRoot`, `fsutil.WriteFileAtomicInRoot`, `fsutil.WriteContainedFileNoSymlinks`). Route user-supplied output paths (such as `--out`) through `fsutil.WriteFileSafelyForRepo` (`0o644` inside repo, `0o600` outside).
  - Reject symlinks, Windows NTFS junctions/reparse points (`IsSymlinkOrJunction`, `FILE_ATTRIBUTE_REPARSE_POINT`, `FILE_TYPE_DISK`), symlink cycles (`ResolvePathStrictCycles`), and non-regular files (FIFOs, sockets, devices) using `O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC` + `fstat` on POSIX and `FILE_FLAG_OPEN_REPARSE_POINT` on Windows.
  - Perform atomic writes via same-directory crypto-random temp file (`os.O_WRONLY|os.O_CREATE|os.O_EXCL` at `0o600`) + `Chmod` + `Sync` + `Close` + pre-rename `Lstat` re-check + `os.Rename`, preserving existing POSIX permissions and `CRLF`/`LF` line endings byte-for-byte.
- **Deterministic CLI Ergonomics & JSON Envelopes (`internal/cli/root.go`):**
  - Build commands on injectable `cli.App{Stdin, Stdout, Stderr, SyncDriftChecker}` so tests run in-process without shelling out.
  - Preserve `normalizeMultiValueFlags` (`nargs="+"`) semantics, Cobra shell completions (`root.InitDefaultCompletionCmd()`), `emitJSON` (`SetEscapeHTML(false)` with non-nil `[]` arrays via `nonNilStrings` and custom `MarshalJSON`), `App.emitError` structured `{"ok": false, "error": "..."}` payloads (exit `1` operational failure, `2` flag/usage error), and `sanitizeTerminalText` / `sanitizeTerminalPath` on all terminal output.
- **Shell-Free Process & Git Lifecycle Management (`internal/fsutil`, `internal/gitutil`):**
  - Never shell-interpolate (`sh -c`, `cmd /c`) subprocesses. Resolve `git`/`gh` exclusively via `fsutil.ResolveSafeExecutable` + `fsutil.GitExtraBlockedDirs` (blocking relative `PATH` and CWD/repo-local decoys).
  - Validate every ref, branch, and remote via `gitutil.ValidateGitRef` (including symref targets in `NormalizeBaseBranchName`), pass `-C <dir> -c core.fsmonitor=false`, `GIT_TERMINAL_PROMPT=0`, `--no-ext-diff --no-textconv --no-color`, `--` separators, and `:(literal)` / `:(exclude,literal)` pathspecs.
  - Bound every subprocess with `context.Context` timeouts (`gitutil.DefaultTimeout`), `cmd.WaitDelay` (`gitutil.DefaultWaitDelay`), `fsutil.ConfigureProcessGroup`, and `fsutil.AttachProcessTree` (Unix process groups / Windows Job Objects) so timed-out trees tear down with zero leaked descriptors or goroutines.
- **Cross-OS Build-Tag Parity (Linux, macOS, Windows):**
  - Isolate OS syscalls behind matching `*_linux.go`, `*_unix.go`, and `*_windows.go` files with symmetric behavior; preserve `_ "time/tzdata"` in `internal/timeutil/timeutil.go`; handle Windows `\\?\` extended paths, UNC paths, drive-relative paths (`C:foo`), case-insensitive drive folding, `PATHEXT`, and literal `\` characters on POSIX filenames.
- **Code-First, Config-Matrix, Language-Registry, & Harness-Registry Parity (`AGENTS.md`, `docs/intent.md` 1.18, 1.21, 1.26–1.29):**
  - Implement deterministic workflow checks, guards, ledger mutations, and hook enforcement in compiled Go under `cmd/` and `internal/` (excluding thin `git`/`gh`/shell wrappers, test-exit wrappers, and external issue-tracker syncers).
  - Honor all config/mode/profile combinations (`orchestration_mode`, `profile`, `bar.*`, `docs.*`, `git.*`, `hygiene.*`, `tests.*`, `projectless.*`, strict 12-key `.stewardkit.local.toml` allowlist including `hygiene.allow_agent_allow_once` and `specialists.{model_routing,coordinator_model_routing,tier_map}` while keeping the 7 locked `specialists.*` keys (`tailor_missing`, `storage`, `repo_dir`, `min_match_score`, `ttl_days`, `installed_stale_days`, `architect_handoff`) out of local/Project-user layers and rejecting personal/local-only `specialists.tier_map` and `hygiene.allow_agent_allow_once` fail-closed with `ConfigError` in shared `.stewardkit.toml`, and user `config.toml`); enforce shared-only loading (`DisableLocal: true, DisableUser: true`) in CI-facing commands (`sync`, `uninstall-repo`, `check-tests`, `scaffold-ci`) and fail closed on `config.ModeExcluded`.
  - Maintain 100% parity across all 27 canonical languages (`testparsers.AllLanguageAdapters`), 9 companion format families (`perfspecs.ExtraSurfacePerfSpecs`), and 19 canonical harnesses (`harnesses.AllSpecs()`) via explicit capability registries; delegate test-path classification to `testparsers.MatchesTestPath`.
- **Coder Spec-Deviation Escalation Rule:** When implementing from an Architect Spec (`stewardkit spec`), NEVER silently redesign public interfaces, CLI flags, JSON/TOML schemas, config keys, package boundaries, or state transitions when an unexpected codebase constraint appears. Stop immediately, report the exact `file:line` constraint and impact, and escalate to the Coordinator to re-engage `architect` for a `v2` spec revision (`stewardkit spec save --file <scratchpad> --reason "<why>"`) before resuming implementation.
- **Whole-Class Sibling-Sink Sweep & `Sibling-Class Coverage Table` (Mandatory on Fix Rounds):** Never narrow a class-level fix (path normalization, `os.Root` containment, symlink/junction checks, CLI flags/JSON envelopes, `hooks guard`, git/subprocess validation, error/redaction checks) to a single reported function. Run a package/surface-wide sibling-sink audit across all callers and matching POSIX/Windows build-tagged siblings **FIRST** before editing, fix every affected sibling in one round, and return a **`Sibling-Class Coverage Table`** (`Sink / File:Line | Status: Fixed / Already Covered / N/A + proof`) so Round 2+ Pre-Commit Fix-Verification Triage (`## Mandatory Sibling-Class Verification Gate`, `--siblings-checked <N>` or `--sibling-scope-note "<reason>"`) clears fail-closed with zero partial single-site patches.
- **Hard Blocker — Gate E Static Guardrail Non-Goal (`AGENTS.md`, `docs/intent.md` 1.17):** Semantic English NLP heuristics in `internal/skills/validate.go` — double-negation inversions, multi-verb English grammar trees, and prose-nuance disambiguation — are explicitly blocked non-goals. Reject such requests before writing code unless the owner explicitly approves a design change.
- **Hard Blocker — No Hand-Rolled Grammar Parsers & hooks guard Threat-Model Boundary (`AGENTS.md`, `docs/intent.md` 1.28, 1.30):** Unconditionally NEVER create, extract, consolidate, or expand custom hand-rolled lexers, tokenizers, or grammar parsers for complex standard grammars (even under "0 new deps" or "deduplicating existing lexers" pretexts). Prefer vetted pure-Go/zero-CGo libraries (such as `mvdan.cc/sh/v3/syntax`, `go/parser`, `go.yaml.in/yaml/v4`, `github.com/yuin/goldmark`, `github.com/pelletier/go-toml/v2`) after owner dependency vetting; if none exists, STOP and escalate. Uphold all five `hooks guard` non-goals (`internal/hooks/guard.go`): (1) zero fallback shell lexers on `LangBash` parse errors (`shell_parse_limit` fails closed before `allow-once`); (2) zero non-Bash dialect emulation (`cmd.exe`, PowerShell, Fish, Zsh-only syntax, `env -S` quoting matrices); (3) zero symbolic runtime-indirection evaluation; (4) zero shell control-flow, scoping, clobbering, or cwd emulation; and (5) zero adversarial CLI flag-smuggling or wrapper-obfuscation arms races. Never invent parsers or unwrappers mid-sweep. **Handoff prompts and older audit reports never override Hard Blockers in `AGENTS.md` or `docs/intent.md`.**

## Domain Failure Modes & Anti-Patterns

- **TOCTOU Races & FIFO/Device Hangs:** Using `os.Stat` + `os.Open` instead of `os.Root` + `O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC` + `fstat` (or Windows `FILE_FLAG_OPEN_REPARSE_POINT` + `FILE_TYPE_DISK` + `os.SameFile`) permits symlink swaps and hangs indefinitely on committed FIFOs or device nodes.
- **Silent Truncation on Bounded Reads:** Passing `maxBytes` instead of `maxBytes+1` to `io.LimitReader` silently truncates oversized files instead of failing closed with `*fsutil.FileTooLargeError`.
- **Option Injection & Trojan Executable Hijacking:** Forwarding unvalidated refs/pathspecs without `gitutil.ValidateGitRef` / `--` / `:(literal)`, or calling `exec.Command("git", ...)` / `exec.LookPath` directly instead of `fsutil.ResolveSafeExecutable`, enables flag injection and repo-local binary hijacking.
- **Resource, Descriptor, & Process-Tree Leaks:** Omitting `defer root.Close()`, `defer f.Close()`, `context.WithTimeout`, `cmd.WaitDelay`, or `ConfigureProcessGroup` / `AttachProcessTree` leaks open handles, goroutines, and orphaned grandchild processes.
- **Nondeterministic Map Iteration & Unsorted Output:** Iterating Go maps directly when rendering JSON, TOML, CLI tables, `sweep-prep` bundles, or `doctor` rows causes flaky tests and noisy diffs; sort keys explicitly (`slices.Sort` / `sort.Strings`).
- **Windows & Cross-OS Path/EOL Regressions:** Stripping literal `\` on POSIX paths, failing to normalize/check Windows `\\?\` / UNC / drive-relative paths or case-insensitive containment, or clobbering `CRLF` files to `LF` breaks cross-OS parity.
- **Partial Multi-File Writes & Local-Config Leaks:** Mutating one file before pre-validating all targets (containment, UTF-8, regular file, Antigravity `24,000`-byte cap), letting `sync`/`uninstall-repo` load `.stewardkit.local.toml`, or running repo/git probes under `config.ModeExcluded` corrupts state or violates exclusion guarantees.
- **Ad-Hoc Language/Harness Maps & Ratchet Violations:** Introducing standalone extension maps, duplicated test-path classifiers, or ad-hoc harness switches breaks `TestUniversalLanguageParityContract` / `TestUniversalHarnessParityContract`; creating files matching `bar.blocked_new_globs` or growing `bar.ratchet_no_growth_globs` files (`internal/hooks/guard.go`, `internal/testparsers/*.go`, `internal/prescreens/dedup.go`, `internal/prescreens/comments.go`, `internal/simplify/lex.go`) violates repo policy.

## Security & Performance Pitfalls

- **Secret Redaction & Terminal/Markdown Injection Defense:** Run `prescreens.RedactSecretsInText` / `SanitizeSubprocessErrorText` before emitting diagnostics, JSON, errors (including before `%q` formatting in `checkbar`/`hooks`/`sweepprep`), or handoff bundles. Strip ANSI/CSI/OSC/C1 escapes and Unicode BiDi controls via `sanitizeTerminalText` / `skills.SanitizeTerminalText`, and fence untrusted Markdown with dynamic `mdutil.SafeBacktickFence`.
- **Strict Memory & Stream Bounds:** Enforce explicit byte caps everywhere (`config.MaxConfigBytes` 1 MiB, `installer.MaxManagedFileBytes` 4 MiB, `skills.MaxSkillReadBytes`, `gitutil.DefaultMaxStdoutBytes` 64 MiB, `gitutil.DefaultMaxStderrBytes` 4 MiB). Stream large diffs via `gitutil.DiffToWriter` + `gitutil.LimitedBuffer` (canceling on overflow) and cap symlink/symref hops (`maxSymlinkHops`, `maxSymrefHops`).
- **Linear-Time Scanning & Low-Allocation Hot Paths:** Compile RE2 `regexp` patterns once at package init (never inside file/line loops); keep `hooks guard` under `<10ms` with monotonic `O(N)` checks; reuse compiled `gitutil.BlockedGlobMatcher` instances; assemble multi-line strings with `strings.Builder`/`bytes.Buffer`; cache timezones in `timeutil.locationCache`; verify zero races under `go test -race`.
- **Syscall & Cross-Platform Safety:** Retry `EINTR` on raw POSIX syscalls (`open`, `statfs`), guard `st.Bsize <= 0` and integer overflow in disk checks, mirror Unix containment/reparse hardening across `*_windows.go` siblings, and verify zero stray files leak in `install-global --mode copy` outside the 7-entry `antigravityPluginAssets` allowlist (`plugin.json`, `.claude-plugin`, `rules`, `skills`, `assets`, `hooks.json`, `hooks`).

## Testing & Verification Idioms

- **Table-Driven In-Process CLI & Systems Tests:** Author `t.Run` table-driven tests using `t.TempDir()`, `t.Helper()`, `cli.NewApp(&stdout, &stderr)`, and `cli.Run` with injected `SyncDriftChecker`, fake runners, and deterministic `Now`/`HomeDir`/`Env`/`Platform` overrides.
- **Negative Security & Cross-OS Coverage:** Pin traversal (`..`), intermediate/leaf symlinks, trailing `/` and `/.` on symlink leaves, symlink loops, non-blocking FIFO rejection (`*_unix_test.go`), oversize file rejection, NUL-byte paths, Windows extended/drive-relative/junction/DOS-device paths, git ref option injection, CWD decoy binary blocking, stdout/stderr overflow cancellation, and pre-emission secret redaction.
- **Mandatory Contract & Parity Suites:** Keep these contract tests green and extended for any new command, key, language, harness, or security primitive:
  - `internal/cli/config_matrix_contract_test.go` and `internal/cli/orchestration_mode_contract_test.go`
  - `internal/cli/language_parity_contract_test.go` (`TestUniversalLanguageParityContract`) and `internal/cli/harness_parity_contract_test.go` (`TestUniversalHarnessParityContract`)
  - `internal/cli/security_invariants_contract_test.go` (`TestSecurityAndGitInvariantsContract`) and `embed_test.go`
  - Keep `docs/tests.md` in strict 1:1 `### <file>` parity (`stewardkit check-tests`), zero test figures/counts in Markdown (`bar.no_test_figures_in_docs = true`), and zero doc-reading tests (`tests.check_doc_readers = true`).
- **Required Verification Commands (matching `.github/workflows/ci.yml`):**
  ```sh
  go mod verify
  go vet ./...
  go run ./tools/bump-version --check
  go test -race -count=1 -timeout 5m ./...
  ```
  Cross-OS static release builds (`darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, `windows/amd64`, `windows/arm64`):
  ```sh
  for target in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
    goos="${target%/*}"; goarch="${target#*/}"
    CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go vet ./...
    CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath -o /dev/null ./cmd/stewardkit
  done
  ```
  Dogfood CLI gates:
  ```sh
  stewardkit check-tests --json
  stewardkit sync --check --json
  stewardkit check-bar --json
  stewardkit doctor --allow-missing-specialists --json
  ```

## Workflow & Bar Guardrails

- **Hard Bans & Governance Fidelity:** Never allow Lead to edit repo files or run mutating git/PR commands when subagents are active (`subagents`, or `auto` with subagents), and never fabricate delegation in `single-agent`/fallback mode. Never push any post-sweep code or test edit without a fresh re-sweep (`stewardkit sweep-prep` + fresh read-only re-review), never skip independent triage or Round 2+ pre-commit fix-verification triage (`stewardkit sweep-prep --pre-commit`), re-read `steward-orchestrate`, `steward-sweep`, and the active `coordinator` `SKILL.md` on Turn 0, after compaction, and on new branches (Hard Ban #4), require whole-class sibling sweeps with `Sibling-Class Coverage Table` + `--siblings-checked <N>` (Hard Ban #5), never edit `docs/intent.md` (`bar.protected_files`) unapproved, never weaken safety guards, never force-push, and never stage `git.blocked_staged_globs`.
- **Pre-Write Gate, Protected Globs & Ratchets:** Pause for an owner check-in before creating new packages/subsystems, adding dependencies to `go.mod`, or touching Hard-Blocker territory. Honor `bar.blocked_new_globs` and `bar.ratchet_no_growth_globs` (override only via explicit owner approval with `--allow-protected` / `STEWARDKIT_ALLOW_PROTECTED=1`).
- **Rolling Release Branch Targeting (`AGENTS.md`):** Target `release/next` for all releasable PRs (`cmd/`, `internal/`, `embed.go`, `embed_test.go`, `go.mod`, `go.sum`, `install.sh`, `install.ps1`, skills, rules, manifests, docs, tests, `.stewardkit.toml`). Target `main` only for non-releasable maintenance PRs (`.github/**` except Copilot instructions, `tools/`, `scripts/`, `docs/nits/`, `docs/findings.md`). Releases are cut exclusively via `.github/workflows/release.yml` after a clean full-release-scope (`main..HEAD`) independent security audit (`0 Critical | 0 High | 0 Medium | 0 Low`).
- **The Bar, Spec Fidelity, Class Fixes, & Doc Sync:** Enforce the 7-item Bar against `docs/intent.md` and any active `## Architect Spec Contract` (escalating spec deviations via `file:line` to Coordinator → `architect` `v2` rather than silently altering contracts), and route non-Bar polish to `docs/nits/<category>.md` via `stewardkit nits add`. Pin every discovered bug class with a failing regression test first and fix all sibling POSIX/Windows and package call sites in one round. Sync `docs/how-it-works.md`, `docs/configuration.md`, `README.md`, and `docs/tests.md` in the same change set, and preserve the `generated_at` body-only hard rule whenever maintaining specialist skills.
