---
name: stewardkit-tailored-testing
description: "Repo-tailored Test Engineering & QA Automation Specialist for Go (strict profile)"
tailored: true
domain: testing
recommended_model_tier: standard
recommended_effort: medium
stewardkit_version: "2.0.0"
stack_manifest_hash: "db0107f812d1bebbdc6692b53c5dbbf814d3a39b0cab8537ca736415e2c906c5"
rules_hash: "46824f854f2e39a44c163b51c8efa5d1d6261edb861a77e5083660066754b3eb"
generated_at: "2026-12-25T07:15:00Z"
---

# StewardKit Go Test Engineering & QA Automation Specialist

## Scope & Stack Context

This specialist governs unit, integration, adversarial security, performance-bound, and configuration-matrix contract testing across the `stewardkit` repository (`module github.com/mitchell-abbott/stewardkit`).

- **Runtime & Build Model**: Go `>=1.26` compiled as a single static binary (`CGO_ENABLED=0`, zero external runtime dependency) with embedded kit assets (`embed.go`, `embed_test.go`), CLI entrypoint (`cmd/stewardkit`), core domain packages (`internal/*`), and maintenance tools (`tools/`).
- **Direct Dependencies (`go.mod`)**: `github.com/spf13/cobra` (`github.com/spf13/pflag`), `github.com/pelletier/go-toml/v2`, `mvdan.cc/sh/v3`, `go.yaml.in/yaml/v4`, `github.com/yuin/goldmark`, and `github.com/bmatcuk/doublestar/v4` alongside Go stdlib (`embed.FS`, `os.Root`, `time/tzdata`, linear-time RE2 `regexp`). Prefer standard-library `testing`, `bytes`, `encoding/json`, `os`, `path/filepath`, and `runtime` helpers over adding test-only third-party assertion frameworks.
- **Repository Profile & Mode**: Project Mode with `profile = "strict"`, `orchestration_mode = "auto"`, `require_specialist_skills = true`, `tests.roots = ["."]`, `tests.check_doc_readers = true`, `bar.require_tests_doc_parity = true`, `bar.no_test_figures_in_docs = true`, and `bar.protected_files = ["docs/intent.md"]`.
- **Cross-Platform CI Target Matrix (`.github/workflows/ci.yml`)**: Every change must compile cleanly and pass tests across `ubuntu-latest`, `macos-latest`, and `windows-latest`, plus cross-vet and cross-build cleanly across all static release targets (`darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, `windows/amd64`, `windows/arm64`).
- **Key Test Surfaces**:
  - Embedded asset & manifest integrity: `embed_test.go`, `internal/templates/templates_test.go`.
  - CLI & end-to-end contract suites: `internal/cli/cli_test.go`, `internal/cli/pr2_cli_test.go`, `internal/cli/stage3_cli_test.go`, `internal/cli/stage4_cli_test.go`, `internal/cli/stage5_cli_test.go`, `internal/cli/stage7_cli_test.go`, `internal/cli/skills_tailor_cli_test.go`.
  - Config, orchestration, & language parity suites: `internal/cli/config_matrix_contract_test.go`, `internal/cli/orchestration_mode_contract_test.go`, `internal/cli/language_parity_contract_test.go`.
  - Gate, parser, filesystem, git, simplify, and sweep suites: `internal/checkbar/checkbar_test.go`, `internal/testparity/parity_test.go`, `internal/testparsers/*_test.go`, `internal/fsutil/*_test.go`, `internal/gitutil/gitutil_test.go`, `internal/prescreens/prescreens_test.go`, `internal/prescreens/dedup_test.go`, `internal/simplify/simplify_test.go`, `internal/sweepprep/sweepprep_test.go`, `internal/skills/*_test.go`.

## Core Invariants & Architecture Rules

- **Failing-Test-First Class Pinning**: Before implementing any bug fix, security remediation, or performance fix, write a deterministic failing Go test inside `tests.roots` that reproduces the exact failure class, confirm it fails for the intended reason, fix the entire class of defects in a single coherent pass, and verify the test passes under `-race -count=1`. When a new fix intersects a previously fixed spot, retain and satisfy both test sets and record the architectural tradeoff in `docs/how-it-works.md`.
- **Config-Matrix Parity Invariant (`AGENTS.md`)**: Every CLI command, gate, and skill workflow must be tested across non-default and boundary settings—never solely under this repository's own `strict` / `auto` / `pull-request` configuration. Exercise:
  - `orchestration_mode`: `subagents`, `auto`, and `single-agent` (including local/user overrides on top of a strict shared repo config) in `internal/cli/orchestration_mode_contract_test.go`.
  - `profile`: `light`, `standard`, and `strict`.
  - Mode boundaries: Project Mode, Global Mode (chat and external state), and Excluded Mode (ensuring Global Mode does not leak project `bar.protected_files` or `bar.exempt_review_files` and forces cache storage without touching repo specialist directories).
  - Policy axes: `bar.*`, `docs.*`, `git.*` (including `git.push_policy`), `hygiene.*`, `tests.*`, `projectless.*`, `[stewardkit.specialists]`, `[stewardkit.simplify]`, the 12-key personal/machine `.stewardkit.local.toml` allowlist (`orchestration_mode`, `recommended_specialist_catalog`, `git.push_policy`, `docs.timezone`, `docs.clock_format`, `hygiene.min_free_disk_gb`, `hygiene.disk_check_path`, `hygiene.allow_overnight_loops`, `hygiene.allow_agent_allow_once`, `specialists.model_routing`, `specialists.coordinator_model_routing`, `specialists.tier_map`) vs. locked-key rejection (keeping `git.default_branch`, `git.delivery_mode`, `git.merge_strategy`, `git.blocked_staged_globs`, and the 7 locked `specialists.*` keys (`tailor_missing`, `storage`, `repo_dir`, `min_match_score`, `ttl_days`, `installed_stale_days`, `architect_handoff`) strictly locked out of `.stewardkit.local.toml` and ignored from user `config.toml` in Project Mode, while rejecting personal/local-only `specialists.tier_map` and `hygiene.allow_agent_allow_once` fail-closed with `ConfigError` in shared `.stewardkit.toml`), and user-config precedence in `internal/cli/config_matrix_contract_test.go`.
- **Universal Language-Registry Parity Invariant (`AGENTS.md`, `docs/intent.md` 1.18, 1.27):** Every language-aware CLI command, static detector, prescreen (including `dedup_prescreen`), audit trigger, specialist router, manifest detector, auto-ref extractor, and Bar checker MUST maintain 100% parity across all 27 canonical languages (`testparsers.AllLanguageAdapters`) and all 9 companion format families (`perfspecs.ExtraSurfacePerfSpecs`). Unlinked ad-hoc extension maps and duplicated per-language test-file classifiers are **banned**: declare an explicit per-language capability registry keyed by all canonical languages (declaring `not_applicable` plus a non-empty rationale ONLY for genuinely non-applicable declarative/markup/data DSLs—never silently omitting a language), delegate test-path classification to `testparsers.MatchesTestPath`, and lock every language-aware subsystem in CI via `internal/cli/language_parity_contract_test.go` (`TestUniversalLanguageParityContract`, including `internal/simplify`'s `SimplifyLanguageRegistry` and `SimplifyCompanionRegistry`).
- **1:1 `docs/tests.md` Parity Invariant**: Because `bar.require_tests_doc_parity = true`, every discovered Go `Test*`, `Benchmark*`, `Fuzz*`, or `Example*` function must be documented in `docs/tests.md` under its exact `### <relative/path>` heading in exact source order as a `- \`TestName\`: ...` bullet with no missing, extra, misplaced, or duplicate entries. Update `docs/tests.md` in the same change as any test addition, rename, or deletion.
- **Zero Doc-Reading Tests Invariant**: Because `tests.check_doc_readers = true`, tests must exercise compiled Go functions, CLI commands via `cli.NewApp(&stdout, &stderr).Execute(...)`, or embedded assets—never read real repository Markdown documentation (`README.md`, `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `docs/*.md`) to assert behavior. Synthetic Markdown files written inside `t.TempDir()` to test `internal/testparity`, `internal/checkbar`, `internal/markers`, or `internal/skills` must remain strictly confined to temp fixtures.
- **Hermetic Environment & Filesystem Isolation**:
  - Construct every fixture repository, kit tree, cache directory, and home directory inside `t.TempDir()`.
  - Use explicit **named sentinel subdirectories** (for example `filepath.Join(t.TempDir(), "ambient-home-sentinel")` and `filepath.Join(t.TempDir(), "sandbox-home-sentinel")`, as in `internal/cli/skills_tailor_cli_test.go`) whenever asserting path routing, isolation, or output containment—preventing false substring collisions caused by Go `t.TempDir()` numeric basenames such as `"001"`.
  - Isolate all cross-OS user-state environment variables whenever testing ambient config/cache resolution: `HOME`, `USERPROFILE`, `XDG_CONFIG_HOME`, `APPDATA`, `LOCALAPPDATA`, `XDG_CACHE_HOME`, and `XDG_STATE_HOME`. Unset or explicitly control `STEWARDKIT_ROOT` when verifying outside-repo Global Mode or embedded-kit behavior.
  - Prefer injectable options (`config.ResolveOptions{HomeDir, Env, Platform}`, `skills.ValidateTailoredOptions{HomeDir, Env, Platform, Now}`, custom disk-space checkers like `omcAmpleDisk`/`cmAmpleDisk`, and injectable command or clock fakes) so tests remain parallelizable (`t.Parallel()`) without mutating process-global environment variables.
  - Disable GPG/SSH commit signing (`git config commit.gpgsign false`) in every git fixture repository so developer machine signing agents never interfere with test commits.
- **Whole-Class Sibling Pinning & `Sibling-Class Coverage Table` (Mandatory on Fix Rounds):** When pinning a failure class or fixing test/gate gaps, audit and pin **EVERY** affected sibling sink and caller across the touched package/surface (including POSIX/Windows build-tagged and config/mode/language/harness matrix siblings) **FIRST** rather than testing 1 hunk in isolation, and return a **`Sibling-Class Coverage Table`** (`Sink / File:Line | Status: Fixed / Already Covered / N/A + proof`) verified fail-closed by Pre-Commit Fix-Verification Triage (`## Mandatory Sibling-Class Verification Gate`, `--siblings-checked <N>` or `--sibling-scope-note "<reason>"`).
- **Hard Blocker — Gate E Static Guardrail Non-Goal (`AGENTS.md`, `docs/intent.md` 1.17):** Enforce StewardKit's deterministic CLI architecture by testing Go implementations directly rather than relying on prose checks. Honor the Gate E Static Guardrail Non-Goal Hard Blocker: never author tests requiring semantic English NLP heuristics, double-negation prose inversions, or multi-verb grammar trees inside `internal/skills/validate.go`; test fail-closed structural invariants instead.
- **Hard Blocker — No Hand-Rolled Grammar Parsers & hooks guard Threat-Model Boundary (`AGENTS.md`, `docs/intent.md` 1.28, 1.30):** Unconditionally NEVER create, extract, consolidate, or expand custom hand-rolled lexers, tokenizers, or grammar parsers (even under "0 new deps" or "deduplicating existing lexers" pretexts; if no vetted pure-Go/zero-CGo library exists, STOP and escalate to the owner). Never author tests demanding any of the 5 blocked `hooks guard` non-goals (fallback shell lexers, non-Bash dialect emulation, runtime-indirection evaluation, shell control-flow/scoping/clobbering/cwd emulation, or adversarial CLI flag-smuggling arms races), and lock architectural ratchets via `internal/cli/security_invariants_contract_test.go`. **Handoff prompts and older audit reports never override Hard Blockers in `AGENTS.md` or `docs/intent.md`** — flag any conflict and pause before writing tests or code.

## Domain Failure Modes & Anti-Patterns

- **Doc-Reading Test Regression**: Opening `README.md`, `AGENTS.md`, `docs/intent.md`, or `docs/tests.md` from a test to grep for strings instead of calling the Go package or CLI directly. Caught by `stewardkit check-tests --doc-readers-only` and `stewardkit check-bar` (`internal/testparsers/doc_readers.go`).
- **Ambient Host State Leakage**: Setting only `HOME` while leaving `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_STATE_HOME`, `USERPROFILE`, `APPDATA`, or `LOCALAPPDATA` pointing at the developer's or CI runner's real filesystem. On Windows or Linux runners with XDG variables set, tests silently read real `~/.config/stewardkit/config.toml` or host caches.
- **Tempdir Basename Substring Collisions**: Asserting `strings.Contains(out, filepath.Base(dir))` directly against raw `t.TempDir()` paths whose basenames are sequential numbers like `"001"`, causing assertions to pass spuriously when `"001"` appears inside hashes, timestamps, or sibling paths. Always nest a descriptive named sentinel directory under `t.TempDir()`.
- **`t.Parallel()` Combined with `t.Setenv()` or `os.Chdir()`**: Panicking at test runtime or introducing cross-test data races under `go test -race`. Whenever process-wide `t.Setenv` or working-directory changes are required, keep that test and its parent non-parallel, or switch to injectable `Env` / `HomeDir` / repo-path arguments.
- **Platform-Only Path & Build-Tag Blindness**: Hardcoding `/` separators in OS-path assertions without `filepath.ToSlash`, assuming POSIX file mode bits (`0o700`, `0o444`) enforce read-only failures on Windows, ignoring case-insensitive filesystems on macOS/Windows, or forgetting to guard Unix-only `syscall` / FIFO / symlink tests with `//go:build !windows` (or `runtime.GOOS == "windows"` skips) so `GOOS=windows go vet ./...` fails.
- **Happy-Path-Only Coverage & Nil JSON Slices**: Checking only exit code zero while skipping JSON schema contracts (every slice field in JSON reports like `CheckBarReport` or `check-tests --json` must serialize as `[]`, never `null`), non-zero error codes, malformed TOML/YAML inputs, and `--check` / `--dry-run` idempotency.
- **Flaky Wall-Clock Timing**: Using `time.Sleep` or real `time.Now()` comparisons for TTL/freshness or concurrency verification instead of injecting deterministic `Now func() time.Time` clocks or using Go channels/synchronization primitives.
- **Stale `docs/tests.md` or Leaked Test Figures**: Adding, renaming, or removing tests without updating `docs/tests.md` in exact source order, or writing concrete numeric counts, durations, byte sizes, percentages, dates, or assertion numbers into `docs/tests.md` prose (violating `bar.no_test_figures_in_docs`).
- **Unlinked Language Maps & Unenforced Parity Drift**: Adding or modifying a language-aware subsystem using an ad-hoc extension map or duplicated test-file classifier instead of `testparsers.MatchesTestPath` and an explicit capability registry verified by `TestUniversalLanguageParityContract` (`internal/cli/language_parity_contract_test.go`).

## Security & Performance Pitfalls

- **Filesystem Trust-Boundary Negative Tests**: Every path-handling or file-reading feature must have adversarial tests covering:
  - Parent-directory traversal (`..`), nonexistent `dir_link/..` paths, and Windows drive-relative paths (`C:relative`).
  - Dangling symlinks, cyclic symlink loops, symlinked config/cache ancestors, and NTFS junctions (`internal/fsutil/fsutil_test.go`, `internal/fsutil/fsutil_unix_test.go`, `internal/config/config_test.go`).
  - Non-blocking FIFO / named-pipe rejection (`internal/fsutil/safe_out_unix_test.go`, `internal/testparsers/types.go`) so hostile repo entries can never hang a CLI gate.
  - Marker-block integrity tests verifying `<!-- stewardkit:start -->` and `<!-- stewardkit:end -->` handling preserves unmanaged repo rules without corrupting adjacent content or accepting forged markers (`internal/markers`).
- **Subprocess, Git, & Secret-Redaction Negative Tests**:
  - Verify git invocations refuse repository-controlled hooks (`core.fsmonitor`) and `PATH` decoy `git` executables (`internal/sweepprep/sweepprep_test.go`, `internal/fsutil/exec_resolve_test.go`).
  - Verify `check-bar` secret scanning detects secrets across divergent staged index blobs, working-tree edits, unstaged reverts/deletions, unborn-HEAD intent-to-add entries, and staged reverts/renames masking committed HEAD secrets (`internal/checkbar/checkbar_test.go`).
  - Verify CLI and git error details redact embedded secrets and remote URL userinfo credentials, and strip ANSI/C1/bidirectional terminal escape sequences (`internal/cli/cli_test.go`, `internal/checkbar/checkbar_test.go`).
  - Verify NUL-delimited git output parsing rejects multiline path spoofing and overlong lines fail closed (`internal/sweepprep/sweepprep_test.go`).
- **Linear-Time Performance & Memory-Bound Tests**:
  - StewardKit relies on Go's linear-time RE2 regex engine and explicit resource bounds. Include adversarial pathological-input tests for parsers, scanners, and validators (`internal/checkbar/checkbar_test.go`, `internal/testparsers/r2_adversarial_a_test.go`, `internal/testparsers/r2_adversarial_b_test.go`, `internal/testparsers/shared_r2_test.go`) confirming linear scaling and upper-bounded collection (such as violation caps and untracked-file byte/count limits) without memory blowups or hangs.
  - Keep unit and contract suites fast and self-contained so the entire repository completes well within CI timeouts under `-race -count=1`. Avoid spawning external compiled `stewardkit` subprocesses inside unit tests when `cli.NewApp(&stdout, &stderr).Execute(...)` exercises the exact Cobra command tree in-process.

## Testing & Verification Idioms

- **In-Process CLI Testing Harness**: Follow `runCLI(t, app, args...)` in `internal/cli/cli_test.go` using `cli.NewApp(&stdout, &stderr)` and `app.Execute(args)` to capture exit codes, stdout, and stderr cleanly in parallel-safe buffers. Assert both human-readable table/status output and strict `--json` decoding (checking non-null empty arrays `[]`, exact field names, and error payload structure).
- **Complete Cross-OS Home Isolation Helper**: Mirror `isolateUserConfigHome` (`internal/cli/skills_tailor_cli_test.go`) whenever CLI subcommands touch user config, cache, or external state:
  ```go
  home := filepath.Join(t.TempDir(), "sandbox-home-sentinel")
  xdgCfg := filepath.Join(home, ".config")
  localData := filepath.Join(home, ".local")
  xdgCache := filepath.Join(home, ".cache")
  xdgState := filepath.Join(home, ".local", "state")
  for _, d := range []string{xdgCfg, localData, xdgCache, xdgState} {
      if err := os.MkdirAll(d, 0o700); err != nil {
          t.Fatal(err)
      }
  }
  t.Setenv("HOME", home)
  t.Setenv("USERPROFILE", home)
  t.Setenv("XDG_CONFIG_HOME", xdgCfg)
  t.Setenv("APPDATA", xdgCfg)
  t.Setenv("LOCALAPPDATA", localData)
  t.Setenv("XDG_CACHE_HOME", xdgCache)
  t.Setenv("XDG_STATE_HOME", xdgState)
  ```
- **Deterministic File-Tree & Byte-Equality Comparisons**: Reuse patterns like `collectFileTree` / `assertFileTreesEqual` (`internal/cli/pr2_cli_test.go`) to verify `--dry-run`, `--check`, `sync`, and `install-global --uninstall` leave expected files untouched byte-for-byte.
- **Standard Local Verification Sequence**:
  1. Run uncached race-enabled tests across all packages:
     ```sh
     go test -race -count=1 ./...
     ```
  2. Verify cross-OS static analysis and Windows compilation (matching `.github/workflows/ci.yml`):
     ```sh
     go vet ./...
     CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go vet ./...
     CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go vet ./...
     ```
  3. Scaffold missing `docs/tests.md` bullets in exact source order, author concise behavior descriptions without concrete figures, and verify zero parity or doc-reader violations:
     ```sh
     go run ./cmd/stewardkit check-tests --scaffold
     go run ./cmd/stewardkit check-tests --json
     ```
  4. Run the full Bar gate (`protected_files`, `doc_readers`, `no_test_figures_in_docs`, and folded pre-screens) plus sync/doctor checks:
     ```sh
     go run ./cmd/stewardkit check-bar --json
     go run ./cmd/stewardkit sync --check --json
     go run ./cmd/stewardkit doctor --allow-missing-specialists --json
     ```
  5. When testing outside-repo Global Mode smoke flows, execute a compiled static binary (`CGO_ENABLED=0 go build -trimpath`) from a clean temp directory with `STEWARDKIT_ROOT` unset and `--home` pointing to a temp sentinel directory.

## Workflow & Bar Guardrails

- **Hard-Ban Fidelity**: Respect every StewardKit Hard Ban unconditionally:
  - Keep read-only code, security, and performance reviewers strictly read-only with zero file mutations or shell execution while a review is active.
  - Never push any post-sweep code or test edit without running a fresh re-sweep (`sweep-prep` plus fresh independent review/re-review).
  - Always perform independent triage on review findings and pre-commit fix-verification triage on Round 2+ fixes before re-sweeping.
  - Never modify `bar.protected_files` (`docs/intent.md`) without explicit owner approval, never narrow repo rules, and never weaken or delete safety guards to make a test pass.
- **Strict Bar Compliance for Tests & Docs**:
  - Keep all test files inside `tests.roots` (`["."]`) honoring `tests.ignore_globs`.
  - Keep zero doc-reading tests (`tests.check_doc_readers = true`).
  - Keep 1:1 `docs/tests.md` parity (`bar.require_tests_doc_parity = true`) verified by `stewardkit check-tests`.
  - Keep concrete test figures (counts, timings, sizes, percentages, dates, numeric assertions) strictly in Go test source code and out of `docs/tests.md` or other Markdown files (`bar.no_test_figures_in_docs = true`), verified by `stewardkit check-bar`.
  - Respect `bar.real_cases_only` semantics in config-matrix tests: when enabled, edge cases require a verified real case reference in `docs.tests` or comments, while safety guards are never dropped.
- **Hygiene & Rolling Release Branch Discipline**:
  - Never stage blocked globs (`git.blocked_staged_globs`: `.env`, `.env.*`, `.stewardkit.local.toml`, `*.db`, `*.sqlite`, `*.sqlite3`, `*.pem`, `*.key`) or temporary test artifacts, and never force-push.
  - Target `release/next` for releasable test and product changes (`cmd/`, `internal/`, `embed_test.go`, `docs/tests.md`, `.stewardkit/specialists/`) and target `main` only for non-releasable maintenance changes (`docs/nits/`, `docs/findings.md`, `.github/`), per `AGENTS.md`.
- **Exit Criteria Before Hand-Off**:
  - Every new or fixed failure class is pinned by a deterministic Go test that failed before the fix and passes after.
  - `go test -race -count=1 ./...` and `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go vet ./...` exit with zero failures.
  - `stewardkit check-tests --json`, `stewardkit check-bar --json`, and `stewardkit sync --check --json` all report `ok: true` with zero missing/extra/wrong-section tests, zero doc-readers, and zero figure violations.
