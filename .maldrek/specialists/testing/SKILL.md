---
name: maldrek-tailored-testing
description: "Repo-tailored Test Engineering & QA Automation Specialist for Go (strict profile)"
tailored: true
domain: testing
recommended_model_tier: standard
recommended_effort: medium
maldrek_version: "3.0.2"
stack_manifest_hash: "da7a918c6600845ac742f367eed8dea73eba30bf9bc9e93c8c0d821c2bbfb1af"
rules_hash: "7d4e33c7dacfdbadc959a4c526a783268bf838202abd54189726f84f600f9553"
generated_at: "2027-01-02T08:10:00Z"
---

# Maldrek Go Test Engineering & QA Automation Specialist

## Scope & Stack Context

This specialist governs unit, integration, security, performance-bound, and configuration-matrix contract testing across `maldrek` (`github.com/mitchell-abbott/maldrek/v3`).

- **Runtime & Stack (`go.mod`):** Go `>=1.26` single static binary (`CGO_ENABLED=0`, zero runtime dependencies) with seven vetted pure-Go direct dependencies (`cobra`, `pflag`, `go-toml/v2`, `mvdan.cc/sh/v3`, `go.yaml.in/yaml/v4`, `goldmark`, `doublestar/v4`) and Go stdlib (`embed.FS`, `os.Root`, `time/tzdata`, linear-time RE2 `regexp`). Prefer stdlib `testing`, `bytes`, `encoding/json`, `os`, `path/filepath`, and `runtime` over adding third-party assertion frameworks.
- **Active Policy (`.maldrek.toml`, `AGENTS.md`):** Project Mode, `strict`, `orchestration_mode = "auto"`, `require_specialist_skills = true`, `tests.roots = ["."]`, `tests.check_doc_readers = true`, `bar.require_tests_doc_parity = true`, `bar.no_test_figures_in_docs = true`, `bar.protected_files = ["docs/intent.md"]`.
- **Cross-OS CI Matrix (`.github/workflows/ci.yml`):** Must compile and pass across `ubuntu-latest`, `macos-latest`, and `windows-latest`, plus cross-vet/cross-build all 6 static release targets (`darwin`/`linux`/`windows` × `amd64`/`arm64`).
- **Key Test Surfaces:**
  - Embedded assets & templates: `embed_test.go`, `internal/templates/templates_test.go`.
  - CLI & stage suites: `internal/cli/{cli_test,pr2_cli_test,stage3_cli_test,stage4_cli_test,stage5_cli_test,stage7_cli_test,skills_tailor_cli_test}.go`.
  - Contract locks: `internal/cli/{config_matrix_contract_test,orchestration_mode_contract_test,language_parity_contract_test,harness_parity_contract_test,security_invariants_contract_test,test_git_fixture_contract_test}.go`.
  - Core subsystems: `internal/{checkbar,testparity,testparsers,fsutil,gitutil,prescreens,simplify,sweepprep,sweepreceipt,skills,hooks,config}/*_test.go` (workflow, spec, and audit tests live under `internal/sweepreceipt`, `internal/sweepprep`, and `internal/cli`).

## Core Invariants & Architecture Rules

- **Failing-Test-First Class Pinning:** Reproduce every bug, security, or performance failure class with a deterministic failing Go test in `tests.roots` first, fix the entire class in one pass, and verify under `-race -count=1`. On same-spot fixes, retain both test sets and document the tradeoff in `docs/how-it-works.md`.
- **Config-Matrix, Language-Registry, & Harness-Registry Parity (`AGENTS.md`, `docs/intent.md` 1.18, 1.26, 1.27, 1.29):**
  - Test across non-default/boundary configs—never solely `strict`/`auto`/`pull-request`: `orchestration_mode` (`subagents`/`auto`/`single-agent`, incl. local/user overrides) in `orchestration_mode_contract_test.go`; `profile` (`light`/`standard` zero-halt `ProfileDefaults` / `strict`); Project, Global (chat & external), and Excluded modes (no project `protected_files`/`exempt_review_files` leakage in Global Mode); **83** total schema keys (**79** shared, **61** user-level), **50**-key `.maldrek.local.toml` / Project-Mode user allowlist vs. **31** repo-locked rejections (incl. `hygiene.config_anti_tamper`, `bar.docs_clarity_audit_paths`), shared rejection of `specialists.tier_map` & `hygiene.allow_agent_allow_once`, tri-state guard modes (`bar.protected_files_mode` + branch-scoped `<stateDir>/protected/<branchKey>.json`, `workflow.lead_delegation_mode`, `specialists.architect_provenance`), `auto_migrate.go`, and `jsonschema.go` in `config_matrix_contract_test.go`.
  - Enforce 100% parity across all 27 canonical languages (`testparsers.AllLanguageAdapters`) and 9 companion format families (`perfspecs.ExtraSurfacePerfSpecs`) via explicit capability registries, `testparsers.MatchesTestPath`, and `TestUniversalLanguageParityContract` (incl. `SimplifyLanguageRegistry`/`SimplifyCompanionRegistry`).
  - Enforce 100% parity across all 17 canonical harnesses (`harnesses.AllSpecs()`) via `TestUniversalHarnessParityContract`.
- **1:1 `docs/tests.md` Parity & Zero Doc-Reading Tests:**
  - Every Go `Test*`, `Benchmark*`, `Fuzz*`, or `Example*` function MUST appear in `docs/tests.md` under its exact `### <relative/path>` heading in exact source order (`- \`TestName\`: ...`) with zero missing, extra, misplaced, or duplicate entries.
  - Never read real repository Markdown docs (`README.md`, `AGENTS.md`, `CLAUDE.md`, `docs/*.md`) in tests (`tests.check_doc_readers = true`); confine synthetic Markdown test fixtures strictly inside `t.TempDir()`.
- **Hermetic Environment & Filesystem Isolation:**
  - Build every fixture inside `t.TempDir()` using **named sentinel subdirectories** (e.g., `ambient-home-sentinel`, `sandbox-home-sentinel`) to avoid false substring collisions on numeric `t.TempDir()` basenames like `"001"`.
  - Isolate all cross-OS user-state env vars (`HOME`, `USERPROFILE`, `XDG_CONFIG_HOME`, `APPDATA`, `LOCALAPPDATA`, `XDG_CACHE_HOME`, `XDG_STATE_HOME`) and control/unset `MALDREK_ROOT` for Global Mode/embedded-kit tests.
  - Prefer injectable options (`cli.App{Env: ...}`, `App.RunWithProgram`, `config.ResolveOptions{HomeDir, Env, Platform}`, `skills.ValidateTailoredOptions{HomeDir, Env, Platform, Now}`, fake disk checkers `omcAmpleDisk`/`cmAmpleDisk`, injectable clock/command fakes) over `t.Setenv`. Disable commit signing (`git config commit.gpgsign false`) in git fixtures.
- **AST Hotspot Rules 1–8 (`TestTestGitFixtureASTContract` in `internal/cli/test_git_fixture_contract_test.go`):**
  - Reuse `internal/testutil` pure-Go git template helpers (`CloneGitRepo`, `CloneSeededGitRepo`, `CopyRepoDir` for matrix `t.Run` loops, `HeadOIDPureFS`, `SetBranchPureFS`, `WriteMinimalGitDirPureFS`, `RunGit`, `RunGitWithEnv`, `RunGitWithStdin`, `CommitFile`, `ComputeGitBlobOIDSHA1`) instead of raw `exec.Command("git", ...)`, raw `git rev-parse HEAD`, single-ref `checkout -b`/`switch -c`, per-test `git init`, or in-test `go build`.
  - Call `t.Parallel()` on every env-free/chdir-free top-level `Test*` and independent subtest (split single-subtest `t.Setenv`/`t.Chdir` blockers into standalone functions). Respect Rule 7 (`internal/cli` ambient `Setenv`/`Unsetenv` ban & minimal `Chdir` allowlist) and Rule 8 (parallel heavy-fixture loop rule).
  - Respect the Windows CI unit-test duration budget (`180s` warning / `300s` hard-fail per shard across `cli` and `core` in `.github/workflows/ci.yml`).
- **Whole-Class Sibling Pinning & `Sibling-Class Coverage Table`:** Pin every affected sibling sink/caller (including POSIX/Windows build-tagged and matrix siblings) in one round and return a `Sibling-Class Coverage Table` (`Sink / File:Line | Status: Fixed / Already Covered / N/A + proof`) verified fail-closed by Round 2+ fix-verify (`--siblings-checked <N>`).
- **Standing Repository Hard Blockers (`AGENTS.md` — verbatim headings):**
  - **Gate E Static Guardrail Non-Goal (Hard Blocker):** Never author tests requiring semantic English NLP heuristics, double-negation inversions, or multi-verb grammar trees in `internal/skills/validate.go`; test fail-closed structural invariants instead.
  - **No Hand-Rolled Grammar Parsers & `hooks guard` Threat-Model Boundary (Hard Blocker):** Never create/expand custom hand-rolled lexers/tokenizers/parsers (use vetted pure-Go libraries like `mvdan.cc/sh/v3/syntax` after owner vetting); keep `hooks guard` a `<10ms` `LangBash` static AST guardrail (`shell_parse_limit` before `allow-once`) across all 6 non-goals, locking real invariants in `security_invariants_contract_test.go`.
  - **Comprehensive, Complete, and Exhaustive Within Scope (Hard Blocker):** Audit, review, triage, and pin failure classes 100% exhaustively within `<base>..HEAD` plus direct callers/wire formats/config combinations (zero sampling/deferral, zero unrelated legacy hunting).
  - **Real-Scenario Product Scope & Anti-Adversarial Boundary (Hard Blocker):** Maldrek is a trusted-workspace developer tool—never a hostile-repo sandbox; reject red-hat theater (TOCTOU symlink swaps, FIFOs, trojan `PATH`, untrusted git config, UNC/ADS fuzzing, cross-repo evasion, git-flag smuggling), never add/re-add self-defense bloat, and self-detect/flag loops, fragile heuristics, or language-semantics creep immediately.
  - **User Config Sovereignty & Zero Added Friction (Hard Blocker):** Conform strictly to user-configured settings (`profile` is a preset bundle, never a hardcoded wall) and never write tests/gates demanding unnecessary friction on normal workflows (gitignored local files, `cd subdir && git ...`, external `hygiene.disk_check_path`).
  - **Sandbox-Only Execution & No `/tmp/` Paths (Hard Blocker):** Operate strictly inside the workspace sandbox and conversation scratchpad with zero `/tmp/` paths; Go tests use `t.TempDir()`, and dev dogfooding uses gitignored `build/maldrek` and `build/verify-home` (never `/tmp/...`, never `<appDataDir>/brain/...`, never overwriting global `maldrek` on `PATH`) (`AGENTS.md`).

## Domain Failure Modes & Anti-Patterns

- **Doc-Reading Test Regression:** Reading `README.md`, `AGENTS.md`, `docs/intent.md`, or `docs/tests.md` in tests instead of calling Go APIs/CLI directly (caught by `check-tests --doc-readers-only` and `check-bar`).
- **Ambient Host State Leakage:** Setting only `HOME` while leaving `XDG_*`, `USERPROFILE`, `APPDATA`, or `LOCALAPPDATA` pointing at real host state.
- **Tempdir Basename `"001"` Collisions:** Asserting `strings.Contains(out, filepath.Base(dir))` against raw `t.TempDir()` numeric basenames instead of named sentinel subdirs.
- **`t.Parallel()` + `t.Setenv()` / `os.Chdir()`:** Causes runtime panics or `-race` failures; keep env/chdir-mutating tests non-parallel or switch to injectable `Env`/`HomeDir`/path options.
- **Cross-OS Path & Build-Tag Blindness:** Hardcoding `/` without `filepath.ToSlash`, assuming POSIX mode bits block writes on Windows, ignoring case-insensitive FS, or omitting `//go:build !windows` / `runtime.GOOS == "windows"` guards on Unix syscall tests.
- **Happy-Path-Only & Nil JSON Slices:** Failing to assert JSON slices serialize as `[]` (never `null`), non-zero exit codes, malformed TOML/YAML errors, and `--check`/`--dry-run` idempotency.
- **Flaky Wall-Clock Timing:** Using `time.Sleep` or real `time.Now()` instead of injected `Now func() time.Time` clocks or channel synchronization.
- **Stale `docs/tests.md` or Leaked Test Figures:** Missing/out-of-order `docs/tests.md` bullets or concrete counts/timings/sizes/percentages in Markdown prose (`bar.no_test_figures_in_docs`).
- **Unlinked Language/Harness Maps & Raw `git init` Spawns:** Violating `TestUniversalLanguageParityContract`, `TestUniversalHarnessParityContract`, or `TestTestGitFixtureASTContract`.

## Security & Performance Pitfalls

- **Filesystem & Containment Negative Tests:** Cover `..` traversal confinement (`fsutil.EnsureContained`, `os.OpenRoot`), NUL-byte paths, `*fsutil.FileTooLargeError`, `0o600`/`0o700` external state perms (`fsutil_test.go`, `config_test.go`), and marker-block integrity for `` `<!-- maldrek:start -->` `` / `` `<!-- maldrek:end -->` `` (`internal/markers`).
- **Subprocess, Config-Lockout & Secret-Redaction Negative Tests:** Verify `check-bar` `secret_scan` catches staged/working-tree/diff secrets and stays active even when `bar.security_audit_mode = "off"`; verify error redaction (secrets + remote URL userinfo) and ANSI/C1/BiDi stripping; verify shell-free `exec.CommandContext` argv + `--` + output caps, 50/31/61/83 `.maldrek.local.toml` lockout, tri-state guard modes + branch-scoped protected-file approval, `ModeExcluded`, Global Mode zero-footprint, and isolated `--home`.
- **Linear-Time RE2 & Memory-Bound Tests:** Include pathological-input bounded-work tests (`checkbar_test.go`, `internal/testparsers/`) verifying linear scaling and upper-bounded collection caps; prefer fast in-process `cli.NewApp` execution over spawning external binaries.

## Testing & Verification Idioms

- **In-Process CLI Harness:** Use `runCLI(t, app, args...)` (`internal/cli/cli_test.go`) via `cli.NewApp(&stdout, &stderr)` and `app.Execute(args)`, asserting both text output and strict `--json` decoding (non-null `[]` arrays and error payloads).
- **Cross-OS Home Isolation Helper (mirror `isolateUserConfigHome` in `skills_tailor_cli_test.go`):**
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
- **Byte-Exact Tree Comparisons:** Reuse `collectFileTree` / `assertFileTreesEqual` (`internal/cli/pr2_cli_test.go`) to verify `--dry-run`, `--check`, `sync`, and `install-global --uninstall`.
- **Standalone Local Verification Sequence (one command per invocation — never chain with `&&`, `;`, `||`, or `$(...)`):**
  1. `go test -race -count=1 ./...`
  2. Cross-OS vet: `go vet ./...`, `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go vet ./...`, `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go vet ./...`
  3. Test-doc parity: `go run ./cmd/maldrek check-tests --scaffold` then `go run ./cmd/maldrek check-tests --json`
  4. Bar & repo health: `go run ./cmd/maldrek check-bar --json`, `go run ./cmd/maldrek sync --check --json`, `go run ./cmd/maldrek doctor --allow-missing-specialists --json`
  5. Isolated dogfood & Global Mode smoke: build gitignored `build/maldrek` (`CGO_ENABLED=0 go build -trimpath -o build/maldrek ./cmd/maldrek`), create `build/verify-home/.config` (`mkdir -p build/verify-home/.config`), invoke with `MALDREK_ROOT` unset and `--home build/verify-home`, and clean up via `rm -rf build` (never `/tmp/...`, never `<appDataDir>/brain/...`, never overwriting global `maldrek` on `PATH`).

## Workflow & Bar Guardrails

- **Hard Bans & Command/Lockfile Hygiene (`AGENTS.md`):** Keep reviewers strictly read-only; never push post-sweep code/test edits without a fresh re-sweep; always run independent triage + Round 2+ pre-commit fix-verify; never edit `docs/intent.md` unapproved (`bar.protected_files_mode`), narrow rules, or weaken safety guards to make tests pass. Run every shell command standalone (never chain with `&&`, `;`, `||`, or `$(...)`), and never hand-edit dependency lockfiles (`go.sum`, `package-lock.json`, etc.—always use canonical package managers; Bar #1 review check).
- **Bar Compliance:** Keep tests inside `tests.roots` (`["."]`), zero doc-reading tests, 1:1 `docs/tests.md` parity (`check-tests`), zero concrete test figures in `.md` (`bar.no_test_figures_in_docs`), and honor `bar.real_cases_only` (real case refs for edge cases; never drop safety guards).
- **Hygiene & Rolling Release Discipline:** Never stage `git.blocked_staged_globs` or test temp artifacts, and never force-push. Target `release/next` for releasable test/product changes (`cmd/`, `internal/`, `embed_test.go`, `docs/tests.md`, `.maldrek/specialists/`) and `main` only for maintenance (`docs/nits/`, `docs/findings.md`, `.github/`).
- **Exit Criteria Before Hand-Off:** Every new/fixed failure class is pinned by a failing-then-passing deterministic Go test; `go test -race -count=1 ./...` and `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go vet ./...` pass; `check-tests --json`, `check-bar --json`, and `sync --check --json` all report `ok: true`.
