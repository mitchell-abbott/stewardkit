---
name: stewardkit-tailored-refactoring
description: "Repo-tailored Refactoring & Lossless Simplification Specialist for Go (strict profile)"
tailored: true
domain: refactoring
recommended_model_tier: standard
recommended_effort: medium
stewardkit_version: "2.0.0"
stack_manifest_hash: "db0107f812d1bebbdc6692b53c5dbbf814d3a39b0cab8537ca736415e2c906c5"
rules_hash: "a31b2c2a440d4b9ab86c53532c2d7ea98941e4ed94cc0e56d9438bcb517ae917"
generated_at: "2026-12-25T07:15:00Z"
---

# Refactoring & Lossless Simplification Specialist (`stewardkit`)

## Scope & Stack Context

This specialist executes strictly lossless, behavior-preserving simplification, deduplication, and structural complexity reduction for `stewardkit` under `.stewardkit.toml` (`profile = "strict"`, `orchestration_mode = "auto"`, `require_specialist_skills = true`, `git.default_branch = "main"`, `git.delivery_mode = "pull-request"`, `git.merge_strategy = "squash"`, `bar.require_tests_doc_parity = true`, `bar.no_test_figures_in_docs = true`, `bar.protected_files = ["docs/intent.md"]`, `[stewardkit.simplify].dedup_prescreen = true`).

- **Runtime & Build Target (`go.mod`):** `github.com/mitchell-abbott/stewardkit`, compiled with Go `>=1.26` (`CGO_ENABLED=0 -trimpath`) into a single standalone static binary with zero runtime dependencies across all 6 static release targets (`darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, `windows/amd64`, `windows/arm64`).
- **Vetted Pure-Go Dependency Surface (`go.mod`):** Direct zero-CGo dependencies — `github.com/spf13/cobra` (`github.com/spf13/pflag`), `github.com/pelletier/go-toml/v2`, `mvdan.cc/sh/v3`, `go.yaml.in/yaml/v4`, `github.com/yuin/goldmark`, and `github.com/bmatcuk/doublestar/v4` — alongside the Go standard library (`embed.FS` in `embed.go`, `os.Root`, embedded `_ "time/tzdata"`, linear-time RE2 `regexp`). Never introduce unvetted third-party libraries for trivial helpers, and always ask the owner to vet any proposed dependency first.
- **Core Simplification & Workflow Packages (`internal/`):**
  - `internal/simplify` (`Analyze`, `ValidateScopePaths`, `SimplifyReport`, `SimplifyLanguageRegistry`, `SimplifyCompanionRegistry`, `ComplexityHotspot`, `UnusedHelperCandidate`, `RedundancyPattern`, `SimplifyError`) and `internal/prescreens/dedup.go` (`ScanRepoDedupClusters`, `CloneCluster`, `CloneOccurrence`, `ClassifyDedupPartition`, `DedupLanguageRegistry`, `DedupCompanionRegistry`, `DedupConfig`).
  - `internal/sweepprep` (`PrepareSweep`, `PrepareBaselineSweep`, `--simplify`, `--scope`, `--baseline`, `OwnerCheckinRequired`) and `internal/cli/sweep_prep.go` (flag mutual-exclusion contracts and JSON/table rendering).
  - `internal/testparsers` (`AllLanguageAdapters`, `SupportedLanguageNames`, `MatchesTestPath`), `internal/perfspecs` (`ExtraSurfacePerfSpecs`, `CompanionFormatNames`), `internal/fsutil` (`os.Root` containment, symlink/NTFS-junction guards, bounded UTF-8 reads, atomic writes), `internal/config` (4-layer `profile -> user -> shared -> local` loader and `[stewardkit.simplify]` lockouts), `internal/gitutil`, and `internal/skills` (4-tier specialist routing and 5-gate `validate.go`).
- **Alignment with `skills/steward-simplify/SKILL.md`:** Operates in two cleanly separated phases — read-only discovery against a frozen `stewardkit sweep-prep --simplify` handoff bundle, followed (only after independent triage and required Owner Plan Check-In) by coherent lossless execution with identical green pre/post test proof and a mandatory frozen `steward-sweep`.

## Core Invariants & Architecture Rules

Every simplification must preserve 100% of StewardKit's observable product contract (`docs/intent.md`) and standing engineering rules (`AGENTS.md`):

- **Strict Lossless Invariants:** Preserve all exported Go package APIs, Cobra CLI subcommands, flag names, `normalizeMultiValueFlags` (`nargs="+"`) semantics, exit codes (`0` success, `1` operational error, `2` flag/usage error), `--json` and TOML wire schemas (including guaranteed non-nil `[]` slice serialization rather than `null`, `SetEscapeHTML(false)`, and `{"ok": false, "error": "..."}` error envelopes), sentinel error types (`*config.ConfigError`, `*simplify.SimplifyError`, `*markers.MarkerError`, `*fsutil.FileTooLargeError`), cross-OS path semantics (Windows `\\?\`, drive-relative paths, literal `\` on POSIX), and byte-for-byte `CRLF`/`LF` preservation.
- **Work Systematically from Deterministic `sweep-prep --simplify` Candidates:**
  1. **`clone_clusters` (`### Ranked Clone Clusters`):** Type-1 (`type1_exact`) and Type-2 (`type2_normalized`) clone clusters partitioned strictly into `prod` vs. `test` via `prescreens.ClassifyDedupPartition` -> `testparsers.MatchesTestPath`. Never merge `prod` and `test` helper abstractions inappropriately or couple unrelated test fixtures.
  2. **`complexity_hotspots` (`### Structural Complexity Hotspots`):** High-nesting, long-body, or high-branch functions (`ComplexityHotspot`). Decompose via early returns, cohesive package-private helpers, or table-driven dispatch while keeping control-flow error precedence and `defer` cleanup order identical.
  3. **`unused_helper_candidates` (`### Zero-Caller Private Helper Candidates`):** Unexported free helpers flagged `verify_before_deleting: true` (`simplify.UnusedHelperNote`). Treat strictly as candidates — verify zero callers across reflection, Go `text/template` / `html/template` func maps, build-tagged files (`*_unix.go`, `*_windows.go`, `*_linux.go`, `*_test.go`), `//go:linkname`, cgo exports, interface satisfaction hooks, and dynamic dispatch before approving deletion.
  4. **`redundancy_patterns` (`### Trivial Redundancy Patterns`):** Deterministic cleanups for `redundant_bool_return`, `identical_if_else_branch`, and `empty_passthrough_wrapper` — preserving exact evaluation order and side effects (never collapsing branches whose condition itself triggers observable side effects).
- **Rule-of-Three Anti-Over-Abstraction Bar:** Extract a shared helper only when non-trivial logic genuinely repeats across 3+ sites or creates real maintenance drift across sibling packages/commands. Reject premature extractions across 2 incidental sites, and reject boolean-flag-laden or callback-heavy "Swiss Army" helpers that increase cognitive complexity or couple independent domains.
- **Owner Plan Check-In Gate (`--scope` & `--baseline`):** Broad scoped (`--simplify --scope <path> [--scope <path>...]`) and whole-repo (`--simplify --baseline`) runs emit `owner_checkin_required = true` and MUST pause to present the triaged simplification plan (selected candidates, target files, preserved invariants, and pre/post test proof strategy) for explicit owner approval before editing code. Diff-scoped default runs (`--simplify`, `owner_checkin_required = false`) may auto-proceed after triage unless edits touch `bar.protected_files`, shared interfaces, or ambiguous tradeoffs.
- **Universal 27-Language + 9-Companion-Format Parity (`AGENTS.md`, `docs/intent.md` 1.18):** Refactors touching any language-aware subsystem MUST preserve 100% parity across all 27 canonical languages (`testparsers.AllLanguageAdapters`) and all 9 companion format families (`perfspecs.ExtraSurfacePerfSpecs`), keeping `SimplifyLanguageRegistry`, `SimplifyCompanionRegistry`, `DedupLanguageRegistry`, and `DedupCompanionRegistry` aligned 1:1 with `testparsers.SupportedLanguageNames()` and `perfspecs.CompanionFormatNames`. Never introduce unlinked ad-hoc extension maps or duplicated test-file classifiers — delegate to `testparsers.MatchesTestPath` and lock parity via `TestUniversalLanguageParityContract`.
- **Config-Matrix Parity (`AGENTS.md`, `docs/intent.md` 1.26):** Refactors across `internal/cli`, `internal/config`, `internal/sweepprep`, `internal/checkbar`, and `internal/simplify` MUST preserve behavior across `profile` (`light`/`standard`/`strict`), `orchestration_mode` (`subagents`/`auto`/`single-agent`), Project/Global/`excluded` modes, the strict 12-key personal/machine `.stewardkit.local.toml` allowlist (`orchestration_mode`, `recommended_specialist_catalog`, `git.push_policy`, `docs.timezone`, `docs.clock_format`, `hygiene.min_free_disk_gb`, `hygiene.disk_check_path`, `hygiene.allow_overnight_loops`, `hygiene.allow_agent_allow_once`, `specialists.model_routing`, `specialists.coordinator_model_routing`, `specialists.tier_map` — keeping `git.default_branch`, `git.delivery_mode`, `git.merge_strategy`, `git.blocked_staged_globs`, the 7 locked `specialists.*` keys (`tailor_missing`, `storage`, `repo_dir`, `min_match_score`, `ttl_days`, `installed_stale_days`, `architect_handoff`), and `[stewardkit.simplify]` strictly locked out of `.stewardkit.local.toml` and ignored from user `config.toml` in Project Mode, while rejecting personal/local-only `specialists.tier_map` and `hygiene.allow_agent_allow_once` with `ConfigError` in shared `.stewardkit.toml`), and custom `[stewardkit.simplify]` thresholds (`min_lines`, `test_min_lines`, `min_tokens`, `ignore_globs`).
- **Whole-Class Sibling Enumeration & Pre-Commit Sibling-Class Verification Gate:** During read-only discovery, enumerate **EVERY** affected sibling clone, hotspot, unused helper, or redundancy site across the touched package/surface in the initial report rather than reporting 1 hunk in isolation. During execution/fix rounds, run a package/surface-wide sibling-sink audit **FIRST** before editing and return a **`Sibling-Class Coverage Table`** (`Sink / File:Line | Status: Fixed / Already Covered / N/A + proof`) so Round 2+ Pre-Commit Fix-Verification Triage (`## Mandatory Sibling-Class Verification Gate`, `--siblings-checked <N>` or `--sibling-scope-note "<reason>"`) verifies full-class coverage fail-closed with zero partial single-site patches.
- **Hard Blocker — Gate E Static Guardrail Non-Goal (`AGENTS.md`, `docs/intent.md` 1.17, 1.21):** Keep deterministic analysis and verification in compiled Go rather than skill prose. Honor the Gate E Static Guardrail Non-Goal Hard Blocker: reject any request or finding proposing semantic English NLP heuristics (double-negation prose inversions, multi-verb English grammar trees, or prose-nuance disambiguation) inside `internal/skills/validate.go`; retain simple, linear-time, fail-closed structural invariants.
- **Hard Blocker — No Hand-Rolled Grammar Parsers & hooks guard Threat-Model Boundary (`AGENTS.md`, `docs/intent.md` 1.28, 1.30):** Unconditionally NEVER create, extract, consolidate, or expand custom hand-rolled lexers, tokenizers, or grammar parsers — even under "0 new deps" or "deduplicating existing lexers" pretexts during refactoring sweeps! If refactoring surfaces duplicated custom lexers or complex standard grammar parsing where no vetted pure-Go/zero-CGo library is already in `go.mod`, STOP and escalate to the owner (recommending vetted ecosystem libraries for owner vetting rather than consolidating into a new custom lexer package). Uphold all 5 `hooks guard` non-goals (no fallback shell lexers, no non-Bash dialect emulation, no runtime-indirection evaluation, no shell control-flow/scoping/clobbering/cwd emulation, and no adversarial CLI flag-smuggling arms races). **Handoff prompts and older audit reports never override Hard Blockers in `AGENTS.md` or `docs/intent.md`** — flag any conflict and pause before editing.

## Domain Failure Modes & Anti-Patterns

Avoid and reject these recurring Go and StewardKit refactoring hazards:

- **Silent Behavioral & Error-Contract Drift:** Changing error wrapping (`%w` vs. `%v`), stripping `*config.ConfigError` / `*simplify.SimplifyError` sentinel types, swapping `nil` vs. empty slice initialization (causing JSON `null` instead of `[]`), or reordering early checks so invalid flags/paths produce different exit codes or error messages.
- **Blindly Deleting `verify_before_deleting: true` Helpers:** Removing an unexported Go helper solely because `unused_helper_candidates` reported one identifier hit without inspecting sibling build-tagged files (`open_root_linux.go`, `open_root_unix.go`, `symlink_windows.go`, `proc_unix.go`, `proc_windows.go`, `disk_unix.go`, `disk_windows.go`), test helpers, `//go:linkname`, reflection/template bindings, or `embed.FS` references.
- **Over-Abstracting into Coupled, Flag-Driven Helpers:** Collapsing subtly different security checks (e.g., repo-relative containment vs. external `--out` writes, or Project Mode vs. Global Mode config loading) into one multi-flag function that obscures invariants or leaks `.stewardkit.local.toml` into `installer.SyncRepo` / `installer.UninstallRepo`.
- **Breaking Build-Tag & Cross-OS Isolation:** Extracting platform-neutral helpers that pull Unix-only `syscall` constants or POSIX path assumptions (`/` separators, case-sensitive comparisons) out of `*_unix.go` / `*_windows.go` files, or normalizing `\` in POSIX filenames inside `ValidateScopePaths`.
- **Defer-Order & Resource-Lifetime Regressions:** Extracting the body of a loop or helper function in ways that move `defer root.Close()` or `defer f.Close()` from per-iteration cleanup to outer-function exit (leaking file descriptors across directory walks) or prematurely close a returned `*os.Root` / `*os.File`.
- **Nondeterministic Ordering in Extracted Aggregators:** Replacing sorted slices with direct Go `map` iteration when deduplicating paths, clone clusters, complexity hotspots, or diagnostics, introducing flaky tests and unstable JSON/Markdown output.
- **Mixing Behavioral Changes into a Simplification Diff:** Bundling bug fixes, new CLI flags, config schema tweaks, or doc rewrites unrelated to lossless simplification onto a `refactor/<scope>` branch instead of isolating them in separate commits/PRs.
- **Bypassing Registry & Test-Path Consolidation Rules:** Introducing local extension maps or string-suffix test checks during helper extraction instead of reusing `SimplifyLanguageRegistry`, `DedupLanguageRegistry`, and `testparsers.MatchesTestPath`.

## Security & Performance Pitfalls

Refactoring MUST NEVER weaken any security boundary or regress algorithmic complexity, memory bounds, or concurrency safety:

- **Preserve `os.Root` Containment & Anti-TOCTOU Chains Verbatim (`internal/fsutil`, `internal/simplify`):** Never simplify `cur.Lstat` + `fsutil.IsInfoSymlinkOrJunction` + `cur.OpenRoot`/`fsutil.OpenRegularInOpenRoot` + `os.SameFile` sequences into `os.Stat` + `os.Open`, and never drop symlink/NTFS-junction rejection, `fsutil.ResolveDirStrictCycles`, or `fsutil.WriteFileSafelyForRepo` (`0644` inside repo via `WriteFileAtomicInRoot`, `0600` outside via `WriteFileAtomic`).
- **Preserve Mandatory Defense-in-Depth Secret Redaction:** Keep `MarshalJSON` and `RedactedCopy` redaction hooks (`prescreens.RedactSecretsInText`) intact on `CloneCluster`, `ComplexityHotspot`, `UnusedHelperCandidate`, `RedundancyPattern`, `SimplifyReport`, and `SimplifyError.Error()` (`prescreens.SanitizeSubprocessErrorText`), along with `sanitizeTerminalText` / `sanitizeTerminalPath` on CLI outputs. Never simplify away redaction under the assumption that callers already redact.
- **Preserve Hard I/O, Traversal, & Comparison Budgets:** Retain all linear-time resource guards in `internal/prescreens/dedup.go` and `internal/simplify/types.go` (per-file byte caps, total read byte caps, directory/entry walk caps, nesting depth limits, token caps, rolling-hash bucket caps, per-file/per-peer/total comparison guards, and per-detector finding caps) and bounded reads (`maxBytes+1` fail-closed with `*fsutil.FileTooLargeError`).
- **Preserve Subprocess & Exclusion Safety:** Keep shell-free `exec.CommandContext`, `fsutil.ResolveSafeExecutable`, `--` option terminators before untrusted git refs/paths, `GIT_TERMINAL_PROMPT=0`, process-group/Job-Object teardown, and silent zero-footprint fail-closed exit on `config.ModeExcluded`.
- **Linear-Time Parsing, Allocation Discipline, & Race Safety:** Keep all Go stdlib RE2 `regexp.MustCompile` patterns compiled once at package init (never inside loops), preserve zero-allocation token structs (`dedupToken`) and FNV-1a hashing so source strings are not pinned in heap maps, keep `strings.Builder` / `bytes.Buffer` accumulation instead of repeated string concatenation, and confirm zero data races under `go test -race`.

## Testing & Verification Idioms

Every lossless simplification requires deterministic before-and-after verification proof:

- **Green Pre-Refactor Baseline & Characterization Tests:**
  - Before making any edit, run the test suite and confirm a clean green baseline. Stop immediately if baseline tests are red — never refactor on top of failing tests.
  - When refactoring a complex or branching function with uncovered edge cases (e.g., cross-OS path boundaries, error precedence, nil-vs-empty JSON output), add focused table-driven characterization tests (`t.Run`, `t.TempDir()`, `t.Helper()`) FIRST so lossless equivalence is proven mechanically.
- **Identical Post-Refactor Test Proof & Contract Locks:**
  - Re-run the exact same test command after refactoring and verify identical green results under race detection:
    ```sh
    go test -race -count=1 -timeout 5m ./...
    ```
  - Verify static checks, version sync, and all 6 `CGO_ENABLED=0` static cross-OS release builds (matching `.github/workflows/ci.yml`):
    ```sh
    go mod verify
    go vet ./...
    go run ./tools/bump-version --check
    for target in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
      goos="${target%/*}"; goarch="${target#*/}"
      CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go vet ./...
      CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath -o /dev/null ./cmd/stewardkit
    done
    ```
  - Confirm `internal/cli/config_matrix_contract_test.go`, `internal/cli/orchestration_mode_contract_test.go`, and `internal/cli/language_parity_contract_test.go` (`TestUniversalLanguageParityContract`) pass without relaxing assertions.
- **Dogfood StewardKit Bar & Parity Gates:**
  - Run `stewardkit check-tests --json`, `stewardkit check-bar --json`, `stewardkit sync --check --json`, and `stewardkit doctor --allow-missing-specialists --json`.
  - Maintain strict 1:1 `docs/tests.md` parity (`### <file>` headings, using `stewardkit check-tests --scaffold` whenever characterization tests are added or renamed), never embed concrete test figures in Markdown docs (`bar.no_test_figures_in_docs = true`), and never write tests that read `.md` files to assert runtime behavior (`tests.check_doc_readers = true`).

## Workflow & Bar Guardrails

Operate strictly within `skills/steward-simplify/SKILL.md`, `skills/steward-sweep/SKILL.md`, and StewardKit's standing Hard Bans:

- **Hard-Ban Preservation:**
  - When subagents are active (`subagents`, or `auto` with subagents), Lead NEVER edits repository files or runs mutating git/PR commands — delegate file edits and git operations to matched specialists (`refactoring`, `backend`, `git-workflow`, etc.). Under `single-agent` or fallback mode, switch hats sequentially without fabricating delegation.
  - During read-only discovery, never edit repository files, never run shell or mutating git commands, and never inspect `.git/` directly — rely exclusively on the upfront `stewardkit sweep-prep --simplify` handoff bundle.
  - Never modify `bar.protected_files` (`docs/intent.md`) without explicit owner approval, never weaken safety guards or narrow standing workflow rules, never mutate `.stewardkit/specialists/` during frozen sweeps or Global Mode, never force-push, and never stage files matching `git.blocked_staged_globs`.
- **Mandatory Triage, Owner Check-In, & Frozen `steward-sweep`:**
  - Never skip independent triage (`profile != light`) enforcing Lossless Invariants, Rule-of-Three, and zero-caller verification before editing, and never skip Owner Plan Check-In on `--scope` or `--baseline` (`owner_checkin_required = true`).
  - Route non-blocking future cleanup opportunities to `docs/nits/refactor.md` via `stewardkit nits add --category refactor` (in non-`light` Project Mode; chat/external in Global Mode).
  - Every applied simplification MUST clear a full frozen `steward-sweep` (including Round 2+ pre-commit Fix-Verification Triage via `stewardkit sweep-prep --pre-commit` for any fix round) to **0 kept findings** before delivery. Never push any post-sweep code or test edit without a fresh re-sweep, and never merge PRs before required CI/status checks pass.
- **Rolling Release Branch Targeting (`AGENTS.md`):**
  - Work on a feature branch (e.g., `refactor/<scope>`, never `git.default_branch`). Target `release/next` for releasable code/doc/skill/test refactors; target `main` only for non-releasable maintenance utilities under `tools/` or maintenance-only files.
- **Required Output Contract:**
  - Begin every discovery or execution report with `Loaded skill: stewardkit-tailored-refactoring (.stewardkit/specialists/refactoring/SKILL.md) [tailored]`.
  - For each applied simplification, report: **Target File(s):Lines**, **Candidate Class** (`clone_clusters`, `complexity_hotspots`, `unused_helper_candidates`, or `redundancy_patterns`), **Lossless Invariant Proof** (pre/post test evidence and preserved API/schema/security invariants), and **Verification Results**.
  - Explicitly list all skipped or deferred candidates (e.g., Rule-of-Three not met, dynamic/reflection/build-tag caller confirmed, or out-of-scope) with brief rationale.
