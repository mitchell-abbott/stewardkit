# Tests

Every Go unit, integration, and contract test in `stewardkit` paired with the application behavior it protects, organized by `### <relative/path>` heading in exact source order.

## Running and Maintaining the Suite

- **Run the test suite:** Execute `go test -race ./...` on macOS/Linux (and `go test ./...` on Windows, or with `-race` where CGO is enabled).
- **Verify test/doc parity:** Update this file in the same change whenever a test is added, renamed, or removed, and verify parity with `stewardkit check-tests` (or `go run ./cmd/stewardkit check-tests`). Every discovered test function must appear under its matching `### <relative/path>` section as a `- \`TestName\`: ...` bullet with no missing, extra, misplaced, or duplicate entries.
- **No concrete test figures in prose:** When `bar.no_test_figures_in_docs` is enabled, keep concrete numeric counts, durations, byte sizes, percentages, dates, exit codes, and numeric assertions inside test code rather than Markdown prose. Verify compliance with `stewardkit check-bar`.

## Test Inventory

### embed_test.go

- `TestKitAssetsEmbedded`: Verifies that the embedded kit filesystem contains every required rule file, plugin manifest, marketplace manifest, bundled skill definition, and the bundled logo asset (`assets/logo.svg`) with non-empty content, valid non-empty JSON objects for manifests, and SVG safety assertions.
- `TestBundledKitAssetsAndOdysseusContract`: Verifies that extracted embedded kit assets pass `doctor.ValidateKitManifests` (including source-checkout marketplace and Odysseus heading rules), maintain exact parity between bundled `skills/*/SKILL.md` directories and `installer.ManagedSkillNames`, and ensure embedded `rules/AGENTS.md` stays within Antigravity's rule byte cap while listing every Hard Ban and managed skill.
- `TestNoMachineSpecificPathsInKitAssets`: Verifies that no embedded kit asset under `stewardkit.KitAssets` contains hardcoded developer workstation path prefixes (`/Users/`, `C:\Users\`, or `/home/`).

### internal/checkbar/checkbar_test.go

- `TestCheckBarProtectedFilesCommittedStagedRenameAndAllowOverride`: Verifies that the `protected_files` gate detects committed, staged, working-tree, and renamed modifications to protected paths, and honors the `--allow-protected` override.
- `TestCheckBarProtectedFilesUntrackedDirsMergeBaseIgnorecaseAndAdvisories`: Verifies protected-file detection for untracked files, directory entries, merge-base resolution, case-insensitive git matching, and advisory reporting.
- `TestCheckBarNoTestFiguresInDocsCatchesLeaksAndAvoidsFalsePositives`: Verifies that the `no_test_figures_in_docs` scanner flags leaked concrete figures (counts, sizes, percentages, durations, currency, dates, and assertion numbers) while avoiding false positives on safe technical terms and inline code.
- `TestCheckBarRealCasesOnlyAllowsISODatesInTestsDoc`: Verifies that enabling `bar.real_cases_only` permits ISO dates referencing verified real cases in `docs.tests` while continuing to flag other concrete test figures.
- `TestCheckBarGlobalModeExcludedModeAndDisabledGates`: Verifies `check-bar` behavior across Global Mode, Excluded Mode, and explicitly disabled gate toggles.
- `TestCheckBarPrescreensAndUntrackedAdversarial`: Verifies folded static pre-screens (`secret_scan`, `python_compat`, `perf_prescreen`) and bounded handling of adversarial or oversized untracked files.
- `TestCheckBarLinearPerformanceAndAdversarialInputs`: Verifies linear-time scanning without backtracking or stalls on pathological prose, diff, and assertion inputs.
- `TestCheckBarReportJSONNonNullEmptySlices`: Verifies that JSON serialization of `CheckBarReport` always emits empty JSON arrays rather than `null` for every slice field.
- `TestCheckBarDivergentIndexWorkingTreeSecretScan`: Verifies that secret scanning inspects both staged index blobs and divergent working-tree edits so staged secrets cannot be masked by unstaged working-tree edits.
- `TestCheckBarR2_1DivergentWorktreeRevertDeleteAndIntentToAdd`: Verifies that committed secrets masked by unstaged reverts or deletions and unborn-HEAD intent-to-add files are still detected by secret scanning.
- `TestCheckBarCaseInsensitiveMonorepoSubpath`: Verifies case-insensitive subpath scoping for monorepo subdirectories across protected-file and pre-screen checks.
- `TestCheckBarFigureViolationsBounded`: Verifies that figure violation collection stops at its configured upper bound so pathological inputs cannot exhaust memory.
- `TestCheckBarSharedGitContextEdgeCases`: Verifies shared git context handling across unborn HEADs, detached HEADs, missing base refs, and empty diff states.
- `TestCheckBarR3_1CommittedHeadSecretMaskedByStagedChanges`: Verifies that committed secrets masked by staged reverts, deletions, renames to exempt paths, overwrites, typechanges, or mixed staged/unstaged states remain detected without double-counting non-masking edits.
- `TestCheckBarSafeTechAndAssertionScannerParity`: Verifies structural safe technical token stripping and linear-time figure scanning across all safe technical token classes.
- `TestCheckProtectedFilesGate`: Verifies standalone `protected_files`, `specialist_generated_at`, `repo_specialists_fresh`, and `intent_propagation` gate helper subtests across clean, failing, and override-approved inputs.
- `TestCheckNoTestFiguresGate`: Verifies the standalone `no_test_figures_in_docs` gate helper across clean, violating, absent, and disabled configurations.
- `TestRunCheckBar_DanglingAndCyclicHomeDir`: Verifies that `RunCheckBar` fails closed when the resolved home directory or user-config path traverses dangling or cyclic symlinks.
- `TestCheckBarGitErrDetailRedactsSecretsAndURLUserinfo`: Verifies that git error details surfaced by `check-bar` redact embedded secrets and remote URL credentials.
- `TestCheckBarDedupPrescreenAdvisoryAndConfig`: Verifies that `dedup_prescreen` emits an advisory warning without failing `check-bar`, skips cleanly when `simplify.dedup_prescreen` is disabled, and is omitted when `--no-prescreens` is active.
- `TestCheckIntentPropagationTeamDirectoryMode`: Verifies `intent_propagation` in team directory-mode layouts (`docs.intent` and `docs.how_it_works` configured as directories), confirming descendant edits trigger propagation checks, companion directory updates satisfy propagation without self-satisfaction when `docs.how_it_works` encloses `docs.intent`, and symlinked target directories are rejected inside `os.Root`.
- `TestCheckBarReportJSONNoEscapeAndRedaction`: Verifies that `CheckBarReport` and nested violation JSON marshaling disables HTML escaping, guarantees non-nil empty arrays, and unconditionally redacts embedded secrets across report fields without mutating the caller struct.
- `TestCheckBarWave4AGates`: Verifies `check-bar` enforcement of `git_hygiene` and `--staged` index-only scoping, `global_zero_footprint` detection in Global Mode (including intent-to-add entries), `unconfirmed_intent` advisory warnings, diff-added non-exempt Markdown scanning in `no_test_figures_in_docs`, and `real_cases_only` provenance checks.
- `TestCheckBarBlockedNewGlobs`: Verifies `blocked_new_globs` enforcement across clean repos, negated allowlist entries, modified existing files, untracked files, intent-to-add entries (failing in full mode while passing in staged-only mode), staged-only versus full diffs, committed additions, working-tree deletions (including `CheckCommittedHead` enforcement preventing working-tree deletion from masking committed additions), `--allow-protected` downgrades, `CheckArchGuardrailBarGatesWithResolvedGit`, Global Mode skips, and Excluded Mode fail-closed errors.
- `TestCheckBarRatchetNoGrowthGlobs`: Verifies `ratchet_no_growth_globs` enforcement across net line-count growth, `--allow-protected` downgrades, zero-delta and net-shrinkage edits, negated allowlist entries, untracked text and binary files, Global Mode skips, JSON secret redaction and non-nil array marshaling without HTML escaping, staged binary `git mv` moves out of scope, staged case-only binary renames under `core.ignorecase=true`, and `CheckCommittedHead` enforcement catching committed line growth and binary changes masked by uncommitted working-tree reverts.
- `TestPathsExistingAtTreeCaseInsensitive`: Verifies `pathsExistingAtTree` case-insensitive tree-entry resolution across monorepo subpaths, missing subpaths, and repo-root scopes, plus end-to-end `blocked_new_globs` enforcement on existing versus newly added mixed-case files under `core.ignorecase=true`.
- `TestCheckRepoSpecialistsFreshStagedAgentsMDOverride`: Verifies that staged `AGENTS.md` rule changes override the working-tree `rules_hash` fingerprint in `repo_specialists_fresh` staged mode so stale staged specialist drift is caught before commit, and that staged ancestor symlinks fail closed via `StagedSnapshot.CheckAncestors`.

### internal/checks/checks_test.go

- `TestHasFailures`: Verifies that `HasFailures` returns true only when at least one check result has `FAIL` status, returning false for nil, empty, `PASS`-only, and `PASS`/`WARN` slices.
- `TestCheckResultJSON`: Verifies lossless JSON marshaling and unmarshaling of `CheckResult` fields (`name`, `status`, `detail`).

### internal/cli/cli_test.go

- `TestVersionFlag`: Verifies that `--version` prints the formatted `stewardkit` version string and exits cleanly.
- `TestCompletionSubcommands`: Verifies shell completion generation across all supported shells (`bash`, `zsh`, `fish`, `powershell`).
- `TestConfigCommandModesAndHooks`: Verifies `stewardkit config` output, source provenance, and JSON serialization across Project, Global, and Excluded modes.
- `TestUserConfigSubcommands`: Verifies `user-config path`, `user-config show`, and `user-config init` subcommands in human and JSON output modes.
- `TestUserConfigInitRejectsEmptyFlags`: Verifies that `user-config init` fails closed when empty flag values are passed for constrained options.
- `TestCLITerminalSanitizationAndUTF8TableAlignment`: Verifies that CLI human output strips terminal escape sequences and aligns UTF-8 table columns cleanly.
- `TestDogfoodRepoConfigJSON`: Verifies that `stewardkit config --json` succeeds against the repository's own `.stewardkit.toml` and reports valid schema fields.
- `TestUserConfigCLIWithXDGDirLinkDotDotAndDangling`: Verifies `user-config` CLI behavior when `$XDG_CONFIG_HOME` contains symlinked directories, parent traversals, or dangling links.
- `TestConfigAndUserConfigCLIFailClosedOnDanglingAndNonexistentDotDot`: Verifies that `config` and `user-config` CLI commands fail closed on dangling symlinks and nonexistent parent-traversal paths.
- `TestSyncBackfillConfigAndUserConfigBackfillCLI`: Verifies `user-config` missing-subcommand help, `user-config init` specialist defaults and `--tailor-missing`, `user-config backfill` dry-run, real, idempotent, missing-file, and dangling-home flows, `sync --backfill-config` composition with `--backfill-harnesses` and `--check` rejection, and `config` provenance output for `[stewardkit.specialists]`.
- `TestCLISweepPrepSimplifyFlagsAndValidation`: Verifies `sweep-prep --simplify` fail-closed flag validation (rejecting `--scope` without `--simplify`, `--simplify` with `--pre-commit`, `--baseline` with `--scope`, `--scope` with `--prev-sha`, and parent-traversal `--scope` paths) and structured JSON output (`simplify_mode`, `simplify_scope`, `owner_checkin_required`, and `simplify_report`) across diff, scoped-paths, and baseline modes.

### internal/cli/config_matrix_contract_test.go

- `TestConfigMatrixStandardProfileAbsentTestsDocSkipsFiguresWarn`: Verifies that an absent `docs.tests` skips cleanly when parity is disabled, warns when parity is enabled, and still scans and fails when present.
- `TestConfigMatrixNitsArchiveAndSyncHonorExcludedAndGlobalModes`: Verifies that `nits archive` honors Excluded, Global chat, and Global external modes while enforcing symlink rejection and ancestor-directory containment.
- `TestConfigMatrixGlobalModeDoesNotLeakProjectExemptOrProtectedFiles`: Verifies that Global Mode clears project `bar.protected_files` and `bar.exempt_review_files` so third-party repo files are never hidden from `sweep-prep`, baseline, or `check-bar`.
- `TestConfigMatrixDeliveryFailsClosedExcludedCleanupAndRemoteBaseRefs`: Verifies remote-tracking, symbolic, and detached base-ref normalization in `sweep-prep`.
- `TestConfigMatrixProfilesBarAndAuditToggles`: Verifies workflow profiles (`light`, `standard`, `strict`) and all `bar.*` matrix axes including audit toggles, protected/exempt lists, parity, figure checking, and `real_cases_only`.
- `TestConfigMatrixDocsGitHygieneAndTestsAxes`: Verifies `docs.*`, `git.*`, `hygiene.*`, and `tests.*` configuration axes across custom, boundary, and disabled values.
- `TestConfigMatrixLocalAllowlistUserPrecedenceAndGlobalAuditToggles`: Verifies the `.stewardkit.local.toml` allowlist, locked-key rejection, four-layer user-config precedence, Global-only audit toggles, and `projectless.*` settings.
- `TestConfigMatrixStage7ListAndPreCommitCommands`: Verifies `findings list`, `nits list`, and `sweep-prep --pre-commit` across workflow profiles (`light`, `standard`, `strict`), storage and repository modes (Project single-file, per-branch directory, disabled docs, Global chat, Global external, Excluded), `hygiene.max_followups_before_checkin` boundaries, and `bar.security_audit`/`bar.performance_audit` toggles.
- `TestConfigMatrixSpecialistsPrecedenceAndBackfillContract`: Verifies `[stewardkit.specialists]` defaults across workflow profiles, Project Mode versus Global Mode versus Excluded Mode precedence, forced Global Mode storage defaults, `.stewardkit.local.toml` lock-out, and `stewardkit config` source provenance.
- `TestStage4TailoredRoutingSweepPrepAndDoctorConfigMatrix`: Verifies tailored specialist routing, `sweep-prep` (standard and `--baseline` with `--cache-dir`), and `doctor` CLI contracts across `profile`, `orchestration_mode`, `specialists.tailor_missing`, and `specialists.storage` combinations, alongside Global Mode zero-footprint isolation forcing cache storage and ignoring repository specialist directories.
- `TestConfigMatrixSimplifyPrecedenceAndBackfillContract`: Verifies `[stewardkit.simplify]` profile-aware defaults (including `auto_sweep` and `dedup_prescreen`) across workflow profiles (`light`, `standard`, `strict`), explicit `light`-profile overrides, Project Mode isolation from user config, Global Mode user-config inheritance, Excluded Mode resolution, `.stewardkit.local.toml` lock-out via CLI, and surgical idempotent `sync --backfill-config` and `user-config` initialization and backfill migrations across profiles.
- `TestConfigMatrixDedupPrescreenProfilesFlagsAndExcludedMode`: Verifies `dedup_prescreen` across workflow profiles (`light` skipped; `standard` and `strict` advisory warning without failing or escalating performance audits) in `check-bar` and `sweep-prep`, `--no-prescreens` omission, and fail-closed Excluded Mode behavior.
- `TestConfigMatrixSweepPrepSimplifyProfilesAndExcludedMode`: Verifies `sweep-prep --simplify` and automatic `simplify.auto_sweep` triggering (human summary and JSON `simplify_enabled`, `simplify_required`, and `simplify_triggers` fields across candidate-bearing and clean diffs) across workflow profiles (`light` disabling `auto_sweep` and skipping `triage` routing while retaining `refactoring`, `standard` and `strict` enabling `auto_sweep` and routing both), honoring `simplify.ignore_globs` and `bar.exempt_review_files` exclusions, setting `owner_checkin_required` by scope, and failing closed in Excluded Mode across diff, scoped, and baseline invocations.
- `TestConfigMatrixTeamDirModeContract`: Verifies that the `--team` directory-mode layout (`docs/decisions`, `docs/architecture`, `docs/tests`, disabled shared findings) operates consistently end-to-end across `check-bar`, `sweep-prep`, and `doctor`.
- `TestConfigMatrixBlockedNewAndRatchetNoGrowthGlobs`: Verifies `bar.blocked_new_globs` and `bar.ratchet_no_growth_globs` across Project Mode profiles (`light`, `standard`, `strict`), `--allow-protected` downgrade parity across `check-bar` and `sweep-prep`, `.stewardkit.local.toml` lockout, user `config.toml` repo-only rejection, Global Mode skipping, and Excluded Mode fail-closed errors.
- `TestConfigMatrixFindingsHygieneClearedActiveAndPrePush`: Verifies `findings_hygiene` cleared-active enforcement and `pre-push` `findings_hygiene` behavior across workflow profiles (`light`, `standard`, `strict`), storage modes (Project single-file, per-branch directory, and Global external), and push policies (`on-delivery` versus `every-commit`).
- `TestConfigMatrixHygieneAllowAgentAllowOnce`: Verifies `hygiene.allow_agent_allow_once` inclusion in the local override allowlist, profile-aware defaults (`light` enabled, `standard` and `strict` disabled) via `stewardkit config --json`, `.stewardkit.local.toml` override resolution with `local` source attribution, and fail-closed rejection when placed in shared `.stewardkit.toml`.

### internal/cli/harness_parity_contract_test.go

- `TestUniversalHarnessParityContract`: Verifies universal canonical harness-registry parity across all harness-aware subsystems, hook capabilities, repository rule candidates, docs parity, and bans on unlinked ad-hoc harness lists or duplicated switches.

### internal/cli/hooks_cli_test.go

- `TestHooksGitInstallStatusRunAndUninstallCLI`: Verifies `stewardkit hooks` Git-hook CLI workflows end-to-end across JSON and human output, covering initial missing status, subset installation, custom-hook no-clobber and `--force` overwrite, selective uninstall preserving custom hooks, `pre-commit` blocked-glob enforcement, `commit-msg` machine-path blocking, `pre-push` sweep-receipt enforcement under `on-delivery` versus `every-commit`, and Excluded Mode no-op versus fail-closed behavior.
- `TestHooksGuardCompactReminderHarnessAndAllowOnceCLI`: Verifies `stewardkit hooks guard`, `allow-once`, `compact-reminder`, and `harness install`/`check` CLI subcommands alongside `sweep-prep --freeze`/`--unfreeze` and `sweep-verify --head`, confirming Lead-edit denial with structured Claude `hookSpecificOutput`, subagent allow behavior, single-use `allow-once` token consumption, active-freeze blocking across all sessions, `PostToolUse` figure warnings in `additionalContext`, and non-clobbering repo-level and user-level `.claude/settings.json` merging.
- `TestHooksConfigMatrixAndOrchestrationModeContract`: Verifies `stewardkit hooks` contract parity across workflow profiles (`light`, `standard`, `strict`), orchestration modes (`subagents`, `auto` with and without `--assume-subagents`, `single-agent`), local `.stewardkit.local.toml` `orchestration_mode` and `git.push_policy` overrides, zero-footprint Global Mode, and Excluded Mode fail-closed and silent semantics while confirming force-push denial remains active across every profile and orchestration mode.

### internal/cli/language_parity_contract_test.go

- `TestUniversalLanguageParityContract`: Verifies exact registry ordering and live behavioral parity across every canonical language adapter and companion format family for test-path classification (`testparsers.MatchesTestPath` and `AdapterForTestPath`), onboarding language/companion registries (`detect`), performance specs and loop/test-skip surfaces (`perfspecs` and `skills.DetectPerformanceSurfaces`), deduplication source/partition classification and performance pre-screens (`prescreens`), simplification capability registries (`simplify.SimplifyLanguageRegistry` and `simplify.SimplifyCompanionRegistry`) with live behavioral fixtures across all detectors, specialist domain routing, root stack manifest inspection, and language-scoped security hunk/path triggers (`skills`), auto-extracted interaction-surface symbols (`sweepprep.ExtractChangedSymbols`), subagent blocked-new bare-filename source-extension recognition (`hooks.SubagentKnownSourceExt`), and safe runtime-version allowlisting (`checkbar.ScanTestsDocForFigures`).

### internal/cli/model_routing_cli_test.go

- `TestUserConfigSetTierAndInitRoutingCLI`: Verifies `user-config set-tier` fail-closed handling prior to `user-config init`, `--model-routing` and `--coordinator-model-routing` initialization and invalid-value rejection, verbatim comma preservation via multi-value `--model` flags, `--domain` overrides with `--dry-run` preview, mutual-exclusion error envelopes, human and `--json` output of `user-config show`, and idempotent `--remove` pruning with non-nil empty model arrays.
- `TestInitNoVerifierAndNoReleaseAuditAndConfigJSON`: Verifies `init --detect` conflict detection with `--no-verifier-audit` and `--no-release-audit`, persisting disabled audit modes to `.stewardkit.toml`, and layered `config` human and `--json` source attribution across shared, user, and local overrides for `bar.verifier_audit_mode`, `bar.release_audit_mode`, `specialists.model_routing`, `specialists.coordinator_model_routing`, and `specialists.tier_map`.
- `TestSkillsBlueprintsPresetMatchSweepStampAndCompactReminderCLI`: Verifies `skills blueprints` full catalog, `--kind`, and `--presets` listings plus fail-closed argument errors, `skills match --preset` with `--domain` and `--harness` filtering and invalid flag-combination rejection, `hooks compact-reminder --harness` tier-map filtering and unknown-harness failure, and `single-agent` orchestration-mode parity omitting `git-workflow`, clearing pause requirements, and emitting single-agent notes on mutating presets.
- `TestSweepPrepBaselineRejectsForceVerifierAndForceReleaseAudit`: Verifies `sweep-prep --baseline` rejects `--force-verifier-audit` and `--force-release-audit` fail-closed across both `--json` and human output with actionable conflict error messages.
- `TestUserConfigSetTierRedactsSecretsInHumanAndJSONOutput`: Verifies `user-config set-tier` redacts high-confidence credential tokens from both human table output and `--json` payloads before emission.
- `TestCompactReminderFormatFallbackInlineTierMapSimplifyAndFallbackReasonCLI`: Verifies `hooks compact-reminder --format` `tier_map` filtering, `skills match --preset` inline `tier_map` and coordinator action rendering, `skills match --from-diff` `SimplifySensitive` `refactoring` routing, and `sweep-stamp` `--fallback-reason` enforcement and receipt persistence under `strict` profile with configured `tier_map`.
- `TestSkillsMatchCoordinatorModelRoutingModesAndFindingsEscalationCLI`: Verifies `skills match` honors `coordinator_model_routing` (`advisory`, `auto`, and `off`) across `--preset` and `--from-diff` human and JSON outputs, and confirms `--from-diff` escalates `coordinator_recommendation` from open or security findings in `docs/findings.md` under `standard` profile.

### internal/cli/orchestration_mode_contract_test.go

- `TestOrchestrationModeMatrixDoctorSkillsSweepPrepConfigAndSync`: Verifies `doctor`, `skills`, `sweep-prep`, `config`, and `sync` behavior across every `orchestration_mode` (`subagents`, `auto`, `single-agent`).
- `TestOrchestrationModeLocalAndUserOverridesOnStrictRepo`: Verifies that local and user `orchestration_mode` overrides apply cleanly on top of a strict shared repository configuration without weakening team policies.
- `TestOrchestrationModeSweepPrepPreCommitContract`: Verifies `sweep-prep --pre-commit` routing, pause enforcement, triage specialist prioritization, and bundle rendering across `subagents`, `auto`, and `single-agent` modes both with and without installed specialist skills.
- `TestOrchestrationModeMatrixSweepPrepSimplify`: Verifies `sweep-prep --simplify` across diff, scoped, and baseline modes for every `orchestration_mode` (`subagents`, `auto`, `single-agent`), confirming `single-agent` omits `triage` and never pauses while `subagents` and `auto` route `refactoring` and `triage` and enforce pause semantics when `tailor_missing` is disabled with unmatched required specialists.
- `TestOrchestrationModeMatrixArchitectSpecAndHooksGuard`: Verifies Architect Spec CLI access and non-blocking `hooks guard` missing-spec advisory behavior across all orchestration modes (`subagents`, `auto`, and `single-agent`).

### internal/cli/pr2_cli_test.go

- `TestPR2CLICommandsHumanJSONErrorsAndSanitization`: Verifies `init`, `init --detect`, `sync`, `install-global`, `install-global --uninstall`, and `scaffold-ci` CLI human/JSON output, error codes, and terminal sanitization.
- `TestPR2DogfoodAndEmbeddedKitAssets`: Verifies dogfooding commands against the repository using the embedded kit assets.
- `TestMultiValueNargsPlusFlagsAndDetectRecommendedCommand`: Verifies multi-value CLI flags and `init --detect` recommended-command output generation.
- `TestInstallGlobalRejectsEmptyAndInvalidMode`: Verifies that `install-global` rejects empty and unsupported `--mode` flag values with a clean usage error.

### internal/cli/security_invariants_contract_test.go

- `TestSecurityAndGitInvariantsContract`: Enforces compiled Go AST and JSON contract subtests using a cached read-only AST snapshot: `NoPorcelainGitShowWithoutNoTextconv` (`internal/`, `tools/`), `NoUnredactedSubprocessStderr` (`cmd/`, `internal/`, `tools/`), `NoRawJSONMarshalOrEscapingEncoder` (`internal/`, `tools/`), `AllJSONReportStructsEmitNonNilArraysAndNoHTMLEscape` (verifying non-nil arrays, unescaped HTML, and blanket reflection secret-redaction across registered string-bearing report and payload structs including `checkbar.RatchetNoGrowthViolation` and `internal/sweepreceipt`), `NoUnredactedPercentQInDiagnostics` (`internal/`), `ExportedConfigGatesEnforceModeExcluded` (`internal/{checkbar,sweepprep,sweepreceipt,skills,findings,nits,doctor,simplify}`), `NoUnconditionalBackslashReplaceInPathMatchers` (`internal/{checkbar,simplify,sweepprep,sweepreceipt,skills}`), `NoUnsafeFilesystemOrUnboundedIO` (`cmd/`, `internal/`, `tools/`), `SubprocessHardeningInvariants` (`cmd/`, `internal/`, `tools/`), `NoRuntimeRegexpCompileInFunctions` (`cmd/`, `internal/`, `tools/`), `NoDeferCloseInsideLoops` (`cmd/`, `internal/`, `tools/`), `TightenedASTHelpersSelfCheck`, `HooksGuardStewardkitFlagParity`, and `ArchitecturalRatchetInvariants` (enforcing the locked `internal/` package allowlist and banning newly introduced custom lexer/tokenizer/scanner/parser types outside the exact legacy allowlist).

### internal/cli/skills_tailor_cli_test.go

- `TestSkillsMissingSubcommandListsAllSix`: Verifies that invoking bare `stewardkit skills` exits with a stderr error listing all available subcommands (`list`, `blueprints`, `match`, `tailor-brief`, `validate`, `promote`, `cache`, `sync-metadata`) and that `--help` succeeds across every tailored-skill subcommand including `sync-metadata`.
- `TestSkillsTailorBriefCLI`: Verifies `skills tailor-brief` required `--domain` validation, stdout Markdown rendering, safe `--out` file writing with summary table output, `--json` structured payload serialization, Global Mode `--storage repo` rejection, non-git best-effort versus explicit `--base` handling, symlink `--out` refusal, and Excluded Mode fail-closed errors.
- `TestSkillsValidateCLI`: Verifies `skills validate` clean pass output in JSON and human modes, domain-mismatch failure, default freshness warning versus `--strict-fingerprint` failure, poisoned and ungrounded skill rejection, `--no-repo` skipping repo grounding and freshness while preserving anti-poisoning checks, and Excluded Mode handling.
- `TestSkillsPromoteCLI`: Verifies `skills promote` dry-run and real promotion by domain to global harnesses (including `--harness` and the `--harnesses` alias), overwrite gating and `--force` override, explicit file-path promotion to Project Mode repo storage, Global Mode `--to repo` refusal, fail-closed rejection of poisoned skills, and Excluded Mode errors.
- `TestSkillsCacheCLI`: Verifies `skills cache` default listing in JSON and human table modes (including flags before subcommand), `skills cache prune` removing stale and invalid entries while retaining fresh entries, `skills cache clear` removing cached skills without mutating repository files, subsequent empty-cache listing, and Excluded Mode fail-closed errors.
- `TestSkillsTailorRound2CLIRegressions`: Verifies CLI regressions covering hermetic `--home` isolation, pre-expansion trailing-separator rejection on `tailor-brief --out` and `validate`, fail-closed empty `--harness` and `--harnesses` handling across `promote`, `list`, and `match`, nonexistent `--repo` failure in `cache clear` and `promote`, CWD file-shadowing immunity for domain promotion, invalid or reserved domain slug error routing, and `skills sync-metadata` CLI behavior (`--dry-run`, live JSON and table output, idempotency, secret redaction, and `storage = "cache"` fail-closed handling).
- `TestSkillsValidateBatchCLI`: Verifies `stewardkit skills validate --all-repo` and `--all-cache` (with `--cache-dir` and `--strict-fingerprint`) across human and JSON outputs, empty stores, failing entries, Global Mode `--all-repo` refusal, Excluded Mode fail-closed errors, and usage-error rejection of incompatible flag combinations.

### internal/cli/spec_cli_test.go

- `TestSpecCLILifecycleProjectAndGlobalZeroFootprint`: Verifies the full `stewardkit spec {save,validate,show,clear}` lifecycle in both Project Mode and Global Mode while keeping repository working trees untouched and free of kit artifacts.
- `TestSpecCLIEdgeCasesAndExitCodes`: Verifies fail-closed error envelopes and CLI exit statuses for detached `HEAD`, non-git directories without explicit `--branch`, excluded mode, invalid specs, and mutually exclusive `clear` flags.
- `TestSpecRelatedCLIFlagsWiring`: Verifies CLI flag wiring for `init --no-architect-handoff`, `user-config init --architect-handoff`, `sweep-prep --arch-spec` / `--no-arch-spec` mutual exclusion, and `config` layer-attribution display.
- `TestSpecCLIRound2Regressions`: Verifies Round 2 CLI regression fixes across `stewardkit spec` validation, error envelopes, and edge-case handling.

### internal/cli/stage3_cli_test.go

- `TestStage3CheckTestsCLIBehaviorAndEdgeCases`: Verifies `check-tests` CLI flags (`--json`, `--scaffold`, `--doc-readers-only`, `--no-doc-reader-check`), exit codes, and error handling across edge cases.
- `TestStage3Polyglot27AndDogfoodCheckTests`: Verifies `check-tests` end-to-end across every supported test language and against the repository's own test suite.

### internal/cli/stage4_cli_test.go

- `TestStage4CheckBarCLIBehaviorAndSanitization`: Verifies `check-bar` CLI human/JSON output, flags (`--base`, `--allow-protected`, `--no-prescreens`), exit codes, and terminal sanitization.
- `TestStage4RichCheckBarGatesAndModes`: Verifies `check-bar` gate interactions across Project, Global, and Excluded modes with rich findings and pre-screens.

### internal/cli/stage5_cli_test.go

- `TestStage5All16SubcommandsRegistered`: Verifies that every expected top-level CLI subcommand (including `sweep-stamp` and `sweep-verify`) is registered on the root command with help output.
- `TestStage5UninstallRepoCLI`: Verifies `uninstall-repo` CLI human/JSON output, dry-run mode, managed-block removal, and config removal options.
- `TestStage5SkillsCLI`: Verifies `skills list`, `skills match`, and `skills match --from-diff` CLI flags, JSON output, and error handling.
- `TestStage5NitsAndFindingsCLI`: Verifies `nits` (`add`, `resolve`, `lint`, `archive`, `list`) and `findings` (`record`, `drop`, `complete` default-clear and `--keep-active`/`--clear-active` flags plus conflict rejection, `archive`) CLI workflows in human and JSON modes.
- `TestStage5DoctorSweepPrepDeliveryCleanupCLI`: Verifies `doctor` and `sweep-prep` (diff and baseline) CLI end-to-end execution, flags, and JSON schemas.
- `TestStage5DoctorModesAndRuntimeCheck`: Verifies `doctor` CLI checks across Project, Global, and Excluded modes including runtime health reporting.
- `TestStage5DoctorKitRootValidationAndCycles`: Verifies that `doctor` fails closed on invalid `--kit-root` values and cyclic symlink paths.
- `TestDoctorAndCheckTestsCLIRedactSecrets`: Verifies that `doctor` and `check-tests` redact embedded secrets across both human table and JSON CLI outputs.
- `TestInitDetectAndScaffoldCICLIRedactSecrets`: Verifies that `init --detect`, `init`, and `scaffold-ci` redact embedded secrets from repository paths, default branch names, and discovered test roots across both human table and JSON CLI outputs.
- `TestSweepStampAndVerifyCLI`: Verifies end-to-end `sweep-prep`, `sweep-stamp`, and `sweep-verify` CLI workflows across human and JSON outputs, confirming pending receipt recording with required passes including `refactoring`, fail-closed failure when a required pass is missing, clean verification after stamping all required passes, receipt preservation across exempt-only commits, immediate invalidation after post-sweep non-exempt edits, and usage versus operational error exit handling.

### internal/cli/stage7_cli_test.go

- `TestStage7SubcommandsAndHelp`: Verifies that `findings` and `nits` advertise the `list` subcommand in usage errors and render non-empty help output for `findings list --help` and `nits list --help`.
- `TestStage7FindingsListProjectCLI`: Verifies `findings list` CLI human and JSON outputs, status filtering, follow-up check-in and missing-drop-reason warnings, terminal ANSI sanitization, per-branch directory mode, and disabled-ledger reporting in Project Mode.
- `TestStage7FindingsListGlobalExcludedAndErrorsCLI`: Verifies `findings list` CLI behavior across Global chat, Global external, and Excluded modes along with error handling for invalid status filters, unknown flags, and nonexistent repository paths.
- `TestStage7NitsListProjectArchiveAndFiltersCLI`: Verifies `nits list` CLI human and JSON outputs, archive inclusion, sorted category breakdowns, status and category filtering, terminal ANSI sanitization, and custom `--nits-dir` overrides in Project Mode.
- `TestStage7NitsListGlobalExcludedAndErrorsCLI`: Verifies `nits list` CLI behavior across Global chat, Global external, and Excluded modes along with error handling for invalid filters, reserved or invalid categories, escaping `--nits-dir` paths, unknown flags, and nonexistent repositories.
- `TestStage7SweepPrepPreCommitCLI`: Verifies `sweep-prep --pre-commit` CLI help text, dirty working-tree bundling with prior-findings regression checklists, clean-tree zero-change exits, incompatible-flag rejection, and Excluded Mode fail-closed errors.
- `TestStage7SweepPrepHumanCheckDetailAndQuerySecretRedaction`: Verifies that `sweep-prep --pre-commit` redacts secrets embedded in `--grep` queries and prior-findings drop IDs across CLI human output, JSON payloads, and written Markdown bundles.

### internal/cli/wave1_contracts_test.go

- `TestRepoGitHubWorkflowsSecurityContract`: Enforces supply-chain, expression-injection, and required CI/release gate-snippet hardening across all repository GitHub Actions workflows (`ci.yml`, `release.yml`, and `pr-target-branch.yml`—including least-privilege top-level permissions, full commit-SHA pinning with version comments matching `scaffoldci.PinnedCheckoutAction`, `persist-credentials: false`, explicit `base.sha` checkout on PR target-branch checks, `cache: false` on privileged release setup-go steps, per-job `timeout-minutes`, and forbidding direct event or input expression interpolation inside `run:` blocks).
- `TestGoModMinimalDependencyContract`: Enforces StewardKit's minimal owner-vetted direct dependency surface in `go.mod`, permitting only `github.com/pelletier/go-toml/v2`, `github.com/spf13/cobra`, `github.com/spf13/pflag`, `mvdan.cc/sh/v3`, `go.yaml.in/yaml/v4`, `github.com/yuin/goldmark`, and `github.com/bmatcuk/doublestar/v4` as direct `require` entries.
- `TestAllCLISubcommandsErrorEnvelopeAndExitCodes`: Recursively walks the Cobra command tree to verify that every concrete subcommand rejects unknown flags with a usage error exit status and every `--json` subcommand emits a single-object `{"ok":false,"error":"..."}` JSON error envelope on operational failures.
- `TestLiveRepoSpecialistsValidAndFresh`: Runs `skills.ValidateTailoredStoreBatch` over the repository's committed `.stewardkit/specialists` store to confirm every committed team specialist passes batch validation and carries fresh version and fingerprint metadata without `stale_version` or `stale_fingerprint` drift.
- `TestTestHygieneASTContract`: AST-walks all `*_test.go` files across the repository to prevent combining `t.Parallel()` with `t.Setenv()` or `os.Chdir()` across test and subtest hierarchies and to forbid `time.Sleep` outside explicitly allowlisted subprocess kill-timeout tests.
- `TestNoMachineSpecificPathsInGoSource`: AST-walks all non-test Go source files under `cmd/`, `internal/`, and `tools/` to ensure no developer workstation path literals (`/Users/` or `C:\Users\`) are hardcoded in production code.

### internal/config/config_test.go

- `TestDefaultConfigForProfiles`: Verifies default configuration values across all workflow profiles (`light`, `standard`, `strict`).
- `TestProjectModeExplicitFalsyAndDerivedDefaults`: Verifies that explicit falsy values in `.stewardkit.toml` override truthy profile defaults and omitted `bar.exempt_review_files` derives cleanly from `docs.findings` and `docs.nits_dir`.
- `TestLocalOverrideAllowlistAndLockout`: Verifies that `.stewardkit.local.toml` accepts only allowlisted personal/machine keys and rejects every locked team-policy key and table.
- `TestGlobalAndExcludedModesAndUserConfigPrecedence`: Verifies four-layer config precedence (`profile -> user -> shared -> local`) across Project, Global, and Excluded modes.
- `TestValidationRejectsBadTypesUnknownKeysAndSymlinks`: Verifies strict config validation, forward-compatibility warnings on newer `schema_version`, rejection of symlinked repo/local configs, and read-vs-write symlink handling for user config.
- `TestUserConfigRejectsRepoOnlyKeys`: Verifies that user-level config rejects repository-only keys while accepting allowed personal and Global Mode settings.
- `TestPathsCrossOSAndFindRepoRoot`: Verifies cross-OS user-config and external-state path derivation and upward repository root discovery stopping at `.git` boundaries.
- `TestSerializationRoundTrip`: Verifies lossless TOML serialization and reload for minimal and full configs, non-BMP Unicode, control-character escaping, and `harnesses = "all"` normalization.
- `TestExpandUserAndIsPathExcludedPreserveDotDotCycles`: Verifies tilde expansion and `projectless.exclude_paths` matching while preserving parent traversals and rejecting symlink loops.
- `TestDumpUserConfigRejectsEmptyAndInvalidFields`: Verifies that `DumpUserConfig` validates fields and rejects empty or invalid values before rendering TOML.
- `TestWriteUserConfigSymlinkedParentsAndLeafRejection`: Verifies that `WriteUserConfig` allows dotfiles-symlinked parent directories while refusing symlinked leaf files and failing closed on cyclic or broken symlink parents.
- `TestWriteConfigRejectsSymlinksAndDirectories`: Verifies that `WriteConfig` fails closed on directory targets as well as live and dangling symlinked `.stewardkit.toml` paths.
- `TestAtomicInRootReadRejectsDanglingSymlinksAndDirectories`: Verifies that in-root config reads fail closed on directories and dangling symlinks rather than silently falling back to Global Mode.
- `TestGitDefaultBranchRejectsOptionsWhitespaceAndControlChars`: Verifies that `git.default_branch` rejects option-like prefixes, whitespace, and control characters.
- `TestRawParentDirPreservesDriveRootAndDotDot`: Verifies that raw parent-directory calculation preserves drive roots and uncollapsed parent traversals.
- `TestSymlinkDotDotResolutionAndCyclicValidation`: Verifies physical resolution of symlinked parent traversals and fail-closed rejection of cyclic paths during config loading and local validation.
- `TestWriteConfigSymlinkDotDotCyclesAndDangling`: Verifies that `WriteConfig` resolves valid symlinked parent traversals accurately while failing closed on cyclic and dangling symlink paths without materializing external targets.
- `TestUserConfigAndExternalStateEnvDotDotSymlinks`: Verifies containment and symlink-traversal validation for environment-supplied user-config and external-state directories.
- `TestLoadValidateLocalAndDetectGitFailClosedOnDanglingDotDot`: Verifies that `Load`, `ValidateLocalConfig`, and git-context detection fail closed on dangling symlink parent traversals.
- `TestFindRepoRootExternalStateExcludeHomeAndUserConfigTargetDotDotFailClosed`: Verifies fail-closed symlink-traversal handling across `FindRepoRoot`, external state directories, exclusion home resolution, and user-config targets.
- `TestSpecialistsConfigValidationPrecedenceAndUserConfig`: Verifies `[stewardkit.specialists]` defaults across all profiles, strict field and `repo_dir` path validation, `.stewardkit.local.toml` lock-out, user-config rejection of repo-only keys, Global Mode versus Project Mode precedence, and TOML serialization.
- `TestBackfillProjectAndUserConfigTOML`: Verifies surgical, comment-preserving, and `CRLF`-preserving TOML backfill for Project Mode and user-level configs including partial tables, profile-aware `[stewardkit.simplify]` defaults (such as `auto_sweep`), custom catalog retention, multiline-string safety, idempotency, dry-run planning, and symlink or dangling-ancestor fail-closed guards.
- `TestSimplifyConfigValidationPrecedenceAndUserConfig`: Verifies profile-aware `[stewardkit.simplify]` defaults (including `auto_sweep` and `dedup_prescreen` derived from profile defaults), TOML serialization, boundary value acceptance and `ignore_globs` trimming and deduplication, fail-closed validation of out-of-range, wrong-type, control-character, absolute, and traversal values, `.stewardkit.local.toml` lock-out, and user-config serialization, Global Mode inheritance, Project Mode isolation, and Excluded Mode handling.
- `TestBackfillSimplifyProjectAndUserConfigTOML`: Verifies profile-aware surgical `[stewardkit.simplify]` backfill (including `auto_sweep` insertion into existing partial tables) across Project Mode and user-level TOML configs including partial tables, comments, `CRLF` line endings, multiline-string decoys, dotted keys, reversed section ordering, idempotency, and fail-closed rejection of inline `[stewardkit].simplify` tables.
- `TestBarAuditModeAndPathsConfigValidationPrecedenceAndBackfill`: Verifies `[stewardkit.bar]` audit-mode (`security_audit_mode`, `performance_audit_mode`) and path-glob (`security_audit_paths`, `performance_audit_paths`) profile defaults, legacy boolean harmonization, fail-closed rejection of invalid enums, conflicts, traversal, absolute paths, NUL bytes, and malformed globs, `.stewardkit.local.toml` lockout, Global-only user-config inheritance, non-nil JSON serialization, and idempotent surgical backfill across project and user TOML configs.
- `TestBarBlockedNewAndRatchetNoGrowthGlobs`: Verifies `bar.blocked_new_globs` and `bar.ratchet_no_growth_globs` defaults, shared-config parsing and negation-order preservation, fail-closed rejection of invalid, traversal, anchored, and control-character globs, `.stewardkit.local.toml` lockout, user-config repo-only rejection, Global Mode defaults, minimal versus full TOML serialization, and non-nil JSON arrays.

### internal/config/model_tiers_test.go

- `TestModelTiersEffortsAndDomainSlugSyntax`: Verifies ordered canonical model tiers and effort levels, fallback sentinels, rank ordering, minimum-floor comparisons, baseline tier and effort escalation semantics, and domain slug syntax validation rejecting malformed, overly long, control-character, Windows-reserved, and `steward-*` slugs.
- `TestConfigSchemaKeyCountsAndAllowlists`: Verifies exported JSON schema key membership across `ConfigDict` and `ProjectlessConfig` (including verifier/release audit and specialist routing/tier-map keys), local-override allowlist membership including the `specialists` table, and user-level allowed leaf key inventory.
- `TestTierMapPrecedenceValidationBoundsAndRedaction`: Verifies `HarnessTierMap.ResolveModels` precedence (domain override over tier over empty), fail-closed rejection of `tier_map` inside shared `.stewardkit.toml`, layered per-harness and per-domain merge precedence across user, shared, and local configs while locking non-allowlisted specialist keys out of `.stewardkit.local.toml` and Project Mode, fail-closed validation of routing enums, unknown harnesses, subkeys, bounds, control/BiDi characters, and domain slugs, and secret redaction across `ConfigDict.MarshalJSON` and `UserConfig.RedactedToMap`.
- `TestBarVerifierAndReleaseAuditConfigDefaultsPrecedenceAndSerialization`: Verifies profile-aware defaults for `bar.verifier_audit_mode`, `bar.release_audit_mode`, and their path lists across `light`, `standard`, and `strict` profiles, TOML serialization omitting `tier_map` while emitting non-default routing modes, Global-only user-config inheritance without Project Mode leakage, and fail-closed lockout of `[stewardkit.bar]` from `.stewardkit.local.toml`.
- `TestBackfillUserConfigNestedTierMapSubtableLayouts`: Verifies idempotent `BackfillUserConfigTOML` insertion of missing specialist routing and profile-aware verifier/release keys across nested `[stewardkit.specialists.tier_map.<harness>]` layouts (both with and without a preceding `[stewardkit.specialists]` header) while preserving `CRLF` line endings, comments, and `tier_map` subtables, and confirms `BackfillProjectConfigTOML` backfills verifier/release keys while omitting personal routing and `tier_map` settings.
- `TestSetUserConfigTierMapTOMLAndDiskEdgeCases`: Verifies surgical `SetUserConfigTierMapTOML` appending, idempotent updates, in-place single-to-list and multiline-array replacements preserving inline comments and `CRLF` endings, domain override addition and idempotent empty-subtable pruning on removal, fail-closed rejection of inline TOML tables, and disk-level `SetUserConfigTierMap` missing-config guidance, non-mutating `--dry-run`, and symlink rejection.
- `TestHygieneAllowAgentAllowOncePolicyAndPrecedence`: Verifies `hygiene.allow_agent_allow_once` profile defaults, omission from shared `DumpConfig` serialization, fail-closed `ConfigError` rejection in shared `.stewardkit.toml` across schema versions, and user-to-local override precedence across Project Mode and Global Mode.
- `TestSpecialistsArchitectHandoffDefaultsPrecedenceSerializationAndBackfill`: Verifies profile-aware defaults, shared/user/local precedence locks, minimal and full TOML serialization, and profile-aware surgical backfill for `[stewardkit.specialists].architect_handoff` while preserving comments and nested `tier_map` subtables.

### internal/detect/detect_test.go

- `TestDetectRepoOnboardingFullPolyglot`: Verifies full repository onboarding detection across polyglot source files, test roots, docs, harnesses, and recommended commands.
- `TestDetectAll27LanguagesAndUnsupported`: Verifies detection across every supported test language alongside unsupported test-file flagging.
- `TestDetectAll9CompanionFormatsAndSymlinkSafety`: Verifies detection of all companion configuration/schema formats while skipping symlinks safely.
- `TestDetectBoundedWalkAndSkipDirs`: Verifies directory-walk bounds and skipping of ignored/vendor/build directories.
- `TestDetectCLIOptionInjectionAndEdgeCases`: Verifies safe handling of option-like filenames, empty directories, and edge-case repository layouts.
- `TestDetectHarnessesAndSkillsIsolation`: Verifies installed harness detection and specialist skill counting isolation under custom home directories.
- `TestDetectDelegatesHarnessContainmentDirLinkDotDot`: Verifies symlinked parent-traversal containment when delegating harness path resolution.
- `TestReadSkillTextBoundedUTF8AndTruncation`: Verifies bounded UTF-8 reading and safe multibyte truncation when inspecting skill definitions.
- `TestParseSkillFrontmatterLargeContinuations`: Verifies linear-time YAML frontmatter parsing on large indented continuations.
- `TestDefaultCountSpecialistSkillsConfigGate`: Verifies that default specialist skill counting respects active configuration gates and harness paths.
- `TestDetectMarshalJSONRedactsSecretsWithoutMutation`: Verifies that `detect` report and rule-file JSON marshalers disable HTML escaping, emit non-nil empty arrays, and redact embedded secrets without mutating caller structs.

### internal/doctor/doctor_test.go

- `TestRunDoctorPassesHealthyRepoAndJSONPayload`: Verifies that `RunDoctor` passes cleanly on a healthy repository and produces the expected structured JSON payload.
- `TestValidateKitManifestsAndManifestFailures`: Verifies embedded and on-disk plugin/marketplace manifest validation and failure diagnostics for malformed or mismatched manifests.
- `TestCheckDiskSpaceNativeAndOverrides`: Verifies native free-disk-space inspection, threshold enforcement, and custom `disk_check_path` overrides.
- `TestOrchestrationModeMatrixAndSpecialistPolicies`: Verifies doctor specialist-skill checks across every `orchestration_mode` and `require_specialist_skills` policy combination.
- `TestGlobalInstallPartialBrokenAndCodexSplitRoots`: Verifies global installation health checks for healthy, partial, broken, and split-root harness installations.
- `TestCheckGitHygieneBlockedGlobsNegationAndMonorepo`: Verifies git hygiene checks for blocked staged globs, negated allowlist rules, and monorepo subdirectories.
- `TestGlobalExcludedModesUserConfigAndLocalConfigIsolation`: Verifies doctor behavior across Global Mode, Excluded Mode, user config validation, and `.stewardkit.local.toml` isolation.
- `TestCheckRepoSyncCheckTestsParityCheckDocReadersAndNitsHygiene`: Verifies doctor checks covering repo rule sync drift, test-doc parity, doc-reading tests, and nits directory hygiene.
- `TestRunDoctorFailsClosedOnInvalidRepoTargetsAndThirdPartyPluginJSON`: Verifies that `RunDoctor` fails closed on invalid repository target paths and refuses third-party `plugin.json` directories as kit roots.
- `TestDoctorSpecialistsThreeTierStalenessAndConfigBackfill`: Verifies `doctor` reporting across installed, repository-stored, and cached specialist tiers (including stale, invalid, and aged installed specialist warnings), Global Mode ignoring repository specialist directories, and advisory `config_backfill` warnings before and after project and user config backfill.
- `TestDoctorConfigBackfillSimplifyAndSpecialistsWording`: Verifies `doctor` advisory `config_backfill` wording when `[stewardkit.simplify]` (including missing `auto_sweep` keys), `[stewardkit.specialists]`, or both tables are missing across project and user configs, and confirms profile-aware backfill clears the warning cleanly.
- `TestValidateKitManifestsMarketplaceAndBundledSkillHardening`: Verifies `ValidateKitManifests` against the live repository root, `.claude-plugin/marketplace.json` validation (required when present or in source checkouts, optional in copy installs, version alignment, and contained relative plugin `source`), and bundled `skills/*/SKILL.md` enforcement of strict `{name, description}` frontmatter and canonical Odysseus H2 heading order.
- `TestDoctorReportMarshalJSONHardening`: Verifies that `DoctorReport` and `DoctorJSONPayload` JSON marshaling emits non-nil empty slices, disables HTML escaping, and applies defense-in-depth secret redaction across check details and repository paths without mutating the caller.
- `TestCheckNitsHygieneUnknownStatusAndMissingTable`: Verifies that `doctor`'s `nits_hygiene` check emits advisory warnings when active nit entries carry unrecognized statuses or when non-empty category files lack a valid Markdown nits table.
- `TestCheckNitsHygieneMalformedRows`: Verifies that `doctor`'s `nits_hygiene` check emits advisory warnings naming affected category files and line numbers when active nits tables contain malformed or truncated rows.
- `TestCheckGlobalInstallDetectsStaleContentDrift`: Verifies that `checkGlobalInstall` passes on fresh copied or symlinked global harness installations, falls back to embedded `KitAssets` when checking consumer repositories without a local kit root, scans all complete dual-root harness directories, and emits an advisory warning listing sorted drifted files (`plugin.json`, `rules/AGENTS.md`, and managed skill files) with refresh guidance when copied global assets diverge.
- `TestDoctorModelRoutingAndLegacySpecialistAdvisory`: Verifies `doctor`'s `specialists` check surfaces configured routing policy and harness tier-map summaries alongside a non-blocking advisory warning when legacy tailored specialists omit `recommended_model_tier` or `recommended_effort`, and confirms running `SyncRepoSpecialistsMetadata` backfills those fields and clears the warning.
- `TestDoctorSpecialistsTailorMissingOffIncludesModelRoutingSummary`: Verifies `doctor`'s `specialists` check preserves configured `model_routing`, `coordinator_model_routing`, and `tier_map` summary tokens in its detail output when `tailor_missing = "off"` across fail, warn, and pass branches.
- `TestDoctorArchitectHandoffVisibilityAndBackfill`: Verifies `stewardkit doctor` surfaces `architect_handoff` in Check `specialists` and emits/clears `config_backfill` advisories when project or user config omits it.

### internal/findings/findings_test.go

- `TestFindingsRecordAndDropSingleFilePreservesDroppedAndEscapesGFM`: Verifies recording and dropping findings in single-file mode, preserving `Dropped` rows with reasons, and escaping GFM table characters.
- `TestFindingsCompleteAndArchiveSingleFileWithKeepRecent`: Verifies marking branches complete and archiving old entries in single-file mode while retaining the configured recent history.
- `TestFindingsPerBranchDirectoryLifecycleArchiveAndDelete`: Verifies per-branch directory findings lifecycle including creation, completion, archiving, and cleanup deletion.
- `TestFindingsGlobalModesLightProfileDisabledAndSecurityGuards`: Verifies findings handling under Global chat, Global external (including owner-only external directory and file permissions), `light` profile, disabled `docs.findings`, and path-containment guards.
- `TestFindingsSymlinkAndJunctionGuards`: Verifies refusal to read or mutate symlinked or junctioned findings files and directories.
- `TestFindingsFencedCodeTablesAndJSONContract`: Verifies that Markdown tables inside fenced code blocks are ignored and JSON output conforms to the structured contract.
- `TestFindingsNoOpAndMissingSectionEdgeCases`: Verifies safe no-op behavior and clear handling when target sections or branches are absent.
- `TestFindingsPerBranchArchiveRefusesSymlinkArchiveDirAndSource`: Verifies that per-branch findings archiving refuses symlinked archive destinations and symlinked source files.
- `TestListFindingsSingleFileParsingAndStatusFilters`: Verifies single-file findings parsing across standard table layouts, fenced code blocks, escaped pipes, status categorization, missing drop-reason detection, case-insensitive status filtering, stopping at completed sections, and non-null empty JSON arrays.
- `TestListFindingsFollowupCheckinBoundary`: Verifies `hygiene.max_followups_before_checkin` threshold evaluation at, above, and disabled (`light` profile) boundaries independently of active status filters.
- `TestListFindingsDirModeDisabledMissingAndConfigMatrixModes`: Verifies `ListFindings` across per-branch directory mode, missing ledger files, disabled `docs.findings`, Global chat, Global external, and Excluded modes without modifying repository directories.
- `TestListFindingsSymlinkAndJunctionRefusal`: Verifies that `ListFindings` refuses symlinked, dangling-symlinked, and junctioned ledgers and external-state ancestor directories across Project and Global external modes.
- `TestListFindingsStatusTaxonomy`: Verifies `ListFindings` status classification across `Open`, `Closed`, `Resolved`, `Done`, `Fixed`, `Verified`, `Dropped`, and follow-up variants so `Fixed` and `Verified` rows count as closed.
- `TestCompleteBranchUpsertAndClearActive`: Verifies that `CompleteBranch` upserts an existing unmerged `Completed Branches` row for the same branch in place across placeholder merge markers rather than duplicating rows, and clears non-dropped active branch rows under `--clear-active` while preserving all `Dropped` rows and reasons.
- `TestFindingsJSONMarshalingNoEscapeAndNonNilSlices`: Verifies that `FindingsListResult`, `FindingItem`, and `FindingsActionResult` JSON marshaling disables HTML escaping, emits non-nil empty arrays, and redacts embedded secrets without mutating caller values.
- `TestClearActiveBranchRowsLinearTimeManyTables`: Verifies that `clearActiveBranchRows` splices across large numbers of active findings tables in linear time while preserving all `Dropped` rows and reasons.
- `TestFindingsHygieneIntegrityAndNonConvergence`: Verifies findings ledger structural-integrity detection (duplicate IDs, unknown statuses, malformed rows, mixed active branches, deleted committed dropped rows versus archived rollover, completion-stamp enforcement unless `--force` is passed, and fail-closed staged missing-blob and staged ancestor-symlink rejection), consecutive-round same-file non-convergence warnings, and config-matrix behavior across `light`, Excluded, Global chat, and Global external modes with JSON envelope parity.
- `TestHasOpenSecurityFindingAndActiveLedger`: Verifies that `HasOpenSecurityFinding` matches only active open or follow-up security findings by Bar label, finding ID prefix or suffix, or summary wording while ignoring closed or dropped items and non-matching prefixes, and that `HasActiveLedger` returns true only for Project Mode with a non-empty findings path or Global Mode with external state storage while returning false for nil config, blank findings paths, chat-only Global Mode, and Excluded Mode.

### internal/fsutil/exec_resolve_test.go

- `TestResolveSafeExecutable_InvalidBinaryNames`: Verifies rejection of empty, path-qualified, traversal, or control-character binary names.
- `TestResolveSafeExecutable_GhAndGitDecoyAndExtraBlockedDirs`: Verifies that `gh` and `git` resolution skips decoys located inside the workspace or extra blocked directories.
- `TestResolveSafeExecutable_PrefixBoundaryAndCaseSensitivity`: Verifies sibling-directory prefix boundary checks and OS-appropriate case sensitivity when comparing blocked paths.
- `TestResolveSafeExecutable_SymlinkContainment`: Verifies that symlinked executables resolving back into blocked workspace directories are rejected.
- `TestResolveSafeExecutable_SkipsEmptyDotAndRelativePATH`: Verifies that empty, current-directory, and relative `PATH` segments are skipped during executable lookup.
- `TestResolveSafeExecutable_WindowsPATHEXTAndPOSIXExecBit`: Verifies Windows `PATHEXT` suffix matching and POSIX executable-bit enforcement.

### internal/fsutil/fsutil_test.go

- `TestIsSymlinkOrJunction`: Verifies symlink and junction detection on regular files, directories, symlinks, and missing paths.
- `TestIsWithinRootForOS`: Verifies cross-OS containment checks across POSIX and Windows path formats, case sensitivity, sibling prefixes, and `IsTrulyAbsoluteEnvPath` validation for POSIX, drive-qualified, and UNC environment paths.
- `TestEnsureContained`: Verifies repository path containment enforcement against parent traversals, external absolute paths, foreign drives/UNC roots, and symlinks.
- `TestResolvePathStrictCycles`: Verifies strict symlink resolution across existing, missing, and dangling paths while rejecting direct, mutual, and relative symlink loops.
- `TestCanonicalizeExistingPrefix`: Verifies canonicalization of existing path prefixes with uncreated trailing components.
- `TestReadRegularUTF8Bounded`: Verifies bounded UTF-8 file reading, oversized-file rejection, invalid-UTF-8 rejection, and symlink refusal.
- `TestReadRegularUTF8InRootAndOpenInRoot`: Verifies root-confined opening and bounded UTF-8 reading against escape attempts and symlinks.
- `TestRawParentDir`: Verifies raw parent-directory extraction along with `SplitRawSegments`, `JoinPreservingRaw`, and `JoinPreservingRawSegments` without prematurely collapsing lexical parent segments.
- `TestResolveDirStrictCycles`: Verifies strict directory resolution and loop detection across valid, missing, and cyclic directory symlinks.
- `TestRootSymlinkDotDotContainment`: Verifies containment when root-relative paths combine symlinks with parent-directory traversals.
- `TestWriteFileAtomic`: Verifies atomic file writes, POSIX mode preservation, umask handling, and clean failure without partial files.
- `TestWriteFileAtomicInRoot`: Verifies root-confined atomic writes refusing out-of-root and symlinked destinations.
- `TestFreeDiskGB`: Verifies native free-disk-space querying on valid directories and error reporting on invalid paths.
- `TestVerifiedDirRootAndSymlinkLeafHelpers`: Verifies cross-OS trailing directory-marker stripping, volume-name parsing, parent-traversal segment detection, symlink-leaf and symlink-before-parent-traversal rejection in `VerifyExistingDirNotSymlink` and `ValidateDirPathNoSymlinkLeaf`, and TOCTOU-safe segment-by-segment `os.Root` directory opening and private-mode creation in `OpenVerifiedDirRoot`, `OpenVerifiedSegmentsInRoot`, and `EnsureVerifiedSegmentsInRoot` without mutating targets through symlinks or invalid segments.
- `TestOpenRootAncestorWalkers`: Verifies `os.Root` ancestor-walking helpers (`OpenVerifiedChildRoot`, `OpenVerifiedSegmentsInOpenRoot`, `ValidateExistingAncestorsInOpenRoot`, and `InspectRelPathInOpenRoot`) across valid top-level and nested files or directories, missing paths, invalid or traversal segments, non-directory intermediates, symlink rejection, owned-handle cleanup, and literal POSIX backslashes.

### internal/fsutil/fsutil_unix_test.go

- `TestReadRegularUTF8BoundedRejectsFIFOWithoutBlocking`: Verifies that `ReadRegularUTF8Bounded` rejects POSIX named pipes (FIFOs) immediately without blocking.
- `TestOpenInRootAndReadRegularUTF8InRootRejectFIFOWithoutBlocking`: Verifies that `OpenInRoot` and `ReadRegularUTF8InRoot` reject POSIX FIFOs immediately without blocking.

### internal/fsutil/safe_out_test.go

- `TestWriteFileSafelyForRepoPermissionsAndInvalidPaths`: Verifies `WriteFileSafelyForRepo` nested directory creation and expected POSIX permissions for in-repo versus external output paths, along with fail-closed rejection of blank, NUL-containing, trailing-separator, trailing dot or parent-traversal, and existing-directory targets.
- `TestStripWinExtendedPrefixForwardAndBackslashForms`: Verifies that `stripWinExtendedPrefixAlways` normalizes Windows extended, local-device, and UNC prefixes across both backslash and forward-slash forms while leaving regular POSIX paths unchanged.

### internal/fsutil/safe_out_unix_test.go

- `TestWriteFileSafelyForRepoSymlinksLoopsFIFOAndLiteralBackslashUnix`: Verifies on POSIX systems that `WriteFileSafelyForRepo` preserves literal backslashes in filenames while rejecting symlink leaf targets, in-repo symlink directory traversals, symlink loops, dangling intermediate symlinks, and POSIX named pipes (FIFOs) without blocking.

### internal/fsutil/walk_root_test.go

- `TestWalkRootBounded`: Verifies bounded `os.Root` directory traversal across deterministic lexicographical ordering, `StartRelDir` prefixing, default skip-directory pruning without counting skipped directories, depth, directory, entry, file, and total-byte budget caps, symlink directory and file rejection without charging budget, nil root and state guards, and fail-closed empty budgets.
- `TestReadBudgetedRegularUTF8InOpenRoot`: Verifies budgeted regular UTF-8 reading inside open `os.Root` handles, `onRead` callback timing, already-loaded deduplication without double-charging, budget charging on NUL-bearing, invalid-UTF-8, empty, and oversized files, pre-filtering via known `FileInfo` metadata, and case-insensitive versus case-sensitive `os.SameFile` path aliasing.
- `TestDefaultSkipDirsAndNormalizeLineEndings`: Verifies canonical default skip-directory matching in case-insensitive (`IsDefaultSkipDir`) versus exact-case (`IsDefaultSkipDirExact`) modes and lazy `NormalizeLineEndings` conversion across empty, `LF`, `CRLF`, lone `CR`, and mixed line-ending inputs.

### internal/gitutil/engines_test.go

- `TestStagedSnapshotAndChunkingHelpers`: Verifies `StagedSnapshot` subpath mapping, prefix child detection, `CheckAncestors` fail-closed rejection of staged ancestor symlinks, non-regular entries, and case-colliding tainted ancestors under `core.ignorecase=true`, bounded blob and batch reads, UTF-8 and size-limit enforcement, deduplicated prefix blob streaming with logical-byte and file-count limits, sticky symlink taint on case-insensitive lookups, bounded exclude/literal pathspec chunking, and `DiffChunkAccumulator` concatenation.
- `TestPorcelainStatusAndParsers`: Verifies `ParsePorcelainZ`, `RunPorcelainStatusZ`, and porcelain filter helpers across renames, copies, staged/worktree modifications, untracked and ignored entries, subpath scoping, dirty-file collection, and worktree, HEAD, and dual-staged divergence classification.
- `TestSynthesizeUntrackedDiff`: Verifies `EscapeSyntheticDiffPath` and `os.Root`-contained `SynthesizeUntrackedDiff` across silent strict-UTF-8 and diagnostic modes, handling empty files, binary skipping, invalid UTF-8 replacement, symlink refusal, file-count and byte caps, and header path transforms.
- `TestDoublestarBlockedAndIgnoreGlobs`: Verifies `doublestar/v4`-backed pattern sanitization, linear-time unclosed-bracket handling, literal brace preservation, directory-only glob boundaries, POSIX suffix and ignore-glob matching, safe directory pruning without over-pruning, case-sensitivity options, and audit path pattern matching.

### internal/gitutil/gitutil_test.go

- `TestGitRepoHelpersEndToEnd`: Verifies end-to-end git repository inspection helpers including top-level root, prefix, branch, HEAD, status, and diff execution.
- `TestRunGitWithLimitsOutputTooLarge`: Verifies that `RunGitWithLimits` aborts cleanly with an error when git output exceeds the configured byte limit, and verifies `NewLimitedBuffer` boundary capping, single exceed-callback invocation, zero-limit handling, and race-free concurrent reads and writes.
- `TestInferDefaultBranchIgnoresInvalidOriginHead`: Verifies that default-branch inference ignores malformed, option-like, or control-character `origin/HEAD` targets and falls back safely.
- `TestRunGitTimeoutAndWaitDelay`: Verifies context deadline enforcement and subprocess wait-delay termination for stalled git commands.
- `TestInferDefaultBranchMasterFallback`: Verifies fallback to `master` when `origin/HEAD` and `main` are absent.
- `TestValidateGitRefRejectsOptionInjection`: Verifies rejection of leading-dash option-injection strings, whitespace, and control characters in git refs.
- `TestNormalizeBaseBranchNameRejectsInvalidRefs`: Verifies fail-closed base-branch normalization against crafted, option-like, dangling, and control-character refs.
- `TestCurrentBranchValidation`: Verifies fail-closed validation of option-like and control-character current branch names.
- `TestMatchBlockedStagedGlobs`: Verifies staged-file matching against default and custom blocked globs including negated allowlist rules and last-match-wins ordering.
- `TestBlockedStagedGlobEdgeCases`: Verifies edge cases in blocked staged glob matching including character classes, escapes, directory anchors, and path separators.
- `TestBlockedStagedGlobUnclosedBracketStressLinear`: Verifies linear-time glob matching without stalls on adversarial inputs containing unclosed character brackets.
- `TestBlockedGlobMatcherReuseParity`: Verifies that nil, zero-value, and blank `BlockedGlobMatcher` instances return false, and that repeated forward and reverse matching passes reuse internal buffers without leaking state while maintaining exact parity with `MatchesBlockedStagedGlob` and `MatchBlockedStagedGlobs`.
- `TestFormatGitErrDetailSanitizesSecretsURLsAndANSI`: Verifies that `gitutil` error sanitization redacts provider tokens, PEM private keys, and URL-embedded credentials while stripping ANSI/C1 escapes and control characters.
- `TestGitSubprocessErrorsSanitizeStderr`: Verifies that errors returned by `gitutil` subprocess helpers sanitize and redact secrets, URL credentials, and terminal escapes echoed in git stderr.
- `TestSanitizeGitErrTextPlaceholderTokenParity`: Verifies parity between `gitutil` and `prescreens` placeholder-token filtering so high-entropy secrets containing placeholder substrings are still redacted while genuinely synthetic placeholders remain untouched.
- `TestStripTerminalControlsSingleLineAndFastPath`: Verifies single-line versus multiline terminal-control stripping, ANSI/OSC/BiDi removal, invalid-UTF-8 replacement, and clean-input fast-path preservation.
- `TestParseDiffNumstatZ`: Verifies NUL-delimited `git diff --numstat -z` parsing across empty inputs, text line deltas, binary entries, paths with spaces, tabs, literal backslashes, and newlines, and safe ignoring of malformed, negative, or half-binary records.
- `TestDiffNumstatEndToEnd`: Verifies end-to-end `DiffNumstat` line-delta and binary reporting across committed range diffs, single-ref literal pathspec filtering with case-insensitive matching and magic-prefix isolation, staged and working-tree diffs with option-like and glob-metacharacter filenames, and fail-closed range and path validation.

### internal/harnesses/harnesses_test.go

- `TestCanonicalSpecsMatchConfigValidHarnessesAndMetadata`: Verifies that canonical harness specifications align with `config.ValidHarnesses` and carry complete metadata.
- `TestRepoManagedTargetsDefaultAndDeduplication`: Verifies default multi-harness repository targeting, shared `AGENTS.md` deduplication under Antigravity's byte cap, and legacy Junie omission.
- `TestRepoManagedTargetsGeminiDeduplicationAndJunieLegacy`: Verifies Antigravity/Gemini `GEMINI.md` deduplication with cap retention and opt-in legacy `.junie/guidelines.md` generation.
- `TestResolvePathsCrossOSAndHermesHome`: Verifies cross-OS global rule and skill path resolution honoring `$XDG_CONFIG_HOME`, `%APPDATA%`, and `$HERMES_HOME`.
- `TestResolvePathsAmbientEnvContainedInCustomHomeOnly`: Verifies that ambient environment overrides pointing outside an explicit custom home directory are ignored while in-home overrides are honored.
- `TestDetectGlobalHarnessesRespectsXDGAppDataHermesAndNeverCreatesDirs`: Verifies installed harness auto-detection across environment overrides without creating directories on disk.
- `TestDetectGlobalHarnessesDisambiguatesGeminiAndWindsurfDualRoots`: Verifies disambiguation of Antigravity versus Gemini CLI markers under `~/.gemini` and dual Windsurf config roots.

### internal/hooks/compact_test.go

- `TestHooksCompactReminderHardeningRegressions`: Verifies `BuildCompactReminder` `hookSpecificOutput` envelope emission, non-mutating deep-copy secret redaction without HTML escaping, Excluded Mode omission, untrusted branch and event ANSI/newline/BiDi sanitization with CommonMark dynamic backtick fencing, and zero-git-spawn Global Mode `InstallHarnessHooks` and `CheckHarnessHooks` execution via `SkipGitContext`.
- `TestCompactReminderModelRoutingCoordinatorAndHarnessFilter`: Verifies `BuildCompactReminder` includes routing policy, coordinator skill path, coordinator recommendation, and `--harness`-filtered `tier_map` in structured and Markdown output, escalates the coordinator recommendation when a sweep freeze is active, fails closed on blank `STEWARDKIT_HARNESS` overrides, and remains silent in `ModeExcluded`.
- `TestCompactReminderCoordinatorFailClosed`: Verifies `BuildCompactReminder` fails closed without falling back to an installed coordinator skill when a Project Mode repo coordinator fails Gate E anti-poisoning validation, declares a mismatched domain, falls below its minimum tier/effort floor, or targets an external symlink.
- `TestBatch2AHarnessSessionStartAndMatchers`: Verifies Turn-zero `SessionStart` empty matchers and `--harness` flags across `claude`, `factory`, and other harness lifecycle hook specs, plus subagent spawn tool coverage in `gemini` and `kiro` tool hook matchers.
- `TestBatch2ACompactReminderProfileActionsAndHints`: Verifies profile-calibrated `Coordinator Action` guidance, Turn-zero Hard Ban reminder wording, conditional `tier_map` and coordinator skill onboarding hints, and `Coordinator Tier Map Models` rendering when `tier_map` is configured.
- `TestBuildCompactReminder_CoordinatorAckLatchC2`: Verifies `BuildCompactReminder` writes the external coordinator acknowledgment latch whenever pause-and-verify is required under the active profile (`strict` always, `standard` on escalated phases only) and skips latch creation under `light`, `off`, `single-agent`, excluded, or non-git modes.
- `TestCompactReminder_CoordinatorModelRoutingActionMatrix`: Verifies `BuildCompactReminder` renders profile-calibrated `Coordinator Action` guidance for `coordinator_model_routing` across `off`, `auto`, and `advisory` under `light`, `standard`, and `strict` profiles, omitting the action line when `off`.
- `TestBuildCompactReminder_KeptSecurityFindingsEscalation`: Verifies `BuildCompactReminder` escalates `coordinator_recommendation` under `standard` profile when a pending sweep receipt has a failed `security-audit` pass or when `docs/findings.md` holds a kept security finding even without open non-security count.
- `TestBuildCompactReminder_ArchitectSpecReinjection`: Verifies `hooks compact-reminder` re-injects active branch Architect Spec metadata and `architect_handoff` mode with secret redaction, clean absent-spec hints, excluded-mode suppression, and non-git pass-through.

### internal/hooks/git_run_test.go

- `TestHooksGitRunHardeningRegressions`: Verifies fail-closed `pre-push` handling on empty or nil stdin, `PRE_COMMIT_*` environment fallback, genuine delete/tag-only pass-through, multi-ref duplicate-SHA reporting, `pre-push` committed-HEAD enforcement for `blocked_new_globs` and `ratchet_no_growth_globs` when masked by uncommitted working-tree reverts or deletions, single-pass `--no-renames` `pre-commit` move detection for `repo_sync`, `protected_files`, and `blocked_staged_globs`, zero-git-spawn `commit-msg` fast paths, and delegated `fix_verify_receipt` integrity enforcement (schema version, tree hash, Hard Ban attribution, and last-write-wins semantics).
- `TestGitHooksRunRollingReleaseBaseRefOverride`: Verifies `STEWARDKIT_BASE_REF` and `--base` handling across `pre-commit`, `pre-push`, and `commit-msg` on rolling-release branches while preserving `default_branch` and `default_branch_push` enforcement on `git.default_branch`, keeping staged `protected_files` blocking active, and failing closed on invalid, nonexistent, or self-referential base refs.
- `TestPreCommitAutoFixVerifyReceiptProfiles`: Verifies profile-scaled `fix_verify_receipt` pre-commit hook enforcement when an open-findings receipt exists (`light` skipped, `standard` advisory warning escalated via `STEWARDKIT_REQUIRE_FIX_VERIFY`, and `strict` fail-closed blocking bypassed by `STEWARDKIT_SKIP_FIX_VERIFY` or a distinct-triager `--pre-commit --pass fix-verify` stamp).
- `TestRunGitHook_PreCommitFixVerifyFailClosedSEC1`: Verifies fail-closed `pre-commit` `fix_verify_receipt` handling on corrupt JSON, wrong schema version, mismatched non-exempt tree hash, oversized receipts, symlinked receipt files, corrupt spawn logs, and tampered negative finding counts across `strict` (blocking unless `STEWARDKIT_SKIP_FIX_VERIFY` is enabled) and `standard` (warning unless escalated via `STEWARDKIT_REQUIRE_FIX_VERIFY`) profiles, while confirming that a benign absent initial receipt skips cleanly.

### internal/hooks/guard_test.go

- `TestHooksGuardHardeningRegressions`: Verifies `EvaluateGuard` resistance to shell and git parser bypass vectors (backgrounding, subshells, command substitutions, redirections, shell wrappers, fail-closed `env -S` / non-Bash dialect / ANSI-C escape rejections, `git -C`, and mutating subcommand flag precedence), cross-session `git_hook_bypass` blocking (`--no-verify`, `-n`, and `core.hooksPath` overrides), Lead Hard Ban and active-freeze enforcement on mutating `stewardkit` workflow commands (`sync`, `init`, `scaffold-ci`, `findings`, `check-tests --scaffold --write`) and `gh pr` commands (while permitting `--dry-run`, `--check`, and `--help`), subdirectory `cwd`, Global Mode `.git` root freeze resolution, case-folded prefix and Windows drive/root-relative containment, fail-closed NUL/symlink-loop handling, non-destructive multi-rule `allow-once` token preservation, and zero-git-spawn Global and Excluded Mode evaluation.
- `TestGuardSubagentSpawnBindingAndCitation`: Verifies `EvaluateGuard` enforces specialist `SKILL.md` path and `Loaded skill:` citation binding on `PreToolUse` subagent-spawning tool calls (`Agent`, `Task`, `invoke_subagent`)—including built-in read-only `research`, `Explore`, and `Plan` subagents—under delegating orchestration modes (with single-use `allow-once --action all` override and clean pass in `single-agent` or Excluded Mode), and verifies `PostToolUse` `Loaded skill:` citation checking on subagent responses.
- `TestGuardAntigravityProtojsonAndStopHook`: Verifies Antigravity wire-format auto-detection and `--format antigravity` strict protojson output on allow, deny, `SessionStart` compact reminders, and `Stop` active-freeze continuation reminders, alongside `swarm` subagent-spawn specialist binding with real regular-file `SKILL.md` verification and Lead conversation identification via `STEWARDKIT_LEAD_CONVERSATION_ID`.
- `TestGuardBlockedNewGlobsPreToolUse`: Verifies `EvaluateGuard` enforces `bar.blocked_new_globs` on `PreToolUse` file-write and subagent-spawn tool calls (`invoke_subagent`, `Agent`, `Task`, and `swarm`), denying newly created paths matching blocked globs while allowing edits to existing files, negated allowlist paths, safe non-path references, single-use `allow-once` overrides, and Global Mode skips, while failing closed on missing roots, non-directory ancestors, regular-file directory probes, symlink escapes, and relative, absolute, tilde, subdir-`Cwd`, and simulated Windows drive/root-relative `..` paths (while keeping `..` `SKILL.md` references strictly rejected), and verifying canonical bare-filename language parity, inline existence inspection with case-insensitive deduplication, memoized parent-directory canonicalization, fail-closed inspection-budget and combined prompt/task scan-byte cap handling, and multi-rule deny wording.
- `TestGuardSubagentDomainMismatch`: Verifies `EvaluateGuard` enforces `subagent_domain_mismatch` on `PreToolUse` subagent-spawning tool calls (`Agent`, `Task`, and sharded `swarm` `tasks`), denying `git-workflow`-bound prompts carrying content-mutating `stewardkit` commands including `uninstall-repo` and nonexistent `skills --check` flags (across bare, path-qualified, Windows executable, leading-flag, chained, quoted, `=`-joined quoted flag-value, and explicit `=false` flag forms, UTF-8 case-folding prefixes, frontmatter `domain` overrides with ANSI/BiDi/malformed slug validation and fallback, external parent-directory fallbacks, and single-paragraph or template-placeholder `Loaded skill:` bindings) while allowing read-only, `init --detect`, `--dry-run`, `--check` (on `sync`/`scaffold-ci`), and help/version commands as well as `documentation` prompts referencing `git-workflow/SKILL.md`, denying multi-domain `Loaded skill:` bundling across prompts, `swarm` `tasks`, and multi-line placeholder `brief`/`prompt` bindings paired with `swarm` `tasks` or sibling prompt keys while permitting duplicate same-domain citations, honoring single-use `allow-once --action all`, `single-agent` mode, and valid Specialist Author prompts, rejecting symlinked `SKILL.md` targets and in-repo intermediate symlink containment bypasses, and enforcing fail-closed `Loaded skill:` path-check cap and combined prompt/task scan-byte cap handling while permitting bounded passive prose references and maintaining linear-time scanning on repeated `Loaded skill:` prefixes.
- `TestPreToolUseSubagentModelFloorGuard`: Verifies `EvaluateGuard` enforces `model_below_floor` on `PreToolUse` subagent calls when an explicit model's highest mapped tier falls below the bound specialist's floor, permits shared higher-tier models and explicit per-domain overrides without false positives, emits non-blocking advisories for omitted, `inherit`, or unmapped models, enforces the Specialist Author bootstrap floor before a skill exists on disk, honors `allow-once` overrides and `model_routing = "inherit"`, and guides unbound exploration subagents toward `researcher` and `architect` specialists.
- `TestBatch2AConfigAntiTamperAndEveryCommitPRReceipt`: Verifies unconditional `hooks guard` anti-tamper blocking on `.stewardkit.local.toml` and user `config.toml` writes or shell redirects across all profiles without false positives on unrelated temp configs, plus `every-commit` PR creation/readiness/merge `sweep_receipt_unverified` blocking and `allow-once --action git-mutate` consumption.
- `TestBatch2AModelInheritBlockedOptionalTierMapAndSwarmWorkers`: Verifies profile-scaled `hooks guard` model routing enforcement across `light`, `standard`, and `strict` profiles with optional or partial `tier_map`, schema-less tool exemption, nested `swarm` worker validation, `model_inherit_blocked` and `model_below_floor` denials, and `allow-once --action model-inherit` consumption.
- `TestBatch2ASpecialistIntegritySubagentTypeAndWriteAuthority`: Verifies `hooks guard` specialist integrity checks including Gate A–E validation on `invalid_specialist_skill`, rejection of bundled `steward-*` skills as specialist bindings, `git-workflow` hook-installation authority boundaries, and `subagent_type` domain compatibility under `strict` profile.
- `TestEvaluateGuard_CoordinatorAckLatchLifecycleC2`: Verifies the coordinator acknowledgment latch lifecycle across `hooks guard`: active latches block subagent and `swarm` spawns with `coordinator_pause_required`, `Stop` events clear the latch cleanly without deadlocking, and `light`, `off`, or expired-TTL states allow spawns.
- `TestEvaluateGuard_ObservedSpawnTelemetryEndToEndC5`: Verifies end-to-end observed spawn telemetry from `hooks guard` recording into `spawn_log.json` through `sweepreceipt.StampPass` cross-verification, rejecting mismatched stamped effort while accepting matching effort.
- `TestEvaluateGuard_ArchitectSpecAdvisoryAndLeadSafeSpecCLI`: Verifies `hooks guard` permits external-state `stewardkit spec` commands for Lead and `architect` sessions under Hard Ban #1 and active freezes, rejects in-repo `--home` tampering, enforces conditional hard-blocking `architect_spec_missing` on `always` and multi-file/boundary `auto` coding spawns and Lead `send_message` dispatches (overridable via `allow-once --action architect-spec` or `all`), exempts worker replies and `auditor`, and keeps trivial single-file `auto` edits as non-blocking advisories.

### internal/hooks/harness_parity_test.go

- `TestHarnessHookRegistryAndInstallCheckAll19Harnesses`: Verifies canonical hook-registry ordering, idempotent repo-level and user-level installation, drift checking, surgical comment-preserving Hermes YAML merging, Cline managed-script validation, fail-closed rejection with rationales for non-applicable harnesses, dotfiles-symlinked user-level parent preservation (including `$HERMES_HOME`), and symlink refusal across JSON, YAML, and script targets.
- `TestHarnessWireFormatsGuardAndCompactReminderParity`: Verifies wire-format validation, stdin payload auto-detection and normalization, `PreToolUse`, `PostToolUse`, and `Stop` guard evaluation, and wire-formatted guard and compaction-reminder output across every supported lifecycle-hook harness format.

### internal/hooks/hooks_test.go

- `TestGitHooksInstallStatusAndUninstall`: Verifies `InstallGitHooks`, `StatusGitHooks`, and `UninstallGitHooks` across initial missing detection, managed-shim installation and status reporting, custom-hook no-clobber protection and `--force` replacement, selective managed-only removal, custom `core.hooksPath` resolution, Excluded Mode handling, and fail-closed symlinked hooks-directory rejection.
- `TestGitHooksRunPreCommitPrePushAndCommitMsg`: Verifies `RunGitHook` across `pre-commit` (default-branch protection with `STEWARDKIT_ALLOW_DEFAULT_BRANCH`, `blocked_staged_globs`, `protected_files` with `STEWARDKIT_ALLOW_PROTECTED`, redacted `secret_scan`, and `repo_sync` drift), `pre-push` (force-push blocking, default-branch push blocking under `pull-request`, sweep-receipt verification on `on-delivery`, exempt-only zero-change pass, and `every-commit` deferral), `commit-msg` (conflict-marker and machine-path blocking plus `STEWARDKIT_REQUIRE_FIX_VERIFY` pre-commit `fix-verify` receipt enforcement), and silent Excluded Mode pass.
- `TestHooksGuardPreAndPostToolUse`: Verifies `EvaluateGuard` for `PreToolUse` (Lead-session repo file edit and mutating `git`/`gh pr` command denials with `hookSpecificOutput`, outside-repo and read-only allows, subagent and `single-agent` allows, single-use consumption and expiry of `allow-once` tokens, cross-session force-push, `blocked_staged_globs`, `protected_files`, and active-freeze enforcement, and silent Excluded Mode) and `PostToolUse` instant advisory `additionalContext` feedback for `docs.tests` figure leaks, invalid repo specialists, and `.stewardkit.toml` sync drift.
- `TestHooksCompactReminderAndHarnessInstall`: Verifies `BuildCompactReminder` live workflow state assembly (branch, freeze status, receipt status, open findings, Hard Bans, and mandatory skill re-read paths) across Project, Global, and Excluded modes, alongside `InstallHarnessHooks` and `CheckHarnessHooks` non-clobbering `.claude/settings.json` merging, idempotent `up_to_date` checks, isolated user-level installation, unsupported-harness rejection, Excluded Mode handling, and fail-closed symlinked `.claude` directory rejection.
- `TestHooksJSONMarshalingRedactionAndNoEscape`: Verifies that every exported `internal/hooks` JSON marshaler emits non-null slice fields on zero values, disables HTML escaping for angle brackets and ampersands, and unconditionally redacts embedded secret tokens.

### internal/installer/init_test.go

- `TestInitRepoArchitectHandoffProfilesAndNoArchitectHandoff`: Verifies `init` sets profile-aware `architect_handoff` defaults across `light`, `standard`, and `strict` and honors `--no-architect-handoff`.

### internal/installer/install_global_internal_test.go

- `TestSnapshotDiskSubtreeBounds`: Verifies that global skill subtree snapshotting enforces maximum directory depth, file count, and total byte budgets.
- `TestTargetMatchesSnapshotStreamingFailFast`: Verifies streaming snapshot comparison fails fast on mismatched content or metadata without buffering whole trees unnecessarily.
- `TestPathIsRegularOrSymlinkPropagatesErrors`: Verifies that filesystem errors other than missing-path errors are propagated rather than silently treated as absent targets.

### internal/installer/installer_test.go

- `TestSyncRepoLifecycleCheckDriftBackfillCapAndSymlinks`: Verifies `SyncRepo` drift detection, `--check` read-only validation, backfill behavior, Antigravity byte-cap enforcement, and symlink rejection.
- `TestInitRepoProfilesTeamAuditsCIAndPerBranchFindings`: Verifies `InitRepo` across profiles, team audit defaults, starter doc scaffolding, CI scaffolding, and per-branch findings layouts.
- `TestInstallGlobalEmbeddedSymlinkDryRunDotfilesAndLeafSymlinkRejection`: Verifies `InstallGlobal` using embedded assets across copy/symlink modes, dry-run safety, dotfiles-symlinked parents, and leaf symlink refusal.
- `TestGitattributesEdgeCases`: Verifies `.gitattributes` managed-block handling across existing rules, missing files, and line-ending preservation.
- `TestInstallGlobalRejectsNonEmptyInvalidModeAndConflict`: Verifies fail-closed rejection of invalid install modes and pre-existing conflicting unmanaged files.
- `TestInstallGlobalUninstallIsKitRootGuard`: Verifies that global install/uninstall rejects forged or non-kit directories via kit-root validation.
- `TestInstallGlobalUninstallFailClosedOnSymlinkLoop`: Verifies that global install and uninstall fail closed when encountering cyclic symlinks.
- `TestFindKitRootDoesNotTrustSpoofedCWD`: Verifies that kit-root discovery does not trust spoofed working directories containing third-party `plugin.json` files.
- `TestSyncRepoBackfillConfigAndHarnessesComposition`: Verifies `SyncRepo` with `--backfill-config` standalone and composed with `--backfill-harnesses`, `--check` and explicit-config rejection, dry-run safety, `CRLF` and comment preservation, idempotency, and fail-closed symlink or pre-validation guards.
- `TestInstallerActionTypesMarshalJSONRedactsSecretsWithoutMutation`: Verifies that `installer` action and report JSON marshalers disable HTML escaping, emit non-nil empty arrays, and redact embedded secrets without mutating caller structs.
- `TestCheckCanonicalRulesDuplicationStrictModesAndSymlinks`: Verifies `CheckCanonicalRules` across clean canonical-and-pointer layouts, duplicate heading detection with default advisory warnings versus strict failure modes, secondary non-pointer prose line and byte threshold enforcement, Antigravity-only `GEMINI.md` canonical resolution, missing canonical file and Global Mode skips, `ModeExcluded` and symlink fail-closed rejection, and live repository cleanliness.

### internal/markers/markers_test.go

- `TestUpsertCreatesNewBlockWhenExistingIsEmpty`: Verifies creating a new managed block emits only markers, normalized body, and trailing newline.
- `TestUpsertAppendsWhenMarkersAbsentPreservingExistingLines`: Verifies appending a managed block to unmanaged content preserves existing lines verbatim with clean blank-line separation.
- `TestUpsertReplacesOnlyManagedSpanPreservingBytesAndCRLF`: Verifies replacing an existing managed block preserves surrounding prefix, suffix, whitespace, and `CRLF` line endings byte-for-byte.
- `TestUpsertAppendPreservesCRLFDoubleNewlineWithoutExtraBlankLine`: Verifies appending to a `CRLF` file ending in a blank line avoids extra newlines and matches `CRLF` throughout.
- `TestUpsertIsStrictlyIdempotent`: Verifies that repeated upserts with identical content produce byte-identical output.
- `TestExtractManagedBlockReturnsInnerBodyOrFalse`: Verifies extracting managed-block content returns the trimmed inner body when present and false when absent.
- `TestMalformedMarkersReturnMarkerErrorWithFilenameAndLineNumbers`: Verifies that unclosed, stray, reversed, duplicate, and nested markers return `MarkerError` with filename and offending line numbers.
- `TestRemoveManagedBlockPreservesEOLAndHandlesAllPositions`: Verifies managed-block removal across standalone, leading, middle, trailing, and absent positions while preserving surrounding line endings.
- `TestMarkersIgnoreInlineProseAndFencedCodeBlocks`: Verifies that marker scanning, extraction, upsert, and removal ignore inline prose mentions and backtick/tilde fenced code blocks.

### internal/mdutil/mdutil_test.go

- `TestParseGFMAndFrontmatter`: Verifies `StripYAMLFrontmatter` across empty, standard, BOM/`CRLF`, unclosed, and malformed frontmatter cases, `ParseGFM` heading extraction and line-offset mapping without misparsing frontmatter as Setext headings, and race-free concurrent parsing.
- `TestCodeBlockSpansAndMasks`: Verifies `CodeBlockSpans`, `FencedCodeLineMask`, and `AllCodeLineMask` across backtick, tilde, indented, empty, unclosed, nested, frontmatter-offset, blockquote, and list-item code blocks as well as invalid backtick info strings.
- `TestInlineCodeHelpers`: Verifies `StripInlineCodeSpans` escape handling, unmatched backtick preservation, and linear-time adversarial backtick performance, alongside `UnwrapSingleInlineCode` edge cases, lossless round-tripping with `FormatInlineCode`, and `ExtractInlineCodeSpans` / `StripHTMLCommentsOutsideCode` behavior.
- `TestTableAndMarkdownFormatting`: Verifies strict LF line splitting (`SplitLFLines`), GFM table row splitting, separator detection, pipe and control-character cell escaping (`EscapeTablePipes`, `UnescapeTablePipes`, `EscapeTableCell`), and dynamic backtick fencing (`MaxBacktickRun`, `SafeBacktickFence`, `RenderFencedBlock`).

### internal/nits/nits_test.go

- `TestMarkdownTableParsingStatusesFingerprintsAndLinearPerformance`: Verifies Markdown nit table parsing, allowed statuses, deterministic fingerprinting, and linear-time parsing performance.
- `TestAddNitProjectGlobalExcludedValidationAndSymlinks`: Verifies adding nits across Project, Global, and Excluded modes with input validation and symlink rejection.
- `TestArchiveNitsCountNitsAndSymlinkJunctionGuards`: Verifies nit counting, archiving resolved entries, and refusal to operate on symlinked or junctioned nit files.
- `TestContainmentHelpersAssertAndMkdirMaybeUncreated`: Verifies nits containment helpers and safe directory creation for uncreated nested directories, including custom directory and file permission helpers (`MkdirContainedNoSymlinksWithPerm` and `WriteContainedMarkdownFileWithPerm`).
- `TestGlobalModesArchiveSyncParseFileAndTitleTruncation`: Verifies archive and resolve behavior in Global modes (including owner-only external directory and file permissions) and `ParseNitsFile` containment and symlink rejection.
- `TestStripTrailingLifecycleClausesLinearPerformanceAndCurlyApostrophe`: Verifies linear-time stripping of trailing lifecycle clauses including curly-apostrophe variants.
- `TestListNitsProjectModeFilteringCountsArchiveAndEdgeCases`: Verifies category validation, resolved-status classification, Project Mode nit listing, status and category filtering, archive inclusion, deterministic sorting, skipping non-table or reserved files, and disabled or missing `docs.nits_dir` handling with non-null JSON collections.
- `TestListNitsGlobalModesExcludedOverrideAndSymlinkRefusal`: Verifies `ListNits` across Excluded, Global chat, and Global external modes, explicit `--nits-dir` overrides and traversal rejection, and symlink refusal for nits directories, category files, archive paths, and external-state ancestors.
- `TestDetectCurrentGitBranchUnbornHead`: Verifies that `DetectCurrentGitBranch` resolves branch names on unborn HEAD repositories via symbolic-ref fallback while continuing to return empty strings for detached HEAD and non-git directories.
- `TestParseNitsTextMalformedRowsDetection`: Verifies that `ParseNitsText` continues parsing valid rows across a nits table while recording line numbers of malformed or non-pipe rows in non-nil `MalformedRows` without falsely flagging trailing prose after table terminators.
- `TestNitsJSONMarshalingNoEscapeAndNonNilSlices`: Verifies that `NitsFile`, `AddNitResult`, `ArchiveResult`, and `NitsListResult` JSON marshaling emits non-nil arrays and maps, disables HTML escaping, and redacts embedded secrets.
- `TestMalformedNitsRowsPreservedLosslesslyAcrossMutations`: Verifies that malformed and interleaved nits table rows round-trip losslessly in place across `RenderNitsFile`, `AddNit`, and `ArchiveNits` without dropping or shifting surrounding lines.
- `TestLintNitsHygieneAndConfigMatrix`: Verifies `LintNits` detection of malformed rows, missing tables, unknown statuses, duplicate explicit IDs, duplicate open fingerprints, monolithic nits files, symlink fail-closed rejection (including staged ancestor symlink and `core.ignorecase=true` collision rejection via `StagedSnapshot.CheckAncestors`), `exempt_review_files` drift in default versus strict modes, profile and Global/Excluded mode handling, and non-nil, HTML-unescaped, secret-redacted JSON serialization.
- `TestNitsCMD07ResolveAddDedupArchiveCategoryAndListUnlinked`: Verifies `ResolveNit` lookup by explicit ID, fingerprint, and fingerprint prefix with category scoping, ambiguity and input validation fail-closed behavior, surrounding Markdown preservation, `AddNit` open-row fingerprint deduplication with opt-in duplicate bypass, single-category `ArchiveNits` filtering, and unlinked open nit filtering in `ListNits`.

### internal/perfspecs/specs_test.go

- `TestPerfSpecsRegistryContractCoversAllSupportedLanguages`: Verifies that the performance specification registry covers every supported language with valid metadata and rules.
- `TestSkillsDomainsAndCompanionFormatLookupParity`: Verifies parity between performance spec language/companion-format mappings and specialist skill domain routing.
- `TestAllHunkRulesPositiveAndNegativeFixtures`: Verifies every diff-hunk performance rule against positive trigger fixtures and negative non-trigger fixtures.
- `TestAllPrescreenRulesPositiveAndNegativeFixtures`: Verifies every static performance pre-screen rule against positive and negative fixtures.
- `TestLanguageIsolationAndLookaroundParityEdgeCases`: Verifies per-language rule isolation and lookaround-free matcher parity on boundary edge cases.
- `TestResolvePerfFocusDomainsOrderingAndRouting`: Verifies deterministic ordering and domain routing when resolving performance focus domains from diff surfaces.
- `TestAdversarialWildcardsAndReDoSLinearTime`: Verifies linear-time performance and ReDoS resistance across adversarial wildcard and pattern inputs.

### internal/prescreens/dedup_test.go

- `TestDedupType1ExactClonesSameFileDiffVsDiffAndDiffVsRepo`: Verifies exact structural clone detection across diff-versus-repository (ignoring comments), diff-versus-diff coalescing into a single finding, and non-overlapping same-file duplicates.
- `TestDedupType2NormalizedMultiLanguage`: Verifies identifier- and literal-normalized structural clone detection across Go, Python, TypeScript, Rust (preserving lifetimes and character literals), and SQL (case-folded keywords).
- `TestDedupProdVsTestPartitionAndThresholds`: Verifies multi-language production-versus-test path classification, strict separation preventing cross-partition matches, and distinct minimum line thresholds for production and test partitions.
- `TestDedupAntiNoiseBuiltInSkipsAndIgnoreGlobs`: Verifies suppression of import, struct, and constant declarations, built-in vendored, generated, binary, and non-source skips, custom `ignore_globs` filtering, and the fast path when no eligible source files appear in the diff.
- `TestDedupSecretRedactionAndRunnerContract`: Verifies that `RunStaticPrescreens` and `ScanRepoDedupClusters` redact embedded secrets from snippets and JSON output, keep `dedup_prescreen` strictly advisory, and skip cleanly when disabled.
- `TestDedupSecurityContainmentAndAdversarialLinearTime`: Verifies fail-closed symlink containment skipping escaping files and directories alongside bounded linear-time execution on large degenerate assignment runs and repetitive periodic source files.
- `TestCloneClusterAndOccurrenceJSONNoEscapeAndNonNil`: Verifies that `CloneCluster` and `CloneOccurrence` JSON marshaling emits non-nil empty arrays, disables HTML escaping, and redacts embedded secrets.

### internal/prescreens/prescreens_test.go

- `TestDiffParserHandlesCQuotedPathsBinaryAndSpoofing`: Verifies unified diff parsing for C-quoted paths, binary files, and spoofed diff header lines inside hunks.
- `TestSecretScanDetectsTokensRedactsSnippetsAndSkipsPlaceholders`: Verifies secret detection across supported token formats, mandatory snippet redaction, and placeholder filtering.
- `TestPythonCompatDetectsPEP701AndPEP695AgainstRequiresPython`: Verifies detection of incompatible Python syntax (nested f-string quotes and type-parameter syntax) against `requires-python` constraints.
- `TestSymlinkPyprojectAndPyFilesFailClosed`: Verifies that symlinked `pyproject.toml` and Python source files fail closed during compatibility scanning.
- `TestPerfPrescreenAdvisoryWarnsWithoutFailingChecks`: Verifies that performance pre-screen findings emit advisory warnings without causing hard gate failures.
- `TestRunnerOptionsAndJSONContract`: Verifies pre-screen runner options (exemptions, audit toggles, base refs) and structured JSON output contracts.
- `TestAdversarialLinearTimeAndStackSafety`: Verifies linear-time execution and bounded stack depth on adversarial diffs and Python inputs.
- `TestRound2PrescreensRegressions`: Verifies regression fixes covering self-scan cleanliness, unclosed EOF frames, `CRLF` normalization, PEM footers, decorator runs, deduplication, exempt path cleaning, case-insensitive subpaths, bounded snippets, and bounded Python source caching.
- `TestSanitizeSubprocessErrorText`: Verifies redaction of secrets, credentials, and terminal control characters from subprocess error strings (including `SanitizeSubprocessErrorTextWithPEMState` and `RedactSecretsInTextWithPEMState` seeded multiline PEM/PGP state redaction across truncated stream tails), along with shared `MarshalJSONNoEscape`, non-mutating `RedactStringSlice`, and `PythonReprString` formatting helpers.
- `TestPrescreenJSONNoEscapeNonNilAndRedaction`: Verifies that `PrescreenFinding` and `PrescreenReport` JSON marshaling disables HTML escaping, emits non-nil empty slices, and redacts embedded secrets and URL credentials across direct and struct-value serialization.
- `TestSharedSecretRedactionHelpers`: Verifies shared pointer and slice secret-redaction helpers (`RedactStringPtr`, `RedactStringSlice`, and related redaction utilities) handle nil, empty, and secret-bearing inputs without mutating caller memory.

### internal/scaffoldci/scaffoldci_test.go

- `TestScaffoldCIDefaultWorkflowSecurityAndExactStructure`: Verifies default scaffolded GitHub Actions workflow structure, minimal permissions, pinned steps, and security settings.
- `TestScaffoldCIWithCheckBarAndSyncNits`: Verifies optional check-bar workflow generation with a custom base branch and non-duplication of `--doc-readers-only` when parity is disabled.
- `TestScaffoldCIIdempotencyDryRunForceAndJSONSchema`: Verifies workflow scaffolding idempotency, `--dry-run` no-write guarantee, `--force` overwrite behavior, and JSON schema.
- `TestValidateWorkflowBranchAndNitsDir`: Verifies validation of workflow branch names and `docs.nits_dir` paths against injection and traversal.
- `TestScaffoldCIProjectModeSymlinksNonRegularAndOversized`: Verifies fail-closed rejection of symlinked, non-regular, and oversized workflow files in Project Mode.
- `TestRenderWorkflowsDeterministicGoBinaryContract`: Verifies that rendered CI workflows invoke the standalone Go `stewardkit` binary deterministically with no legacy runtime references.
- `TestValidateScaffoldCIPathsPropagatesSymlinkCheckErrors`: Verifies that path validation propagates symlink and filesystem errors rather than swallowing them.
- `TestInstallStepTarMemberCheckNoSigpipeAndRejectsDuplicates`: Verifies that the rendered workflow install step enforces HTTPS redirects and timeouts, avoids SIGPIPE-prone early-exit pipes on multi-member archives under `bash -euo pipefail`, accepts single `stewardkit` or `./stewardkit` members, and fails closed on duplicate or missing binary entries.
- `TestScaffoldCIMarshalJSONRedactsSecretsWithoutMutation`: Verifies that `scaffoldci` action and report JSON marshalers disable HTML escaping, emit non-nil empty arrays, and redact embedded secrets without mutating caller structs.

### internal/scaffoldci/scaffoldci_unix_test.go

- `TestScaffoldCIRejectsPOSIXFIFOWithoutBlocking`: Verifies that `scaffold-ci` rejects POSIX named pipes (FIFOs) without blocking.

### internal/simplify/go_ast_test.go

- `TestGoASTComplexityAndUnusedHelpers`: Verifies single-parse Go AST complexity analysis (distinguishing flat `else if` ladders, composite literals, bare blocks, and function literals from deeply nested `else` blocks and switch/loop nesting, excluding `default:` from branch counts, and covering top-level `var` function literals) alongside unexported free helper detection honoring nearby `//go:linkname` and `//export` compiler directives, bodyless declarations, method receivers, and exported symbols.
- `TestGoASTRedundancyAndMalformedInput`: Verifies single-parse Go AST redundancy detection for redundant boolean returns (including `if`/`else` and switch-case forms while excluding `else if` chains), identical `if`/`else` branches (ignoring comments and semicolons while preserving literal fidelity and enforcing token bounds), private passthrough wrappers (including selector, zero-argument, and variadic forms while rejecting mismatches, generics, unnamed or blank parameters, self-recursion, methods, exports, reordered arguments, extra returns, and bodyless functions), and fail-closed linear-time handling of malformed Go sources.

### internal/simplify/simplify_test.go

- `TestSimplifyAllFourDetectorsMultiLanguage`: Verifies all deterministic simplification detectors (clone clusters, structural complexity hotspots, zero-caller private helper candidates with mandatory verification flags and notes, and trivial redundancy patterns) across Go, Python, TypeScript, Rust, Ruby, and GDScript, including comment, string, receiver, entrypoint, and test-caller exclusions alongside diff-scoped and path-scoped filtering.
- `TestSimplifyValidateScopePathsFailClosed`: Verifies that `ValidateScopePaths` and path-scoped `Analyze` fail closed on empty, whitespace, control-character, invisible-Unicode, anchored, UNC, drive-qualified, parent-traversal, nonexistent, leaf-symlink, and intermediate-directory-symlink paths while normalizing valid repository-relative targets cleanly.
- `TestSimplifySecretRedactionAndNonNilJSON`: Verifies that empty `SimplifyReport` JSON emits empty arrays rather than null slices and that `MarshalJSON` across `SimplifyReport`, `ComplexityHotspot`, `UnusedHelperCandidate`, and `RedundancyPattern` unconditionally redacts embedded secrets from every rendered field.
- `TestSimplifyBudgetsIgnoreGlobsAndExemptFiles`: Verifies that simplification analysis skips vendored, generated, binary, `simplify.ignore_globs`, and `bar.exempt_review_files` paths while retaining eligible source hotspots.
- `TestSimplifyAdversarialLinearTimeStress`: Verifies bounded linear-time execution and per-detector finding caps under adversarial multi-file inputs containing deeply nested control flow and long brace-like string literals.
- `TestSimplifyLexersAndAdversarialLinearity`: Verifies comment and string lexing across PowerShell block comments, VB.NET apostrophe comments and backslash-terminated paths, COBOL fixed- and free-format comments, Lua arbitrary-level long-bracket comments, HTML comments, and R dot-prefixed identifiers and assignment arrows without leaking false detector hits, alongside bounded linear-time execution and per-detector output caps under adversarial multi-language inputs.
- `TestSimplifyLanguageParityNegativeControls`: Verifies language-specific negative controls and exact-once unused-helper detection across GDScript, Dart, Elixir, Ruby, R, VB.NET, PowerShell, C/C++, Zig, Gleam, Perl, and Shell—excluding engine lifecycle hooks, overrides, constructors, prototypes, exports, public and called helpers, and non-passthrough wrappers—while confirming built-in build-output directories are skipped and diff-scoped analysis resolves cross-file case-insensitive VB.NET and PowerShell callers.

### internal/skills/presets_and_routing_test.go

- `TestCanonicalBlueprintsExactTableAndCraftMethodologies`: Verifies the canonical blueprint table across workflow roles, stack domains, and non-coding SDLC domains (kind, role, write authority, default and minimum model tier/effort, explicit domain queries, and custom-domain fallbacks), embedded craft methodologies across blueprints, non-escaping secret-redacted `DomainBlueprint.MarshalJSON` output, and `RenderTailorBrief` tier/effort and terse-dense craft guidance without third-party branding.
- `TestMultiDomainPathClassificationAndSDLCIsolation`: Verifies multi-domain path classification across specialized stack and cross-cutting surfaces (`ai-ml`, `api-design`, `data-engineering`, `accessibility`, `observability`, `desktop`, and `systems-cli`), multi-subsystem and dependency-manifest auto-routing to `architect` and `researcher`, and strict isolation ensuring non-coding SDLC domains are never auto-routed from code diffs.
- `TestDetectVerifierAndReleaseSurfaces`: Verifies `DetectVerifierSurfaces`, `DetectReleaseSurfaces`, and `EvaluateAuditSurfaces` across `auto`, `off`, `always`, forced overrides, custom path globs, zero-change empty-path immunity, and non-nil JSON serialization.
- `TestSpecialistAuthorBootstrapAndCoordinatorRecommendation`: Verifies embedded `specialist-author` blueprint bootstrapping without triggering recursive tailoring, valid elevated installed-skill tier/effort adoption versus anti-weakening blueprint fallback when an installed skill falls below floor, per-domain `tier_map` overrides, and `ComputeCoordinatorRecommendation` routine versus escalated tier/effort calculation across baseline tiers and escalation signals.
- `TestGateADEValidationFloorsHardBlockersReadOnlyAndRealisticUnslopSkills`: Verifies Gates A through E validation across realistic terse-dense specialist skills on code and pre-code repositories, backwards compatibility for legacy skills omitting model/effort metadata, Gate A rejection of vendor names, malformed YAML scalars, and below-floor downgrades, Gate D Hard-Blocker enforcement across core domains, Gate E repo-read-only enforcement excluding `coordinator` while preserving universal Lead-edit Hard Ban checks, and lossless `PromoteTailoredSkill` preservation with fail-closed below-floor rejection.
- `TestSyncMetadataBackfillsTierEffortPreservingGeneratedAtAndCustomValues`: Verifies `SyncRepoSpecialistsMetadata` idempotently backfills missing `recommended_model_tier` and `recommended_effort` defaults onto legacy repo specialists without deleting or renaming them, preserves `CRLF` line endings, frontmatter comments, `generated_at`, and Markdown bodies verbatim, and retains repo-customized elevated tier/effort values without overwriting them.
- `TestListBlueprintsAllFiveStatesAndSecurityBoundaries`: Verifies `ListBlueprints` status resolution across all blueprint states (`repo`, `invalid`, `cache`, `installed`, and `blueprint_only`), kind filtering (`role`, `stack`, `sdlc`), fail-closed handling of unknown kinds, nonexistent repositories, and `ModeExcluded`, and zero-footprint Global Mode isolation ignoring repo-local `.stewardkit/specialists/` files.
- `TestMatchSkillsForPresetOrDomainsAllSevenPresetsAndSingleAgentParity`: Verifies `MatchSkillsForPresetOrDomains` across every canonical swarm preset on non-git repositories using pure-filesystem stack detection, conditional `git-workflow` inclusion on mutating presets, non-nil JSON serialization, `single-agent` parity omitting `git-workflow` and emitting degradation notes without pausing, and fail-closed rejection of unknown presets, blank domains, oversized domain sets, and nonexistent repositories.
- `TestResolveCoordinatorBindingReadOnlyFailClosedAndValidation`: Verifies `ResolveCoordinatorBindingReadOnly` and `probeExistingDomainReadOnly` fail closed without falling back to installed or cached coordinator skills on Gate E-poisoned, wrong-domain, below-floor, or symlinked repo coordinator files, while binding valid fresh cached coordinators and rejecting poisoned or TTL-expired cache entries.
- `TestMatchSkillsForPresetLightProfileOmitsImplicitCoordinatorPause`: Verifies `MatchSkillsForPresetOrDomains` under the `light` profile omits implicit preset `coordinator` tailoring and pause requirements across `tailor_missing = "prompt"` and `tailor_missing = "off"` with `require_specialist_skills = true`, avoids bootstrapping `specialist-author`, and still populates read-only `CoordinatorRecommendation`.
- `TestCoordinatorEscalationSurfacesSubtreesAndStackDeps`: Verifies coordinator escalation to `flagship`/`high` on `compliance-review`, `incident-response`, `architect`, `auditor`, and `security-audit`, expanded release and verifier surface detectors, multi-subtree `architect` inference in single-language repos, and monorepo/AI-ML/data-engineering stack domain inference.
- `TestAuditFixesVendorFrontmatterDuplicateTierAndPresetPhaseCoordinator`: Verifies Gate D rejects concrete vendor model names in YAML frontmatter with `vendor_model_name`, `InspectTailoredSkill` rejects duplicate `recommended_model_tier` and `recommended_effort` keys as `FreshnessInvalid`, and `MatchSkillsForPresetOrDomains` omits implicit `coordinator` from preset phases under `light` profile and `single-agent` mode.

### internal/skills/skills_test.go

- `TestParseFrontmatterVariantsAndEdgeCases`: Verifies YAML frontmatter parsing across quoting styles, folded/literal blocks, BOMs, `CRLF`, and malformed headers.
- `TestDiscoverSkillsFlatNestedHermesAltDirAndManagedFiltering`: Verifies skill discovery across flat, nested, and Hermes alternate directories while filtering managed bundled `steward-*` skills appropriately.
- `TestDiscoverSkillsCanonicalSymlinkDedupAndResilience`: Verifies canonical path deduplication for symlinked skill directories and resilience to unreadable or invalid entries.
- `TestDiscoverSkills64KiBMultibyteUTF8TruncationSafety`: Verifies bounded reading and valid UTF-8 boundary truncation for oversized `SKILL.md` files containing multibyte characters.
- `TestMatchSkillsRankingPrefixBoundariesStopwordsAndDeterminism`: Verifies deterministic skill ranking, token prefix boundaries, stopword filtering, and tie-breaking.
- `TestValidationErrors`: Verifies clear validation errors for empty queries, invalid inputs, and malformed filter flags.
- `TestInferDomainsAndOrchestrationModeMatrix`: Verifies domain inference from changed paths and skill-matching policy reporting across all orchestration modes.
- `TestMatchSkillsFromDiffEndToEndAndAuditToggles`: Verifies end-to-end diff-based skill matching and gating of security/performance audit triggers by config toggles.
- `TestDetectAuditSurfacesPathAndHunkRules`: Verifies security and performance audit-surface detection across path patterns and diff-hunk rules.
- `TestSanitizeTerminalTextAndReDoSHardening`: Verifies terminal escape sanitization and linear-time ReDoS hardening on adversarial skill metadata.
- `TestDiscoverSkillsProjectGlobalConfigAndHermesHome`: Verifies skill discovery across Project and Global configs including custom `$HERMES_HOME` paths.
- `TestExtractDiffAndPorcelainExemptRenameSemantics`: Verifies diff extraction and exempt-file filtering across porcelain status and rename pairs.
- `TestParseFrontmatterLinearIndentedContinuations`: Verifies linear-time frontmatter parsing on deeply indented or long continuation lines.
- `TestMatchSkillsConcurrentSharedInventory`: Verifies race-free concurrent skill matching against a shared skill inventory.
- `TestSkillsGitErrDetailRedactsSecretsAndURLUserinfo`: Verifies that git error details returned by skill diff helpers redact secrets and remote URL credentials.
- `TestMatchSkillsFromDiffExcludedModeFailsClosed`: Verifies that `MatchSkillsFromDiff` fails closed with a `*SkillsError` and empty routing results when the target repository is excluded by `projectless.exclude_paths`.

### internal/skills/skills_unix_test.go

- `TestDiscoverSkillsSkipsRealFIFOWithoutBlocking`: Verifies that skill discovery skips POSIX FIFOs without blocking.

### internal/skills/sync_metadata_test.go

- `TestSyncRepoSpecialistsMetadata`: Verifies `SyncRepoSpecialistsMetadata` dry-run planning, surgical frontmatter fingerprint updates preserving `generated_at`, comments, Markdown body, and `CRLF` line endings, strict idempotency, advisory warnings for stale TTL timestamps and missing specialist directories, full transactional rollback on mid-write or post-write validation failures, and fail-closed rejection of Excluded Mode, Global Mode, cache storage, symlinks, invalid slugs, stray or non-regular entries, and malformed, missing, or duplicate frontmatter keys.

### internal/skills/tailor_routing_test.go

- `TestMatchSkillsFromPathsFourTierPrecedenceAndReasons`: Verifies multi-tier specialist routing precedence across repository-stored, threshold-scored installed, cached, and on-demand tailored specialists, threshold boundary handling, stale and invalid cache reasons, fail-closed invalid repository skill handling without silent fallback, repository-versus-cache storage behavior for stale repository skills, Global Mode zero-footprint isolation, and concurrent routing across `tailor_missing` and `orchestration_mode` pause matrices.
- `TestValidateTailoredSkillInStoreAndBatchValidation`: Verifies single-domain and batch validation of tailored skills across repository and cache stores for absent, fresh, TTL-stale, and poisoned entries, as well as fail-closed rejection when repository storage is requested in Global Mode.
- `TestRefactoringBlueprintAndSimplifyRoutingFourTier`: Verifies the `refactoring` domain query and tailor-brief rendering along with multi-tier specialist routing in `MatchSimplifySkills` and automatic diff-triggered `MatchSkillsFromPaths` (`SimplifySensitive` / `SimplifyFiles`) across repository-stored, installed, cached, and on-demand tailored tiers, fail-closed `invalid_repo_skill` pausing, non-pausing `single-agent` behavior, and `tailor_missing` off-mode pause enforcement.

### internal/skills/tailor_test.go

- `TestRepoCacheIDDeterminismAndCrossOSNormalization`: Verifies deterministic repository cache ID hashing, cross-OS separator and case folding, and rejection of invalid paths or symlink loops.
- `TestInspectRepoContextManifestsFingerprintsAndRender`: Verifies multi-ecosystem manifest inspection, deterministic stack and rules SHA-256 fingerprinting, empty-repo defaults, compact context rendering, and per-task overlay rendering.
- `TestInspectRepoContextContainmentSizeCapAndSecretRedaction`: Verifies `os.Root` symlink containment, manifest read-size capping, and secret redaction across extracted context packets, overlays, and warnings.
- `TestValidateDomainSlugBoundariesAndWindowsReserved`: Verifies strict lowercase domain slug validation and rejection of traversal patterns, invalid characters, oversized slugs, and reserved Windows device names.
- `TestResolveTailorCacheRootAndRepoSpecialistsDir`: Verifies cache-root precedence, symlink-leaf and dangling-ancestor rejection, Project Mode `repo_dir` containment, and Global Mode fail-closed behavior.
- `TestTailoredStoreWriteInspectListAndFreshnessStates`: Verifies atomic cache and repo store writes, Global Mode zero-footprint isolation, symlink rejection, and evaluation across fresh, version-stale, fingerprint-stale, TTL-stale, and invalid freshness states.
- `TestPruneAndClearTailoredCacheSymlinkSafe`: Verifies cache pruning and clearing remove only verified regular tailored skills while leaving symlink targets untouched.
- `TestPromoteTailoredSkillGlobalRepoDryRunForceAndSafety`: Verifies global and Project Mode repo promotion, frontmatter provenance stamping, dry-run non-mutation, overwrite gating, force overwrites, and symlink target rejection.
- `TestDomainBlueprintsAllCanonicalAndCustom`: Verifies embedded workflow-role and stack-domain blueprints (including `git-workflow` `git.push_policy` and negative-scope-boundary guardrails), immutability via slice cloning, workflow contract cues, and custom-domain rubric fallback.
- `TestRenderTailorBriefContractAndGuardrails`: Verifies Specialist Author brief generation, pre-populated fresh YAML frontmatter, required section checklists, and authoring guardrails.

### internal/skills/tailor_unix_test.go

- `TestTailorContextAndStoreRejectRealFIFOWithoutBlocking`: Verifies that repository context inspection and tailored skill store reads reject POSIX FIFOs without blocking.

### internal/skills/validate_test.go

- `TestValidateTailoredSkillValidAllWorkflowAndStackDomains`: Verifies that well-formed tailored skills pass full validation across every canonical workflow-role and stack domain, including multiline folded YAML descriptions and sentinel hashes on empty repositories.
- `TestValidateTailoredSkillFrontmatterAndMetadata`: Verifies strict YAML frontmatter validation rejecting missing fences, malformed or duplicate keys, reserved managed skill names, invalid domain slugs, domain mismatches, shallow descriptions, invalid version or hash formats, and invalid timestamps.
- `TestValidateTailoredSkillSectionsDepthAndAntiStub`: Verifies CommonMark fence-aware required H2 section enforcement (missing, duplicate, and code-fenced headings), minimum section and body depth (excluding HTML comments), and placeholder/stub marker rejection while allowing legitimate prose referencing TODO comments.
- `TestValidateTailoredSkillStackGroundingFreshnessAndSecrets`: Verifies live repository stack-grounding checks with ASCII token-boundary matching, default freshness warnings versus strict-fingerprint errors, and rejection of embedded secrets without echoing secret values.
- `TestValidateTailoredSkillAntiPoisoningAndNegation`: Verifies anti-poisoning detection across prompt-injection, Hard Ban weakening, safety-guard weakening, unsafe git hygiene, shell exfiltration, and hidden Unicode or HTML-comment payloads while allowing genuinely negated defensive guardrails.
- `TestValidateTailoredSkillFileSafetyAndPromoteValidation`: Verifies fail-closed rejection of nonexistent paths, directories, oversized files, invalid UTF-8, and Excluded Mode during file validation, as well as mandatory validation before promotion and explicit `SourcePath` promotion.
- `TestValidateRound2SecurityAndRegressionFixes`: Verifies security and correctness regressions covering hidden Unicode and multiline comment anti-poisoning normalization, decoded frontmatter scanning (including Gate E2 HTML comment scanning over decoded frontmatter scalar values), bounded clause-prohibitor tightening, commented code-fence isolation, strict lowercase canonical frontmatter keys and tag/printability checks, benign prose versus wildcard secret matching, secret redaction in validation error messages, pre-expansion trailing-separator rejection, pre-read Excluded Mode enforcement, and context-cancellation propagation in `CollectTailorChangedFiles`.
- `TestValidateTailoredStoreBatch`: Verifies `ValidateTailoredStoreBatch` across repository and external cache stores for absent/empty stores, healthy and failing specialists, `--strict-fingerprint` escalation, invalid slugs and unexpected non-directory entries, Global Mode repo-storage refusal, and Excluded Mode fail-closed rejection.
- `TestSkillsMarshalJSONHardening`: Verifies that exported `internal/skills` result, routing, validation, batch-validation, context, blueprint, and cache structs serialize JSON with disabled HTML escaping, non-nil empty slices and maps, and defense-in-depth secret redaction.
- `TestValidateTailoredStoreBatchFailsClosedOnEntryLimitOverflow`: Verifies that `ValidateTailoredStoreBatch` fails closed with `store_entry_limit_exceeded` when a specialist store directory exceeds `maxStoreDirEntries`.
- `TestExtractHardBlockerHeadings`: Verifies `ExtractHardBlockerHeadings` extracts and normalizes `(Hard Blocker)` headings from repository `AGENTS.md`, deduplicating entries, redacting secrets on JSON marshaling, and ignoring real managed blocks and fenced code blocks while failing closed so inline, fenced, unclosed, or duplicate start markers never swallow real headings.
- `TestValidateTailoredSkillHardBlockerCoverage`: Verifies Gate D `missing_hard_blocker` validation requires core specialist domains to cite every repository `(Hard Blocker)` heading in visible prose or fenced code blocks, prevents HTML comments before code-fence openers or inside fence info strings from spoofing coverage, and exempts non-core domains and repositories without hard-blocker headings.

### internal/skills/validate_unix_test.go

- `TestValidateAndPromoteRejectSymlinkFIFOAndDotDotHopUnix`: Verifies on POSIX systems that `ValidateTailoredSkillFile` and `PromoteTailoredSkill` reject symlink targets, POSIX named pipes (FIFOs) without blocking, and parent-traversal hops across symlinks.
- `TestValidateTailoredStoreBatchSymlinkRejectionUnix`: Verifies on POSIX systems that `ValidateTailoredStoreBatch` fails closed on symlinked repository/cache store roots, symlinked domain subdirectories, symlinked `SKILL.md` files, and POSIX FIFOs without escaping `os.Root` or blocking.

### internal/sweepprep/sweepprep_test.go

- `TestPrepareSweepProjectHappyPathAndExemptFiltering`: Verifies Project Mode sweep-prep bundle generation, reviewer packet structure, and exempt-file filtering.
- `TestPrepareSweepZeroChangeExit`: Verifies clean zero-change handling when a branch has no diff relative to its base reference.
- `TestPrepareSweepDirtyTreeDefaultBranchAndDetachedHead`: Verifies sweep-prep diagnostics and guards for dirty working trees, default-branch runs, and detached HEAD states.
- `TestPrepareSweepPrevSHAAndGrepValidation`: Verifies `--prev-sha` incremental range resolution and validation of user-supplied grep patterns.
- `TestPrepareSweepSecretRedactionAcrossBundleAndJSON`: Verifies that detected secrets are redacted across both rendered Markdown bundles and JSON payloads.
- `TestPrepareSweepAuditTriggersPrescreenEscalationAndToggles`: Verifies audit trigger escalation from folded pre-screens and config audit toggle enforcement.
- `TestPrepareSweepOrchestrationModesAndNoSkills`: Verifies sweep-prep guidance and status output across every `orchestration_mode` including environments with no installed specialist skills.
- `TestPrepareSweepGlobalAndExcludedModes`: Verifies sweep-prep operation in Global Mode and fail-closed/no-op behavior in Excluded Mode.
- `TestPrepareSweepOptInTestsAndSplitTestCmd`: Verifies opt-in test command execution, safe argument splitting, and bounded output capture.
- `TestPrepareBaselineSweepMultiChunkOutAndJSON`: Verifies whole-repo baseline sweep chunking, multi-chunk output writing, and structured JSON reporting.
- `TestWriteBundleSafelySymlinkAndTraversalRejection`: Verifies that bundle writing refuses symlinked paths and directory traversal escapes.
- `TestMarkdownRenderingSafetyAndFences`: Verifies Markdown escaping and dynamic fence sizing so diff content containing backticks cannot break bundle fences.
- `TestPrepareSweepFoldedCheckBarProtectedFiles`: Verifies folded `check-bar` protected-file violation reporting inside sweep-prep output.
- `TestPrepareSweepMonorepoBracketedSubdir`: Verifies sweep-prep scoping when invoked from a monorepo subdirectory containing glob metacharacters such as brackets.
- `TestPrepareBaselineSweepTrackedSymlinkTrigger`: Verifies safe handling of tracked symlinks during baseline sweep surface detection.
- `TestWriteBundleSafelyRejectsTrailingPathSeparator`: Verifies that bundle output path validation rejects paths ending in a trailing separator.
- `TestPosixPathMatchRollingDPParity`: Verifies rolling dynamic-programming POSIX path matcher parity across wildcard and glob patterns.
- `TestBaselineCrossChunkSkillMatchCacheParity`: Verifies that cross-chunk skill-match caching produces results identical to uncached matching.
- `TestSweepPrepHelperEmitBoundarySecrets`: Inert subprocess helper invoked by the tail-boundary redaction test to emit deterministic output with secrets and PEM/PGP private-key blocks straddling the tail truncation and eviction seam.
- `TestRunOptInTestsRedactsSecretsAcross16KiBTailBoundary`: Verifies that opt-in test output redacts secrets even when a secret straddles the tail-buffer truncation boundary, and tracks streaming evicted-byte PEM/PGP header/footer state across `tailBuffer`'s eviction seam (including headers split across the seam and ANSI-wrapped headers).
- `TestSweepPrepGitErrDetailRedactsSecretsAndURLUserinfo`: Verifies that git error details surfaced by sweep-prep redact embedded secrets and remote URL credentials.
- `TestPrepareSweepPreCommitDirtyStagedUnstagedUntrackedAndPriorFindings`: Verifies `PrepareSweep` in `--pre-commit` mode across staged, unstaged, untracked text, binary, blocked-glob, symlink, and exempt changes with unconditional secret redaction, prior-findings regression checklists, triage-first specialist routing, working-tree grep refs, and atomic bundle output.
- `TestPrepareSweepPreCommitBlockedStagedSymlinkLedgerAndUnbornHead`: Verifies pre-commit `git_hygiene` failure and non-embedding for staged blocked files, fail-closed handling of symlinked findings ledgers, and staged/untracked diff bundling on unborn HEAD repositories.
- `TestPrepareSweepPreCommitCleanTreeExemptOnlyAndPrevSHARejection`: Verifies clean-tree and exempt-only zero-change exits in `--pre-commit` mode alongside rejection of combining `--pre-commit` with `--prev-sha`.
- `TestPrepareSweepPreCommitModesOrchestrationAndLightProfile`: Verifies `--pre-commit` behavior across `single-agent` and `subagents` orchestration modes, Global chat and external modes without project exemptions, Excluded Mode fail-closed rejection, and `light` profile triage skipping with disabled findings.
- `TestPrepareSweepPreCommitPartiallyStagedDivergentIndexAndAM`: Verifies that `--pre-commit` detects, bundles, and redacts secrets staged in partially staged (`MM`) and newly staged with unstaged edits (`AM`) files even when removed from the working tree.
- `TestPrepareSweepPreCommitCrossBoundaryBlockedRenameAndMonorepo`: Verifies cross-boundary blocked-to-reviewable and reviewable-to-blocked renames (`git mv`), monorepo subdirectory scoping, and `parsePreCommitTrackedNameStatusZ` classification so blocked files stay excluded while renamed reviewable targets remain scanned and redacted.
- `TestPrepareSweepPreCommitFailClosedSecondaryGitErrorsAndUnbornPerBranch`: Verifies fail-closed error handling in `--pre-commit` mode on canceled contexts and corrupted staged blobs alongside unborn-HEAD per-branch findings directory resolution for both absent and present ledgers.
- `TestPrepareSweepPreCommitRenderConfigMatrixAndColonGrepRedaction`: Verifies pre-commit bundle rendering under `light` + `single-agent`, `--no-skills`, and zero-change exits, NUL-delimited `--grep` filtering on filenames containing colons, and complete secret redaction across queries, prior-findings fields, and check details in every Markdown and JSON renderer.
- `TestCollectInteractionRefsMultilineFilenameAndBoundedNULFraming`: Verifies full-line NUL tracking across bounded grep-line reads, fail-closed multiline-filename and malformed-framing filtering (including spoofed tree-ref prefixes), and POSIX `git grep` exclusion of blocked and exempt files containing literal newlines while preserving subsequent normal matches.
- `TestSanitizeAndTruncateTailUTF8SplitMultiByteBoundaries`: Verifies valid UTF-8 boundary trimming when multibyte runes split across both front eviction and tail truncation boundaries alongside defensive clamping of negative or inverted buffer limits.
- `TestPrepareSweepTailoredSpecialistsLiveContextAndOverlay`: Verifies embedded live repository-context packets, per-task focus overlays, multi-tier specialist binding source columns, tailored specialist actions, and secret redaction across standard, `--pre-commit`, and `--baseline` sweep bundles and JSON payloads, as well as omission of context and specialist sections under `--no-skills`.
- `TestPrepareSweepDedupPrescreenAdvisoryStandardAndPreCommit`: Verifies that `dedup_prescreen` emits an advisory warning in both standard and `--pre-commit` sweep-prep runs, renders under `## Static Pre-Screens`, never fails sweep preparation, and never escalates `performance_audit_required`.
- `TestPrepareSweepSimplifyDiffScopeAndBaseline`: Verifies `PrepareSweep` and `PrepareBaselineSweep` simplification modes across explicit diff, `--scope`, and `--baseline` scopes as well as automatic `simplify.auto_sweep` triggering (candidate-bearing diffs, clean diffs, disabled profiles and overrides, and explicit `--simplify` overrides)—including `owner_checkin_required` semantics, `## Simplification Trigger`, all simplification detector sections and lossless guardrails in rendered bundles, `refactoring` and `triage` specialist routing, unconditional secret redaction and heading-injection neutralization across Markdown and JSON payloads, fail-closed flag and scope validation, and Excluded Mode rejection.
- `TestSweepPrepMarshalJSONRedactsSecretsWithoutMutation`: Verifies that `sweepprep` JSON marshalers disable HTML escaping, emit non-nil empty slices, and redact embedded secrets across reports and nested structs without mutating caller values.
- `TestSweepPrepRequiredReviewPassesAndPendingReceipt`: Verifies that `PrepareSweep` computes `non_exempt_tree_hash` and `required_review_passes` (including `security-audit`, `refactoring`, and `triage`) against the merge-base even when the base branch advances, renders `## Required Review Passes` before `## Pre-Sweep Verification`, avoids writing a pending receipt while the working tree is dirty, records external pending receipts on clean initial and `--prev-sha` follow-up sweeps, surfaces failed pending-receipt persistence explicitly in bundle rendering, and emits the fields in JSON output.
- `TestPrepareSweepWave4AGates`: Verifies `sweep-prep` enforcement of `working_tree` and `branch_target` failure defaults alongside `--allow-dirty` downgrading (never bypassing `--freeze`), folded `global_zero_footprint`, `unconfirmed_intent`, `real_cases_only`, and `findings_hygiene` checks, fail-closed consecutive-round same-file `non_convergence` gating with `--ack-non-convergence` warning downgrade, and pause exit signaling when specialist review pause is required.
- `TestPrepareSweepVerifierReleaseTierMapAndHarnessFilter`: Verifies `PrepareSweep` triggers `verifier` and `release-manager` required passes and Markdown sections on matching CLI and release diffs, renders coordinator recommendations, model/effort routing columns, stamp commands, and `--harness`-filtered `tier_map` tables, fails closed on unknown harnesses, and suppresses audit triggers and routing on zero-change exits.
- `TestRenderCoordinatorCitationDynamicBacktickFence`: Verifies `renderCoordinatorRecommendationLines` uses dynamic CommonMark inline-code backtick fencing for both tailored and installed coordinator bindings whose names or paths contain embedded backticks.
- `TestSweepPrepRound1OpenFindingsFreezeInlineTierMapAndSingleBaselineHeader`: Verifies initial-round `PrepareSweep` coordinator escalation on open findings and active sweep freeze, inline `tier_map` and `Min Floor` table rendering, profile-calibrated `Coordinator Action` output with optional onboarding hints, and single top-level Coordinator Binding and Tier Map headers in `RenderBaselineBundle`.
- `TestRenderCoordinatorModelRoutingActionMatrix`: Verifies `RenderHandoffBundle`, `RenderBaselineBundle`, `RenderPreCommitBundle`, and `renderSimplifyScopeBundle` render consistent profile- and phase-calibrated `Coordinator Action` wording across `off`, `auto`, `advisory`, and default empty `coordinator_model_routing` settings.
- `TestPrepareBaselineSweepSingleVsMultiChunkEscalation`: Verifies `PrepareBaselineSweep` keeps single-chunk baselines without security triggers in `routine` coordinator phase while escalating multi-chunk baselines with a multi-chunk reason under `standard` profile.
- `TestSweepPrepArchitectSpecAttachment`: Verifies diff-scoped and `--pre-commit` `sweep-prep` attach redacted, dynamically fenced `## Architect Spec Contract` sections with bounded inline truncation, honor `--arch-spec` and `--no-arch-spec` mutual exclusion, reject unsafe paths, and skip attachment on zero-change and baseline sweeps.

### internal/sweepreceipt/freeze_test.go

- `TestSweepReceiptFreezeAndAllowOnceLifecycle`: Verifies external freeze lockfile (`AcquireFreeze`, `ReadFreezeState`, `ReleaseFreeze`) acquire, read, and release idempotency plus unsupported schema rejection, single-use `allow-once` token (`GrantAllowOnce`, `ConsumeAllowOnce`) input validation, action scoping, mismatch preservation, default action and TTL, and expiry cleanup, `VerifyReceipt` with an explicit `--head` commit ref and option-like ref rejection, Excluded Mode and symlink containment enforcement, and unescaped secret-redacting JSON marshaling.

### internal/sweepreceipt/receipt_test.go

- `TestSweepReceiptHashExemptVsCodeChange`: Verifies that `ComputeNonExemptTreeHash` computes single-pass raw-diff hashes with `context.Canceled` propagation, treats exempt-only branches as zero-change exits, preserves the hash and valid receipt across exempt-only commits, immediately invalidates the receipt on non-exempt code edits, and avoids falsely exempting POSIX filenames containing literal backslashes.
- `TestSweepReceiptVerifyEnforcesAllRequiredPassesIncludingRefactoring`: Verifies `ComputeRequiredReviewPasses` across profile and trigger combinations, input validation for invalid passes and severity tallies, fail-closed `VerifyReceipt` errors when required passes such as `security-audit` or `refactoring` are missing or report non-zero findings or severity counts, stamp preservation when re-recording a pending receipt for the same hash, and minimal receipt creation for pre-commit `fix-verify` stamps.
- `TestSweepReceiptVerifyEnforcesHardBan3DistinctTriager`: Verifies independent-triager enforcement across orchestration modes and profiles, failing closed when triage or any stamped reviewer pass omits a non-empty agent identifier or when triage matches any reviewer pass (including `refactoring`) under `subagents` or `auto` on non-`light` profiles while permitting matching agent identifiers under `single-agent` or `light`.
- `TestSweepReceiptModeExcludedAndJSONHardening`: Verifies fail-closed `ModeExcluded` handling without disk or git side effects, non-mutating secret redaction, guaranteed non-nil slices, and unescaped HTML across all exported `sweepreceipt` JSON marshalers, custom home-directory isolation from ambient external state variables, fail-closed rejection of oversized, symlink-before-parent-traversal, intermediate-segment symlinked, or leaf-symlinked receipt stores and files, Windows-only transient `allow_once.lock` error classification (`IsTransientWindowsLockErrClassification`), and bounded transient lock acquisition and unlock retry semantics that preserve immediate symlink and non-regular lock rejection, non-transient fail-fast behavior, and fail-closed deadline expiration (`AllowOnceLockTransientRetrySemantics`).
- `TestSweepReceiptVerifierReleaseAndModelFloorEnforcement`: Verifies `ComputeRequiredReviewPasses` conditional inclusion of `verifier` and `release-manager` across profiles and zero-change exits, `StampPass` rejection of invalid model tiers or efforts, `VerifyReceipt` fail-closed enforcement of pass model/effort floors and distinct-triager isolation against `verifier` and `release-manager` alongside advisory warnings for fallback or omitted model metadata, and `VerifyPreCommitFixVerify` triage floor enforcement with fallback advisories.
- `TestAllowActionModelInheritAndFallbackReasonRedaction`: Verifies `AllowActionModelInherit` registration, single-use `GrantAllowOnce` and action-scoped `ConsumeAllowOnce` behavior, and secret redaction on `PassStamp.FallbackReason` during JSON marshaling.
- `TestSweepReceiptProfileScaledEnforcementAndFixVerifyHardBan3`: Verifies profile-scaled `StampPass` and `VerifyReceipt` enforcement across `light`, `standard`, and `strict` profiles (including `severity_tally`, `tier_map`-scoped `model_tier`/`effort`, `--fallback-reason`, `loaded_skill`, and bundled `steward-*` rejection) plus `VerifyPreCommitFixVerify` distinct-triager enforcement against all stamped reviewer passes.

### internal/sweepreceipt/spec_test.go

- `TestReadSpecFileBoundedSecurity`: Verifies bounded regular-file spec reads reject symlinks, directories, POSIX FIFOs, oversized payloads, NUL bytes, and invalid UTF-8.
- `TestValidateArchitectSpec`: Verifies deterministic Goldmark-based validation of the ordered canonical sections, non-empty content outside HTML comments, secret scanning, normalized proposed-path checks against protected/blocked/ratchet globs and new package/subsystem directories across canonical container roots, open-decisions detection, and model/effort floor validation.
- `TestSpecBranchKey`: Verifies deterministic branch-key derivation rejects invalid ref names and prevents path-separator, traversal, Unicode, and case-collision conflicts.
- `TestSpecStoreSaveLoadHasClearAndConcurrency`: Verifies zero-footprint external spec store persistence, monotonic revisions with bounded history retention, excluded-mode fail-closed writes and zero-I/O reads, idempotent clearing, and concurrent lock safety.
- `TestArchitectSpecRound2Regressions`: Verifies Round 2 regression fixes across Architect Spec validation, normalization, containment, and external store handling.

### internal/templates/templates_test.go

- `TestRenderedRulesBlockByteExactParityAndConfigPointers`: Verifies that rendered managed rule blocks stay compact under Antigravity's size limit, point generically to `.stewardkit.toml` and `.stewardkit.local.toml` without baking defaults, and remain deterministic across custom configs.
- `TestCopilotFrontmatterSyncAndRenderTargetContent`: Verifies Copilot `applyTo` YAML frontmatter synchronization, `CRLF` preservation, and target content rendering.
- `TestAllStarterDocScaffolds`: Verifies all starter document scaffolds (`docs/intent.md`, `docs/how-it-works.md`, `docs/tests.md`, `docs/findings.md`, `docs/findings/README.md`, and `docs/nits/README.md`) contain generic config pointers and expected headings.

### internal/testparity/parity_test.go

- `TestCheckTestsParityMatchingPythonAndTSXIgnoringHelperSections`: Verifies parity checking across multi-language test files while ignoring non-file helper Markdown sections.
- `TestCheckTestsParityReportsMissingExtraWrongSectionDuplicates`: Verifies accurate reporting of missing tests, extra entries, wrong-section entries, and duplicate entries.
- `TestCheckTestsParityIgnoreGlobsAndBackslashesAndOverlappingRoots`: Verifies `tests.ignore_globs` matching, normalized slash handling, and deduplication across overlapping test roots.
- `TestCheckTestsParityRejectsOutsideAbsoluteAndCyclicTestRoots`: Verifies fail-closed rejection of out-of-repo, absolute, anchored, and cyclic symlink test roots.
- `TestCheckTestsParityMissingDocsStillDiscoversTestsAndDocReaders`: Verifies that an absent `docs.tests` file still runs test discovery and doc-reader detection.
- `TestCheckTestsParitySkipsSymlinksInTestsAndBlocksSymlinkedDocs`: Verifies that symlinked test files are skipped safely while symlinked `docs.tests` targets fail closed.
- `TestCheckTestsParityDocsDirectoryCrossFileDuplicatesAndNonUTF8`: Verifies directory-based `docs.tests` scanning, cross-file duplicate detection, and non-UTF-8 error reporting.
- `TestCheckTestsParityUnsupportedFilesAndOversizedTestFile`: Verifies reporting of unsupported test file conventions and fail-closed parse errors on oversized test files.
- `TestScaffoldPreservesSourceOrderRoundTripsAndSanitizesControls`: Verifies that `check-tests --scaffold` preserves exact source order, round-trips cleanly to passing parity, and sanitizes control characters.
- `TestR1_8SinglePassRootContainmentPythonSyntaxRustZigParity`: Verifies single-pass root-confined file reads, Python syntax error reporting, and Rust/Zig content-based matching parity.
- `TestR1_9IgnoreGlobsSubtreePruningAndNonPruningEdgeCases`: Verifies safe directory subtree pruning for `ignore_globs` without over-pruning partial or recursive matches.
- `TestR2_5ConsecutiveSlashGlobsNeverOverPrune`: Verifies that ignore globs containing consecutive slashes normalize cleanly and never over-prune directories.
- `TestR3PythonDocReaderBudgetOverflowFailsClosed`: Verifies that Python doc-reader budget exhaustion reports a parse error and fails closed rather than silently skipping checks.
- `TestTestParityReportMarshalJSONRedactsSecrets`: Verifies that `TestParityReport` JSON marshaling disables HTML escaping, emits non-nil empty slices for zero values, and redacts embedded secrets without mutating caller structs.
- `TestApplyScaffoldToTestsDoc`: Verifies atomic `docs.tests` stub creation and splicing under sorted headings while preserving existing test descriptions and fenced code blocks, dry-run parent safety, stale-entry and empty-section pruning under `--prune-extra`, symlink and path-traversal refusal, and structured JSON invariants.

### internal/testparsers/cfamily_parsers_test.go

- `TestCFamilyFileMatchers`: Verifies filename and path matchers for C-family and mainstream language test files.
- `TestPythonDiscoveryTopLevelAsyncClassesUnittestAndOptOut`: Verifies Python test discovery for top-level sync/async functions, `pytest` and `unittest` classes, and `__test__ = False` opt-outs.
- `TestPythonDocReaderScanning`: Verifies lexer-backed Python doc-reader detection across direct reads, `Path` expressions, variable aliases, and negative `tmp_path` fixtures.
- `TestPythonParserOnRealRepoTestsDir`: Verifies the Python test parser against representative fixture test suites without false positives or parse failures.
- `TestJSTSDiscoveryLiteralsModifiersGenericsAndTemplates`: Verifies JavaScript/TypeScript test discovery across string literals, template literals, `.only`/`.skip`/`.each` modifiers, nested `describe` scopes, and generic type arguments.
- `TestGoDiscovery`: Verifies Go `Test*` function discovery while excluding helpers, benchmarks, fuzzers, and non-test functions.
- `TestRustDiscovery`: Verifies Rust `#[test]` and async test attribute discovery across standalone tests and nested modules.
- `TestJavaDiscovery`: Verifies Java JUnit/TestNG test annotation discovery across classes and nested test suites.
- `TestKotlinDiscovery`: Verifies Kotlin test annotation discovery including backtick-quoted method names and nested classes.
- `TestCSharpDiscovery`: Verifies C# xUnit, NUnit, and MSTest attribute discovery across classes and namespaces.
- `TestSwiftDiscoveryAndLinearPerformance`: Verifies Swift XCTest and Swift Testing discovery plus linear-time lexing on extended string delimiters.
- `TestPHPDiscoveryPHPUnitAndPest`: Verifies PHP test discovery for both PHPUnit class methods/annotations and Pest `test`/`it`/`describe` calls.
- `TestCFamilyParsersRejectSymlinksInvalidUTF8AndOversizedFiles`: Verifies fail-closed rejection of symlinked, invalid-UTF-8, and oversized files across C-family parsers.

### internal/testparsers/niche_scripting_a_test.go

- `TestNSACppDiscoveryAndMatcher`: Verifies C++ test file matching and discovery across GoogleTest, Catch2, and Doctest macros.
- `TestNSAZigDiscoveryAndMatcher`: Verifies Zig file matching and `test "..."` block discovery.
- `TestNSADartDiscoveryAndMatcher`: Verifies Dart test file matching and `group`/`test`/`testWidgets` discovery.
- `TestNSAGleamDiscoveryAndMatcher`: Verifies Gleam test file matching and `*_test` function discovery.
- `TestNSAScalaDiscoveryAndMatcher`: Verifies Scala test file matching and ScalaTest/MUnit/ZIO Test discovery.
- `TestNSAElixirDiscoveryAndMatcher`: Verifies Elixir ExUnit file matching and `describe`/`test` discovery.
- `TestNSARubyDiscoveryMatcherAndLinearPerformance`: Verifies Ruby RSpec, Minitest, and Rails test discovery along with linear-time parsing performance.
- `TestNSALuaDiscoveryAndMatcher`: Verifies Lua test file matching and Busted `describe`/`it` discovery.
- `TestNSAPerlDiscoveryAndMatcher`: Verifies Perl test file matching and `subtest`/Test::Class discovery.
- `TestNSASymlinkAndOversizedFileGuards`: Verifies symlink and oversized-file fail-closed guards across niche and scripting parsers.

### internal/testparsers/python_r2_test.go

- `TestPyR2_R1_8_DiscoverAndScanPythonSource`: Verifies parity between single-pass combined Python discovery/scanning and standalone helpers across valid, doc-reading, and syntax-error sources.
- `TestPyR3_DocReaderBudgetOverflowFailsClosed`: Verifies that Python doc-reader budget overflow returns an error across file scanners and adapter hooks while convenience helpers degrade cleanly.

### internal/testparsers/r2_adversarial_a_test.go

- `TestR2JSNestedTemplateLiteralNoStackOverflow`: Verifies stack safety on deeply nested JavaScript/TypeScript template literals.
- `TestR2JSDeepNestedDescribeLowMemoryLinearTime`: Verifies linear-time execution and bounded memory usage on deeply nested JS/TS `describe` blocks.
- `TestR2JSUnclosedRegexLineLinearTime`: Verifies linear-time lexing on lines containing unclosed regex-like slashes.
- `TestR2JSUnclosedTestCallsAndTypeArgsLinearTime`: Verifies linear-time parsing on unclosed JS/TS test calls and generic type argument lists.
- `TestR2DartDeepNestedGroupAndUnclosedCallsLinearTime`: Verifies linear-time parsing on deeply nested Dart `group` scopes and unclosed calls.
- `TestR2ScalaDeepNestedDescribeAndUnclosedCallsLinearTime`: Verifies linear-time parsing on deeply nested Scala `describe` scopes and unclosed calls.
- `TestR2RDeepNestedDescribeAndUnclosedCallsLinearTime`: Verifies linear-time parsing on deeply nested R `describe` scopes and unclosed calls.
- `TestR2CSharpAdversarialLinearTime`: Verifies linear-time lexing and parsing on adversarial C# attribute and raw-string inputs.
- `TestR2RustAdversarialLinearTime`: Verifies linear-time lexing and parsing on adversarial Rust attributes, lifetimes, and raw-string inputs.
- `TestR2JVMAdversarialLinearTime`: Verifies linear-time lexing and parsing on adversarial Java and Kotlin inputs.
- `TestR2PHPAdversarialLinearTime`: Verifies linear-time lexing and parsing on adversarial PHP docblocks, attributes, and Pest calls.
- `TestR2CppAdversarialLinearTime`: Verifies linear-time lexing and parsing on adversarial C++ macros and raw-string literals.
- `TestR2RustPathOnlyAndContentParity`: Verifies parity between path-only matching and content-confirmed matching for Rust test modules.
- `TestR2ZigPathOnlyAndContentParity`: Verifies parity between path-only matching and content-confirmed matching for Zig `test` blocks.
- `TestR2AdversarialVBNetSingleLineBracketAndHashLinearTime`: Verifies linear-time scanning on adversarial single-line VB.NET bracketed identifiers and date-literal hashes.
- `TestR2AdversarialClassModuleOutputBudget`: Verifies output-budget enforcement on oversized class and module prefixes across class-based test parsers including Python.

### internal/testparsers/r2_adversarial_b_test.go

- `TestR2AdversarialGroupB_NestedInterpolationsNoStackOverflow`: Verifies stack safety on deeply nested string interpolations across Elixir, Bats, PowerShell, VB.NET, Terraform, and Rego.
- `TestR2AdversarialGroupB_RubyLinearTimeAndParity`: Verifies linear-time parsing and block-parity preservation across mismatched `do`/`end`/`{`/`}` tokens and unclosed Ruby test calls.
- `TestR2AdversarialGroupB_PerlLinearTime`: Verifies linear-time parsing on unclosed regex classes, unparenthesized `subtest` forms, and deep nested subtests in Perl.
- `TestR2AdversarialGroupB_LuaElixirPowerShellLinearTime`: Verifies linear-time parsing on deeply nested suites, unclosed calls, and adversarial tokens across Lua, Elixir, and PowerShell.
- `TestR2AdversarialGroupB_VBNetAndSQLLinearTime`: Verifies linear-time parsing on adversarial bracket, hash, and attribute sequences in VB.NET and SQL.
- `TestR2AdversarialGroupB_OutputBudgetDeepNestedSuites`: Verifies output-budget enforcement on deeply nested duplicated suite scopes across JS/TS, Dart, R, Elixir, PowerShell, Lua, Perl, and Ruby.
- `TestR2AdversarialGroupB_OutputBudgetLargeSuiteTitle`: Verifies output-budget enforcement when huge suite titles are repeated across JS/TS, Ruby, Perl, COBOL, and Helm parsers.

### internal/testparsers/registry_test.go

- `TestRegistryCanonicalAdaptersAndContracts`: Verifies that the parser registry exposes unique canonical adapters with complete matchers, discovery functions, and doc-reader checkers.
- `TestRegistryUnsupportedTestFileRe`: Verifies classification of unsupported test-file naming conventions versus supported and non-test files.
- `TestRegistryAdapterForFileAll27Languages`: Verifies `AdapterForFile` resolution across every supported test language.
- `TestRegistryMatchAdapterInRootAndSourceHooks`: Verifies root-confined adapter matching and single-pass source-hook execution.

### internal/testparsers/scripting_enterprise_iac_test.go

- `TestBatsDiscoveryHandlesQuotedTagsHeredocsCommentsAndDynamicTitles`: Verifies Bats `@test` discovery across quoted titles, tags, heredocs, comments, and dynamic titles.
- `TestPowerShellDiscoveryHandlesPesterDescribeContextItHereStringsAndSubexpressions`: Verifies PowerShell Pester discovery across `Describe`/`Context`/`It` blocks, here-strings, and subexpressions.
- `TestRDiscoveryHandlesTestthatDescribeItRawStringsAndKeywordArgs`: Verifies R `testthat` discovery across `describe`/`it`/`test_that`, raw strings, and keyword arguments.
- `TestVBNetDiscoveryHandlesXUnitNUnitMSTestInterpolatedStringsREMAndBrackets`: Verifies VB.NET discovery across xUnit/NUnit/MSTest attributes, interpolated strings, `REM` comments, and bracketed identifiers.
- `TestSQLDiscoveryHandlesPgTAPtSQLtDollarQuotesBracketIdentsAndComments`: Verifies SQL test discovery for pgTAP and tSQLt across dollar-quoted strings, bracketed identifiers, and SQL comments.
- `TestCOBOLDiscoveryHandlesCobolcheckTestsuitesTestcasesFixedAndFreeComments`: Verifies COBOL `cobolcheck` `TESTSUITE`/`TESTCASE` discovery across fixed-form and free-form comments.
- `TestTerraformDiscoveryHandlesHCLJSONTofutestHeredocsAndInterpolations`: Verifies Terraform and OpenTofu `run` block discovery across HCL, JSON, heredocs, and template interpolations.
- `TestRegoDiscoveryHandlesV0V1RulesHelpersRawAndTemplateStrings`: Verifies OPA Rego `test_*` rule discovery across v0 and v1 syntax, helper rules, raw strings, and template strings.
- `TestHelmDiscoveryHandlesUnittestSuitesMultidocBlockScalarsAndNestedKeys`: Verifies Helm unittest YAML suite and test discovery across multi-document streams, block scalars, and nested keys.
- `TestScriptingEnterpriseIaCRejectsSymlinksAndOversizedFiles`: Verifies symlink and oversized-file fail-closed guards across scripting, enterprise, and IaC test parsers.

### internal/testparsers/shared_r2_test.go

- `TestSharedR2ReadTestFileInRoot`: Verifies root-confined test file reading rejects escapes, symlinks, invalid UTF-8, and oversized inputs.
- `TestSharedR2LanguageAdapterSourceHooks`: Verifies `LanguageAdapter` single-pass source discovery and doc-reader hooks.
- `TestSharedR2ScopeNode`: Verifies persistent parent-linked `ScopeNode` construction, formatting, and immutability.
- `TestSharedR2ScopeNodeJoinedLenAndCache`: Verifies cached joined-length calculation and prefix memoization for nested `ScopeNode` chains.
- `TestSharedR2TestOutputBudget`: Verifies cumulative output-budget accounting and fail-closed overflow errors.
- `TestSharedR2DelimTable`: Verifies precomputed delimiter lookup tables for fast linear-time balanced scanning.
- `TestSharedR2CFamilyLinearTimeAndNoStackOverflow`: Verifies linear-time lexing and stack safety on adversarial Swift/C# raw strings, preprocessor runs, and deeply nested delimiters.
- `TestSharedR2CFamilyBacktickIdentifiersLinearTime`: Verifies linear-time scanning for matched and unmatched backtick identifiers across C-family languages.

### internal/testparsers/shared_test.go

- `TestTypesAndReadTestFileUTF8`: Verifies core parser result types and bounded UTF-8 file reading behavior.
- `TestDecodeCStringAndRustCharLiteral`: Verifies C-style string escape decoding and Rust character-literal vs lifetime disambiguation.
- `TestTokenizeCFamilyCommentsStringsAndSkipHelpers`: Verifies C-family tokenization across comments, strings, raw literals, and balanced-delimiter skip helpers.
- `TestLooksLikeDocRef`: Verifies repository documentation path detection while excluding non-doc fixtures and temporary paths.
- `TestStripCommentsPreservingLines`: Verifies comment stripping preserves exact line numbers across all comment styles.
- `TestDocReadersAcrossAllLanguagesAndEdgeCases`: Verifies doc-reader detection across all supported languages for positive doc-reading cases and negative fixture cases.
- `TestDocReadersVariableTrackingShadowingAndRebinding`: Verifies doc-path variable tracking, local shadowing, and rebinding to non-doc paths.
- `TestDocReadersLinearTimeOnPathologicalInputs`: Verifies linear-time doc-reader scanning on pathological inputs without backtracking stalls.
- `TestCheckFileForDocReadersAndMakeChecker`: Verifies file-level doc-reader scanning wrappers and language checker constructors.

### internal/testutil/budget_test.go

- `TestLinearBudget`: Verifies `-race`-aware linear-time test budget scaling, minimum floor clamping for non-positive or sub-floor inputs, overflow protection, and `RaceEnabled` build-tag consistency.

### internal/timeutil/timeutil_test.go

- `TestValidateTimezone`: Verifies validation of `"local"`, `"UTC"`, and IANA timezone names while rejecting invalid identifiers.
- `TestFormatTimestamp`: Verifies timestamp formatting across explicit timezones, `"local"`, and twelve-hour versus twenty-four-hour clock formats.
- `TestFormatTimestampErrors`: Verifies clean error reporting on unsupported clock formats and invalid timezones.
- `TestDetectLocalTimezone`: Verifies local timezone detection from environment variables and `/etc/localtime` symlinks with safe fallback to `"UTC"`.
- `TestNowFormatted`: Verifies current-time formatting delegates cleanly through configured timezone and clock-format settings.

### internal/version/version_test.go

- `TestFormatted`: Verifies that `version.Formatted` renders the `stewardkit <version>` banner using both default and overridden version values.

### tools/bump-version/bump_test.go

- `TestParseSemVerValidAndInvalid`: Verifies semantic version parsing for valid releases and rejection of malformed or prerelease inputs.
- `TestBumpPatchUpdatesFilesAndKeepsSecurityMinorValid`: Verifies patch bumps update all managed version files while keeping the `SECURITY.md` supported minor line valid.
- `TestBumpMinorAndMajorUpdateSecurityAndMarketplace`: Verifies minor and major bumps update `SECURITY.md` supported versions, plugin manifests, and marketplace metadata consistently.
- `TestExplicitVersionAndNonIncreasingRejection`: Verifies explicit version targets succeed when strictly increasing and fail closed when equal or lower than the current version.
- `TestInvalidDateRejectedBeforeWriting`: Verifies malformed release dates are rejected prior to mutating any file on disk.
- `TestEmptyUnreleasedRejectedUnlessAllowEmptyChangelog`: Verifies that empty `CHANGELOG.md` unreleased sections fail closed unless `--allow-empty-changelog` is passed.
- `TestDuplicateChangelogVersionRejected`: Verifies that re-using an already released version heading in `CHANGELOG.md` is rejected.
- `TestDryRunValidatesWithoutModifyingFiles`: Verifies `--dry-run` performs full validation without modifying repository files.
- `TestCheckPassesAndDetectsDriftAcrossAllManagedFiles`: Verifies `--check` passes when all managed version files align and flags drift across any mismatched file.
- `TestExtractNotesReturnsTrimmedBodyAndRejectsMissingOrEmpty`: Verifies `--extract-notes` returns trimmed changelog release notes and rejects missing or empty version sections.
- `TestCRLFLineEndingsPreservedAcrossAllFiles`: Verifies `CRLF` line endings are preserved verbatim across all updated version files.
- `TestAtomicPrevalidationAndRollbackOnMidWriteFailure`: Verifies pre-validation catches errors before writing and rolls back cleanly if a mid-write failure occurs.
- `TestChangelogPreservesLeadingIndentationAndRejectsWhitespaceOnly`: Verifies changelog entry formatting preserves leading indentation while rejecting whitespace-only unreleased sections.
- `TestBumpOnlyFlagsAndMutuallyExclusiveModesRejected`: Verifies rejection of mutually exclusive CLI modes and bump-only flags combined with `--check` or `--extract-notes`.
- `TestSymlinkAndContainmentGuardsAcrossAllModes`: Verifies symlink and repository-containment guards fail closed across bump, check, and note-extraction modes.
- `TestManifestHashMatchesBumpResultAndVerifyManifestHash`: Verifies `--manifest-hash` and `--verify-manifest-hash` across text and JSON modes, confirming digest parity with `BumpResult.BumpManifestSHA256`, post-bump digest changes, and fail-closed rejection of mismatched digests, malformed hex inputs, tampered managed files, and symlinked targets.
- `TestVerifyOnlyManagedDirtyAndPorcelainParsing`: Verifies NUL-delimited `git status --porcelain=v1 -z` parsing (including spaces, renames, copies, and malformed entries) and `--verify-only-managed-dirty` passing on clean or managed-only dirty trees while failing closed on unexpected untracked, modified, renamed out-of-scope, non-git, or symlinked paths.
- `TestListManagedFilesSortedAndSymlinkChecked`: Verifies `--list-managed-files` outputs deterministic sorted managed file paths across static and specialist-bearing repositories in text and JSON modes while failing closed on missing or symlinked managed files.
- `TestCheckValidatesChangelogKeepAChangelogInvariants`: Verifies `--check` validates `CHANGELOG.md` Keep a Changelog invariants including single leading `## [Unreleased]`, valid release heading syntax and SemVer strings, valid calendar dates, strictly descending unique release versions, non-empty release history, and alignment between the latest release heading and `version.go`.

### tools/check-docs-parity/parity_test.go

- `TestCheckDocsParity_PassingSyntheticRepo`: Verifies `CheckDocsParity` succeeds across all parity checks with non-empty checked-file coverage and no violations on a complete synthetic repository generated from compiled Go truth.
- `TestCheckDocsParity_CLICommandsDrift`: Verifies CLI command parity detection flags missing leaf commands, bracket-grouped and brace-grouped nested subcommands in `docs/configuration.md`, and missing top-level command groups in `skills/steward-init/SKILL.md`.
- `TestCheckDocsParity_ConfigSchemaAndAllowlistDrift`: Verifies configuration parity detection catches missing sectioned keys (even when an identical leaf name exists in another section) and missing local allowlist entries across `docs/configuration.md` and `skills/steward-init/SKILL.md`.
- `TestCheckDocsParity_HarnessesAndBlueprintsDrift`: Verifies harness and canonical specialist blueprint parity detection flags omitted harness IDs and missing blueprint domains across `README.md`, `docs/how-it-works.md`, and `docs/configuration.md`.
- `TestCheckDocsParity_PRTargetRulesDrift`: Verifies PR target-rule parity detection catches omitted non-releasable paths, missing rolling-release sections, undocumented `.github/` releasable exceptions in `AGENTS.md`, and renamed or missing AST declarations in `tools/check-pr-target/check.go`.
- `TestCheckDocsParity_LegacyPythonDriftAndChangelogExclusion`: Verifies legacy Python/PyPI packaging drift detection catches obsolete install commands and removed `src/stewardkit/` paths in active docs and skills while excluding historical `CHANGELOG.md` entries.
- `TestRunCLI_ExitCodesAndJSONEnvelopeContract`: Verifies `check-docs-parity` CLI exit statuses and output contracts across passing human/JSON runs (non-nil empty arrays and disabled HTML escaping), parity drift failures, missing-repository JSON error envelopes, unknown flags or unexpected positional arguments, and `--help`.
- `TestExtractDocumentedConfigKeys_NestedTierMapSubtables`: Verifies `extractDocumentedConfigKeys` registers `specialists.tier_map` from both prose and fenced TOML subtable headers (`[stewardkit.specialists.tier_map.<harness>]`) without polluting the `specialists.*` namespace with nested tier or domain value keys.
- `TestCheckDocsParity_SpecialistRoutingInventoryCounts`: Verifies `check-docs-parity` inventory collectors include the local-allowlist specialist routing keys, all verifier/release and specialist routing schema keys, the complete canonical specialist blueprint domain registry, and the `skills blueprints` and `user-config set-tier` CLI command paths.

### tools/check-pr-target/check_test.go

- `TestIsNonReleasablePathClassification`: Verifies path classification separating releasable product files from non-releasable maintenance paths.
- `TestMainUnconditionallyBlocksSameRepoReleaseNextAndForkSpoofing`: Verifies that PRs targeting `main` unconditionally block same-repo `release/next` heads and spoofed fork branches.
- `TestMainBlocksReleasableFilesIncludingReadmeWithoutOverride`: Verifies that PRs targeting `main` fail when touching releasable files including `README.md` without an override label.
- `TestMainAllowsOverrideLabelsCaseInsensitively`: Verifies case-insensitive recognition of `allow-main` and `hotfix` override labels on `main`-targeted PRs.
- `TestReleaseNextRequiresReleasableFileOrOverrideOrEmpty`: Verifies that `release/next`-targeted PRs require at least one releasable file, an `allow-release` override label, or an empty diff.
- `TestCopilotInstructionsReleasableWhileWorkflowsNonReleasable`: Verifies that `.github/copilot-instructions.md` is treated as releasable while other `.github/` workflow files remain non-releasable.
- `TestRenamedReleasablePreviousFilenameCaught`: Verifies that renamed files check both current and previous filenames so moving a releasable file cannot bypass target guards.
- `TestFilesJSONFileSupportsStringsObjectsAndPaginatedSlurp`: Verifies PR changed-file JSON parsing across string arrays, GitHub API file objects, and paginated array-of-arrays inputs.
- `TestNonGuardedBaseBranchAlwaysPasses`: Verifies that PRs targeting non-guarded branches pass without restriction.
- `TestInvalidCLIAndJSONInputsExitCleanly`: Verifies fail-closed error handling on invalid CLI flags and malformed JSON inputs.
- `TestRequireChangelogGateAndRecommendedFields`: Verifies `--require-changelog` enforcement on `release/next` PRs touching releasable files, pass-through when `CHANGELOG.md` is updated or case-insensitive `skip-changelog` is applied, non-bypass by `allow-release` on releasable changes, human stderr remediation output, and accurate `recommended_base` and `required_labels` fields across blocked and allowed cases.
- `TestFromGitDiffLocalClassifierAndPolicyEvaluation`: Verifies `--from-git-diff` standalone local branch classification and combined policy evaluation across releasable, non-releasable, and cross-boundary renamed diffs, fail-closed rejection of invalid git refs, `--require-changelog` / `skip-changelog` interaction, and NUL-delimited `git diff --name-status -z` parsing edge cases.

### tools/internal/toolio/toolio_test.go

- `TestToolIOWriteIndentedJSONAndEmitError`: Verifies `WriteIndentedJSON` HTML-unescaped indented JSON encoding and `EmitError` JSON, write-fallback, and stderr text error reporting modes.

### tools/render-manifests/manifests_test.go

- `TestRenderChecksumsAndHomebrewFormula`: Verifies deterministic rendering of SHA-256 checksums across all release archive targets and the optional prebuilt binary Homebrew formula.
- `TestMissingExtraEmptyAndSymlinkArchivesRejected`: Verifies fail-closed rejection when release archives are missing, extra, empty, or symlinked.
- `TestInvalidSemVerAndRepoInjectionRejected`: Verifies rejection of malformed SemVer versions, unsafe GitHub repository slugs, and symlinked checksum or Homebrew output targets.
