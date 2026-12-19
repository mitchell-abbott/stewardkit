# Wording Nits

Optional prose, comments, and phrasing polish outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `docs/how-it-works.md:362,366` | Optionally mention `ScanRepoDedupClustersWithOptions` (single unified walk) alongside `ScanRepoDedupClusters` and list the full set of redacted `SimplifyReport` fields (`Path`, `Symbol`, `ScopeKind`, `ScopePaths`, `ScannedFiles`, cluster `Occurrences[*].Path`). (feat/v1-2-simplify-sweep-engine, logged Dec 16, 2026, 10:13 AM CST) |
| `Open` |  | `internal/doctor/doctor.go:1696-1698` | When [stewardkit.git].push_policy is the sole missing item, summarizeMissingBackfillDefaults emits "missing [stewardkit.git].push_policy defaults" (plural "defaults" on a single key); cosmetic phrasing polish. (fix/user-config-backfill-push-policy, logged Dec 17, 2026, 8:54 PM CST) |
| `Open` |  | `docs/how-it-works.md:423` | Optionally separate git add staging phrasing from bump-version regeneration/retry-idempotency order in commit-bump description for stricter chronological clarity. (chore/release-bump-specialists, logged Dec 17, 2026, 9:36 PM CST) |
| `Open` |  | `docs/tests.md:34,70,162,452` | Optionally mention the added specialist_generated_at subtests in existing test descriptions for TestCheckProtectedFilesGate, TestStage4TailoredRoutingSweepPrepAndDoctorConfigMatrix, TestCheckDelivery_ModesProtectedSecretsAndPrescreens, and TestPrepareSweepFoldedCheckBarProtectedFiles. (feat/enforce-specialist-generated-at-rule, logged Dec 17, 2026, 10:35 PM CST) |
| `Open` |  | `docs/configuration.md:757,938,1073` | Optionally also list intent_propagation in the --allow-protected non-bypass note alongside specialist_generated_at and repo_specialists_fresh. (feat/deterministic-guardrails, logged Dec 17, 2026, 11:46 PM CST) |
| `Open` |  | `internal/cli/delivery.go:22,53` | Clarify --skip-ci flag help text to mention it skips both remote_sync and ci_checks (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 6:25 PM CST) |
| `Open` |  | `CHANGELOG.md:24` | Mention malformed/truncated table row warnings in the doctor nits_hygiene changelog clause (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 6:25 PM CST) |
| `Open` |  | `CHANGELOG.md:25` | Mention detect, scaffoldci, installer, and config in the Wave 1 JSON marshaling hardening changelog bullet (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 7:08 PM CST) |
| `Open` |  | `docs/configuration.md:736,CHANGELOG.md:25` | Clarify that doctor global_install drift comparison falls back to embedded KitAssets when no source kit root is present and inspects dual-root alt directories (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 8:49 PM CST) |
| `Open` |  | `docs/how-it-works.md:331` | Optionally note that PrepareSweep and CheckDelivery reuse PreResolvedGit via ComputeNonExemptTreeHashWithGit and VerifyOptions.PreResolvedGit to avoid redundant git subprocesses. (feat/wave1-live-bugs-ast-fortress, logged Dec 19, 2026, 12:39 AM CST) |
| `Open` |  | `docs/tests.md:536` | Optionally mention the PreResolvedGit parity and fail-closed validation subtest in the TestSweepReceiptHashExemptVsCodeChange summary. (feat/wave1-live-bugs-ast-fortress, logged Dec 19, 2026, 12:39 AM CST) |
| `Open` |  | `CHANGELOG.md:22` | Mention git_hook_bypass (--no-verify, commit -n, and core.hooksPath overrides) in the stewardkit hooks guard Unreleased changelog bullet. (feat/wave3-hooks-hard-bans, logged Dec 19, 2026, 5:45 PM CST) |
