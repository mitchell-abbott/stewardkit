# Coverage Nits

Optional non-bug edge-case test ideas outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `internal/prescreens/prescreens_test.go` | Add optional `testing.AllocsPerRun == 0` assertion verifying zero heap allocations on `StripLeadingComments` hot paths. (feat/v1-2-language-parity-core-and-lock, logged Dec 16, 2026, 6:46 PM CST) |
| `Open` |  | `internal/config/config_test.go:2163-2240` | Optionally add an explicit commented-out `# push_policy = "every-commit"` case inside [maldrek.git] in user_git_push_policy_backfill_and_project_omission alongside the existing catalog comment test. (fix/user-config-backfill-push-policy, logged Dec 17, 2026, 8:54 PM CST) |
| `Open` |  | `tools/bump-version/bump.go:1307; tools/bump-version/bump_test.go` | Add a VerifyOnlyManagedDirty subdirectory test case directly exercising the git-toplevel os.SameFile fail-closed guard. (feat/wave2-ci-tools-hardening, logged Dec 20, 2026, 12:08 AM CST) |
| `Open` |  | `internal/hooks/guard_test.go` | Add a direct Global Mode require_specialist_skills true/false subtest inside TestGuardSubagentDomainMismatch alongside existing isSubagentBindingEnforced coverage (feat/subagent-domain-mismatch-guard, logged Dec 23, 2026, 10:00 AM CST) |
| `Open` |  | `internal/hooks/compaction_test.go:3675-3773` | Optional assertion in TestCoordinatorInlineAnchorFullBudgetNoStarvation directly verifying inline ... excerpt clipping on oversized directives/ad-hoc messages versus untruncated fullMD (feat/item8-3-antigravity-compaction-persistence, logged Dec 29, 2026, 9:19 AM CST) |
| `Open` |  | `internal/cli/cli_test.go:631` | Match MALDREK_ROOT env key case-insensitively when stripping env in runInCwd (perf/ci-speedup-and-active-guardrails, logged Jan 1, 2027, 7:00 PM CST) |
| `Open` |  | `internal/skills/tailor_test.go:3241` | build.gradle fixture line implementation project(':core') is not matched by gradleDepRE (normalizeGradleDepForHash(":core") is already unit-tested in normalization_helpers); consider matching project() refs or clarifying the fixture comment. (feat/structural-stack-manifest-hash, logged Jan 1, 2027, 8:00 PM CST) |
| `Open` |  | `internal/cli/audit_cli_test.go:609` | Tighten SessionPath == '' prefix assertion and add MALDREK_HARNESS filter assertion in internal/sweepprep/sweepprep_test.go:11135. (perf/windows-ci-parallelism-and-sharding, logged Jan 1, 2027, 9:52 PM CST) |
| `Open` |  | `internal/hooks/guard_test.go:7053-7063` | Add optional companion empty-env fail-closed assertion on CheckCompaction alongside the existing tilde repo positive check. (perf/windows-ci-parallelism-and-sharding, logged Jan 1, 2027, 10:39 PM CST) |
| `Open` |  | `internal/checkbar/checkbar_test.go:6655-6659` | TestRepoSpecialistsFreshTwoBandBodyCap: add explicit 24_000 upper-warn boundary case alongside 20_000/20_001/24_001. (feat/skill-body-size-cap, logged Jan 2, 2027, 1:30 AM CST) |
| `Open` |  | `internal/hooks/guard_test.go:7135-7185` | TestGuardSkillBodyTwoBandAndLegacyCompatibility: add explicit pre-v3.0.0 paired Gate D + skill_body_too_large subcase covering legacyPreV3DowngradableCodes["skill_body_too_large"]. (feat/skill-body-size-cap, logged Jan 2, 2027, 1:30 AM CST) |
