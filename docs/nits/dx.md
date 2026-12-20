# DX Nits

Optional developer ergonomics and local workflow conveniences outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `internal/cli/skills_tailor.go` | Add optional --home flag parity on stewardkit skills tailor-brief, validate, and cache to match skills list, match, and promote (feat/v1-1-tailor-cli, logged Dec 14, 2026, 5:53 PM CST) |
| `Open` |  | `internal/doctor/doctor.go:checkSpecialists` | Align tier total counts and warning labels when store listing encounters an error or directory truncation warning. (feat/v1-1-tailor-routing, logged Dec 14, 2026, 10:09 PM CST) |
| `Open` |  | `internal/cli/skills.go:newSkillsMatchCommand` | Consider rejecting --cache-dir when --from-diff is not set (matching --base) to avoid silent no-op flags. (feat/v1-1-tailor-routing, logged Dec 14, 2026, 10:09 PM CST) |
| `Open` |  | `internal/config/serialize.go:281` | Consider documenting or renaming UserConfigInitOptions.HasSimplifyDefaults to clarify it controls profile-aware dedup_prescreen emission when SimplifyDedupPrescreen is nil. (feat/v1-2-simplify-config, logged Dec 15, 2026, 9:49 PM CST) |
| `Open` |  | `internal/cli/sweep_prep.go:55-85,333-403` | Reject incompatible `--grep`/`--no-auto-refs`/`--no-prescreens` with `--simplify --scope` (matching `--baseline`), and replace misleading diff/audit rows with a scoped summary row in non-JSON terminal output. (feat/v1-2-simplify-sweep-engine, logged Dec 16, 2026, 9:35 AM CST) |
| `Open` |  | `.github/workflows/ci.yml:119,205` | Optionally run `tools/bump-version --check` on all 3 OSes (or enumerate stray/hidden files on macOS/Windows) in addition to Ubuntu's fail-closed `bump-version --check`. (chore/release-bump-specialists, logged Dec 17, 2026, 9:30 PM CST) |
| `Open` |  | `internal/skills/batch_validate.go:308-313` | Forward InspectRepoContext pkt.Warnings into BatchValidationReport.Warnings for parity with SyncRepoSpecialistsMetadata (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 6:25 PM CST) |
| `Open` |  | `internal/cli/sweep_receipt.go:58,126` | Reject explicit whitespace-only --base flag in sweep-stamp and sweep-verify via applyChangedFlag matching sweep-prep and check-delivery (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 8:35 PM CST) |
| `Open` |  | `internal/cli/sweep_receipt.go:48-51,116-119` | Route resolveOptionalRepoFlagOrArg mutual-exclusivity usage error through a.emitError(..., common.asJSON) for --json error-envelope consistency. (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 9:03 PM CST) |
| `Open` |  | `internal/cli/hooks.go:646` | Reject explicit --ttl 0s (cmd.Flags().Changed("ttl") && ttlFlag <= 0) in hooks allow-once instead of silently coercing to the default TTL. (feat/wave3-hooks-hard-bans, logged Dec 19, 2026, 5:00 PM CST) |
| `Open` |  | `internal/hooks/git_run.go:351,785` | Normalize effectiveBase via gitutil.NormalizeBaseBranchName in checkPreCommitDefaultBranch and checkPrePushDefaultBranch so manual --base origin/main invocations match bare local branch names. (feat/wave3-hooks-hard-bans, logged Dec 19, 2026, 6:12 PM CST) |
| `Open` |  | `internal/cli/sweep_prep.go:529` | Expand --scope flag usage text (cannot combine with --baseline) to also mention --prev-sha, --freeze, and --unfreeze (already enforced in validation). (feat/wave3-hooks-hard-bans, logged Dec 19, 2026, 6:40 PM CST) |
| `Open` |  | `internal/hooks/guard.go:3579` | Split shell_parse_limit deny message phrasing so LangBash syntax, raw NUL, and non-Bash dialect rejections do not append "split the command into smaller invocations". (feat/wave3-hooks-hard-bans, logged Dec 19, 2026, 10:00 PM CST) |
