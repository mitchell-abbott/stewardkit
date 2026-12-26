# Style Nits

Optional formatting, naming, and stylistic cleanups outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `tools/bump-version/bump.go:37,47` | Update doc comments on `CheckedFiles` and `AllManagedFiles` to say "core managed files" and optionally scope `LC_ALL=C` around Bash `[[ ... =~ ... ]]` range regexes in `.github/workflows/{ci,release}.yml`. (chore/release-bump-specialists, logged Dec 17, 2026, 9:30 PM CST) |
| `Open` |  | `internal/cli/skills_tailor_cli_test.go:138` | Optionally rename TestSkillsMissingSubcommandListsAllSix to a count-agnostic name (TestSkillsMissingSubcommandListsAll) now that sync-metadata is included. (feat/deterministic-guardrails, logged Dec 17, 2026, 11:46 PM CST) |
| `Open` |  | `internal/cli/stage5_cli_test.go:75` | Rename TestStage5All16SubcommandsRegistered to reflect the current registered CLI subcommand count (feat/wave1-live-bugs-ast-fortress, logged Dec 18, 2026, 8:35 PM CST) |
| `Open` |  | `internal/hooks/guard.go:3739` | Remove redundant !nonGitGlobal guard in collectRequiredAllowOnceActions (line 3709 already returns nil when nonGitGlobal is true). (feat/default-hooks-install-and-init, logged Dec 20, 2026, 6:23 PM CST) |
| `Open` |  | `internal/hooks/guard.go` | Guard host-OS config.FindRepoRoot(candidate) in resolveStewardkitBaseDir with (!isWinPlatform(platform) \|\| runtime.GOOS == "windows") for simulated-Windows-on-POSIX test symmetry with resolveGitAddBaseDir (production always matches runtime.GOOS). (feat/wave5b-test-ci-simplify-clis, logged Dec 20, 2026, 10:49 PM CST) |
| `Open` |  | `internal/checkbar/gates_wave4a.go:38,2434,2502` | Rename maxStagedTestsDocFiles to maxBarMarkdownScanFiles now that it bounds both staged tests.md and staged/working-tree docs.intent scans. (fix/pre-v130-security-audit-round2, logged Dec 21, 2026, 11:58 AM CST) |
| `Open` |  | `internal/sweepreceipt/receipt.go:1380` | Trim minimal // comma separator comment (feat/sdlc-specialists-routing-playbooks, logged Dec 24, 2026, 9:57 PM CST) |
| `Open` |  | `internal/sweepreceipt/spec.go:1180,1201` | Align container cErr sanitization (SanitizeSubprocessErrorText) and child statErr sanitization (RedactSecretsInText) in detectNewPackagesOrSubsystemsForOS (both are downstream inline-sanitized). (feat/architect-first-spec-handoff, logged Dec 25, 2026, 2:27 PM CST) |
| `Open` |  | `internal/config/config_test.go:4344` | Use os.MkdirTemp("", "stewardkit-xdg-masked-*") instead of PID-suffixed filepath.Join(os.TempDir(), ...)+os.MkdirAll in load_user_config_with_warnings_masked. (fix/item7-spec-audit-closures, logged Dec 25, 2026, 6:22 PM CST) |
