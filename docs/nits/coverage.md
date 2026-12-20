# Coverage Nits

Optional non-bug edge-case test ideas outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `internal/simplify/simplify_test.go` | Add negative security tests for POSIX `syscall.Mkfifo` non-blocking rejection and verifying rejected binary/invalid-UTF-8 files charge `walkBudgetState` read budgets. (feat/v1-2-simplify-sweep-engine, logged Dec 16, 2026, 9:35 AM CST) |
| `Open` |  | `internal/prescreens/perf.go:269,808-876` | Handle C# verbatim `@"C:\dir\"` / PowerShell single-quoted `'C:\'` strings in `skipFirstCallArg` and paired/alternate Perl delimiters (`qr{...}`, `qr(...)`, `qr[...]`, `qr!...!`) in `extractPerlQRLiterals`. (feat/v1-2-language-parity-core-and-lock, logged Dec 16, 2026, 5:48 PM CST) |
| `Open` |  | `internal/prescreens/prescreens_test.go` | Add optional `testing.AllocsPerRun == 0` assertion verifying zero heap allocations on `StripLeadingComments` hot paths. (feat/v1-2-language-parity-core-and-lock, logged Dec 16, 2026, 6:46 PM CST) |
| `Open` |  | `internal/simplify/lex.go:638-649; internal/simplify/complexity.go:1340-1367` | Support COBOL digit-prefixed paragraph names (e.g., 1000-MAIN., 2000-PROCESS.) in scanCOBOLComplexity rather than falling back to the enclosing PROGRAM-ID frame. (feat/v1-2-simplify-language-parity, logged Dec 16, 2026, 8:53 PM CST) |
| `Open` |  | `internal/config/config_test.go:235-310` | Optional extra local-override negative table cases for non-table [stewardkit.git], non-string push_policy, empty string, uppercase, and whitespace values (already fail-closed in load.go/schema.go). (feat/git-push-policy, logged Dec 17, 2026, 7:27 PM CST) |
| `Open` |  | `internal/cli/cli_test.go:229-287` | TestUserConfigSubcommands overwrites config.toml via --force without --push-policy before user-config show --json (end-to-end persistence already covered in config_matrix_contract_test.go:1739). (feat/git-push-policy, logged Dec 17, 2026, 7:27 PM CST) |
| `Open` |  | `internal/config/config_test.go:2671-2773` | Optionally add an explicit commented-out `# push_policy = "every-commit"` case inside [stewardkit.git] in user_git_push_policy_backfill_and_project_omission alongside the existing catalog comment test. (fix/user-config-backfill-push-policy, logged Dec 17, 2026, 8:54 PM CST) |
| `Open` |  | `tools/bump-version/bump_test.go:1175-1238` | Optionally add a 4th symlink test case for a symlinked `.stewardkit` parent directory alongside the existing specialists/domain/SKILL.md symlink tests. (chore/release-bump-specialists, logged Dec 17, 2026, 9:30 PM CST) |
| `Open` |  | `tools/check-docs-parity/parity_test.go` | Add a synthetic symlink-rejection test case directly pinning os.OpenRoot regular-file containment at the check-docs-parity boundary. (feat/wave2-ci-tools-hardening, logged Dec 20, 2026, 12:08 AM CST) |
| `Open` |  | `tools/bump-version/bump_test.go:1444` | Add a VerifyOnlyManagedDirty subdirectory test case directly exercising the git-toplevel os.SameFile fail-closed guard. (feat/wave2-ci-tools-hardening, logged Dec 20, 2026, 12:08 AM CST) |
