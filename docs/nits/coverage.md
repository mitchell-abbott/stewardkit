# Coverage Nits

Optional non-bug edge-case test ideas outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `internal/simplify/simplify_test.go` | Add negative security tests for POSIX `syscall.Mkfifo` non-blocking rejection and verifying rejected binary/invalid-UTF-8 files charge `walkBudgetState` read budgets. (feat/v1-2-simplify-sweep-engine, logged Dec 16, 2026, 9:35 AM CST) |
| `Open` |  | `internal/prescreens/perf.go:269,808-876` | Handle C# verbatim `@"C:\dir\"` / PowerShell single-quoted `'C:\'` strings in `skipFirstCallArg` and paired/alternate Perl delimiters (`qr{...}`, `qr(...)`, `qr[...]`, `qr!...!`) in `extractPerlQRLiterals`. (feat/v1-2-language-parity-core-and-lock, logged Dec 16, 2026, 5:48 PM CST) |
| `Open` |  | `internal/prescreens/prescreens_test.go` | Add optional `testing.AllocsPerRun == 0` assertion verifying zero heap allocations on `StripLeadingComments` hot paths. (feat/v1-2-language-parity-core-and-lock, logged Dec 16, 2026, 6:46 PM CST) |
