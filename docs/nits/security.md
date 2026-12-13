# Security Nits

Out-of-bar items in the `security` category (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `internal/testparity/scaffold.go` | `sanitizeStubText` strips `\x1b` individually before CSI parameter bytes (matches Python v0.9.0 behavior and neutralizes terminal escapes); consider stripping full ANSI CSI/OSC sequences once Python parity cutover completes (Stage 3 Round 1 triage). (feat/go-v1-test-parsers, logged Dec 12, 2026, 11:50 PM CST) |
| `Open` |  | `internal/testparity/parity.go` | Filename-only directory-swap TOCTOU window in `walkDirPreOrder` (`os.ReadDir` vs `os.Root`; all file content reads are already confined via `os.Root`) (Stage 3 Round 2 triage). (feat/go-v1-test-parsers, logged Dec 13, 2026, 12:39 AM CST) |
