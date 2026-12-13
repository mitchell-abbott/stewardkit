# Security Nits

Out-of-bar items in the `security` category (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `internal/testparity/scaffold.go` | `sanitizeStubText` strips `\x1b` individually before CSI parameter bytes (matches Python v0.9.0 behavior and neutralizes terminal escapes); consider stripping full ANSI CSI/OSC sequences once Python parity cutover completes (Stage 3 Round 1 triage). (feat/go-v1-test-parsers, logged Dec 12, 2026, 11:50 PM CST) |
| `Open` |  | `internal/testparity/parity.go` | Filename-only directory-swap TOCTOU window in `walkDirPreOrder` (`os.ReadDir` vs `os.Root`; all file content reads are already confined via `os.Root`) (Stage 3 Round 2 triage). (feat/go-v1-test-parsers, logged Dec 13, 2026, 12:39 AM CST) |
| `Open` |  | `internal/checkbar/checkbar.go` | Harden `collectTestsDocRelFiles` directory traversal with `os.Root` directory handles and an explicit recursion depth cap (file reads already use `fsutil.ReadRegularUTF8InRoot`) (Stage 4 Round 1 triage). (feat/go-v1-bar-and-prescreens, logged Dec 13, 2026, 3:07 AM CST) |
| `Open` |  | `internal/prescreens/types.go` | Add custom `PrescreenFinding.MarshalJSON` applying `RedactSecretsInText` as defense-in-depth for direct `json.Marshal` callers bypassing `ToDict()` (Stage 4 Round 1 triage). (feat/go-v1-bar-and-prescreens, logged Dec 13, 2026, 3:07 AM CST) |
| `Open` |  | `internal/gitutil/gitutil.go` | Pass `-c core.fsmonitor=false` in `gitutil.RunGit` as defense-in-depth against repo-local fsmonitor hooks on untrusted repos (Stage 4 Round 1 triage). (feat/go-v1-bar-and-prescreens, logged Dec 13, 2026, 3:07 AM CST) |
| `Open` |  | `internal/checkbar/checkbar.go:309` | Add defensive idx > len(s) upper-bound guard in isWordBeforeByte for symmetry with isWordAtByte (all current unexported callers pass in-bounds indices; Stage 4 Round 5 Security audit nit). (feat/go-v1-bar-and-prescreens, logged Dec 13, 2026, 10:58 AM CST) |
