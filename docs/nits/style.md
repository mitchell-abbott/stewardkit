# Style Nits

Optional formatting, naming, and stylistic cleanups outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `install.sh:309` | Strip trailing slash via `${TMPDIR%/}` in `mktemp -d` to avoid double slashes on macOS temp paths (Stage 6 R1 Code nit). (feat/go-v1-cutover-and-distribution, logged Dec 13, 2026, 3:19 PM CST) |
| `Open` |  | `install.ps1:243,250` | Pass leaveOpen = true to StreamReader in Invoke-HttpsRequestOnce so MemoryStream has a single disposal owner; MemoryStream.Dispose is idempotent in .NET so double disposal via StreamReader and the outer finally is safe, making single-owner disposal optional style polish (Stage 6 Code Review R3 / Security Re-Audit R3). (feat/go-v1-cutover-and-distribution, logged Dec 13, 2026, 3:48 PM CST) |
