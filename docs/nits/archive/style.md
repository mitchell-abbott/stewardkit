# Archived Style Nits

Resolved and closed nits archived from `docs/nits/style.md`.

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Resolved` | #73 | `tests/test_doctor.py`, `tests/test_harnesses.py` | Extra trailing blank lines at EOF (logged Dec 5, 2026, 12:58 AM CT; resolved in `chore/sweep-open-nits`, Dec 6, 2026, 10:18 AM CT). |
| `Resolved` | #74 | `tests/test_harnesses.py:768,781` | Stale `# All 7 profile-governed keys...` comments (now 8 keys including `require_specialist_skills`; logged Dec 5, 2026, 2:02 AM CT; resolved in `chore/sweep-open-nits`, Dec 6, 2026, 10:18 AM CT). |
| `Resolved` | #75 | `tests/test_harnesses.py`, `tests/test_cli_init_sync.py`, `tests/test_doctor.py` | Extra trailing blank lines at EOF (logged Dec 5, 2026, 2:02 AM CT; resolved in `chore/sweep-open-nits`, Dec 6, 2026, 10:18 AM CT). |
| `Resolved` | #76 | `tests/test_cli_init_sync.py:1590-1594` | Extra trailing blank lines at EOF (logged Dec 5, 2026, 2:19 AM CT; resolved in `chore/sweep-open-nits`, Dec 6, 2026, 10:18 AM CT). |
| `Resolved` |  | `tests/test_skills.py:330` | Remove unused `fake_fifo_md` local variable assignment in `test_discover_skills_skips_non_regular_skill_md_without_blocking` (`N1`, `feat/skills-discovery`, logged Dec 10, 2026, 7:36 PM CT; resolved on `chore/sweep-open-nits`, Dec 10, 2026, 10:10 PM CT). |
| `Resolved` |  | `install.sh:309` | Strip trailing slash via `${TMPDIR%/}` in `mktemp -d` to avoid double slashes on macOS temp paths (Stage 6 R1 Code nit). (feat/go-v1-cutover-and-distribution, logged Dec 13, 2026, 3:19 PM CST) |
| `Resolved` |  | `install.ps1:243,250` | Pass leaveOpen = true to StreamReader in Invoke-HttpsRequestOnce so MemoryStream has a single disposal owner; MemoryStream.Dispose is idempotent in .NET so double disposal via StreamReader and the outer finally is safe, making single-owner disposal optional style polish (Stage 6 Code Review R3 / Security Re-Audit R3). (feat/go-v1-cutover-and-distribution, logged Dec 13, 2026, 3:48 PM CST) |
| `Resolved` |  | `internal/sweepreceipt/receipt.go:1380` | Trim minimal // comma separator comment (feat/sdlc-specialists-routing-playbooks, logged Dec 24, 2026, 9:57 PM CST) (Resolved in spec hardening pass.) |
| `Resolved` |  | `internal/sweepreceipt/spec.go:1180,1201` | Align container cErr sanitization (SanitizeSubprocessErrorText) and child statErr sanitization (RedactSecretsInText) in detectNewPackagesOrSubsystemsForOS (both are downstream inline-sanitized). (feat/architect-first-spec-handoff, logged Dec 25, 2026, 2:27 PM CST) (Resolved in spec hardening pass.) |
