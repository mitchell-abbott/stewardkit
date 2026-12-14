# DX Nits

Optional developer ergonomics and local workflow conveniences outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` |  | `install.ps1:491` | Add a `HEAD` redirect fallback on `https://github.com/$Repository/releases/latest` in `Resolve-LatestTag` matching `install.sh` and `scaffoldci` for unauthenticated GitHub API rate-limit resilience (Stage 6 R2 Code nit). (feat/go-v1-cutover-and-distribution, logged Dec 13, 2026, 3:40 PM CST) |
| `Open` |  | `internal/sweepprep/precommit.go:964-988` | On unborn HEAD with divergent staged+unstaged edits (AM), include a matching git diff --stat summary alongside the unstaged diff body (Stage 7 Code Review R1A). (feat/go-v1-code-first-audit, logged Dec 13, 2026, 5:44 PM CST) |
