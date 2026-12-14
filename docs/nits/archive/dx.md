# Archived DX Nits

Resolved and closed nits archived from `docs/nits/dx.md`.

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Resolved` | #55 | `src/stewardkit/cli.py:431-436` | Pre-existing tabular `tests_parity` summary line omits `parse_errors=...` (`NB2`, `feat/test-parity-iac-policy-languages`, logged Dec 5, 2026, 9:49 PM CT; resolved in `chore/sweep-open-nits`, Dec 6, 2026, 10:18 AM CT). |
| `Resolved` | #56 | `src/stewardkit/nits.py:647` | `_build_issue_body` copies table-escaped `\|` verbatim into GitHub issue bodies instead of unescaping outside tables (`NA6`, `feat/nits-archive-and-github-sync`, logged Dec 6, 2026, 3:35 PM CT; resolved on `chore/sweep-open-nits`, Dec 10, 2026, 10:10 PM CT). |
| `Resolved` |  | `src/stewardkit/sweep_prep.py:331` | Advisory `branch_target` check could normalize `effective_base.removeprefix("refs/heads/")` so `--base refs/heads/<branch>` matches short branch names (`N2`, `feat/sweep-prep`, logged Dec 10, 2026, 6:42 PM CT; resolved on `chore/sweep-open-nits`, Dec 10, 2026, 10:10 PM CT). |
| `Resolved` |  | `scripts/bump_version.py:878-935` | Bump-only CLI flags (`--date`, `--no-lock`, `--allow-empty-changelog`, `--dry-run`) are silently ignored when paired with `--check` or `--extract-notes` (`feat/rolling-release-workflow`, logged Dec 9, 2026, 8:45 PM CT; resolved on `chore/clear-maintenance-nits`, Dec 12, 2026, 6:48 PM CT). |
| `Resolved` |  | `.github/workflows/release.yml:615-645` | Include `{len(failed_runs)} failed` in the REST polling progress log and print any `failed_runs` before exiting on 600s timeout to speed up diagnosing combined fail+hang tap CI runs (`fix/homebrew-tap-pat-rest-checks`, logged Dec 9, 2026, 9:20 PM CT; resolved on `chore/clear-maintenance-nits`, Dec 12, 2026, 6:48 PM CT). |
| `Resolved` |  | `install.ps1:491` | Add a `HEAD` redirect fallback on `https://github.com/$Repository/releases/latest` in `Resolve-LatestTag` matching `install.sh` and `scaffoldci` for unauthenticated GitHub API rate-limit resilience (Stage 6 R2 Code nit). (feat/go-v1-cutover-and-distribution, logged Dec 13, 2026, 3:40 PM CST) |
| `Resolved` |  | `internal/sweepprep/precommit.go:964-988` | On unborn HEAD with divergent staged+unstaged edits (AM), include a matching git diff --stat summary alongside the unstaged diff body (Stage 7 Code Review R1A). (feat/go-v1-code-first-audit, logged Dec 13, 2026, 5:44 PM CST) |
