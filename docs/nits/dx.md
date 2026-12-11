# DX Nits

Optional developer ergonomics and local workflow conveniences outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` | #56 | `src/stewardkit/nits.py:647` | `_build_issue_body` copies table-escaped `\|` verbatim into GitHub issue bodies instead of unescaping outside tables (`NA6`, `feat/nits-archive-and-github-sync`, logged Dec 6, 2026, 3:35 PM CT). |
| `Open` | | `scripts/bump_version.py:878-935` | Bump-only CLI flags (`--date`, `--no-lock`, `--allow-empty-changelog`, `--dry-run`) are silently ignored when paired with `--check` or `--extract-notes` (`feat/rolling-release-workflow`, logged Dec 9, 2026, 8:45 PM CT). |
| `Open` | | `.github/workflows/release.yml:615-645` | Include `{len(failed_runs)} failed` in the REST polling progress log and print any `failed_runs` before exiting on 600s timeout to speed up diagnosing combined fail+hang tap CI runs (`fix/homebrew-tap-pat-rest-checks`, logged Dec 9, 2026, 9:20 PM CT). |
| `Open` | | `src/stewardkit/sweep_prep.py:331` | Advisory `branch_target` check could normalize `effective_base.removeprefix("refs/heads/")` so `--base refs/heads/<branch>` matches short branch names (`N2`, `feat/sweep-prep`, logged Dec 10, 2026, 6:42 PM CT). |
