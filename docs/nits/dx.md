# DX Nits

Optional developer ergonomics and local workflow conveniences outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Location | Note |
| --- | --- | --- |
| `Resolved` | `src/stewardkit/cli.py:431-436` | Pre-existing tabular `tests_parity` summary line omits `parse_errors=...` (`NB2`, `feat/test-parity-iac-policy-languages`, logged Dec 5, 2026, 9:49 PM CT; resolved in `chore/sweep-open-nits`, Dec 6, 2026, 10:18 AM CT). |
| `Open` | `src/stewardkit/nits.py:647` | `_build_issue_body` copies table-escaped `\|` verbatim into GitHub issue bodies instead of unescaping outside tables (`NA6`, `feat/nits-archive-and-github-sync`, logged Dec 6, 2026, 3:35 PM CT). |
