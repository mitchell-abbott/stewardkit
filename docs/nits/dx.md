# DX Nits

Optional developer ergonomics and local workflow conveniences outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` | #56 | `src/stewardkit/nits.py:647` | `_build_issue_body` copies table-escaped `\|` verbatim into GitHub issue bodies instead of unescaping outside tables (`NA6`, `feat/nits-archive-and-github-sync`, logged Dec 6, 2026, 3:35 PM CT). |
