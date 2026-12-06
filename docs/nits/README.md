# Categorized Nits

Items outside **The Bar** are **not** findings and are never fixed or built for by default.
This folder (`[stewardkit.docs].nits_dir` in `.stewardkit.toml`) is exempt from review sweeps via `[stewardkit.bar].exempt_review_files`, never blocks merges, and is cleaned up strictly on the owner's schedule.

## Categories

Keep one Markdown file per category in this folder (never one giant `nits.md`), for example:

- `style.md` — formatting, naming, and stylistic nits
- `wording.md` — prose, comments, and phrasing polish
- `coverage.md` — non-bug edge-case test ideas
- `refactor.md` — optional structural cleanups
- `dx.md` — developer ergonomics and local workflow conveniences

## Entry Format

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` | | `path/to/file` | Concise description (respect `[stewardkit.bar].no_test_figures_in_docs`) |

The `Issue` column is optional (3-column `| Status | Location | Note |` tables are also supported and automatically upgraded when GitHub issue links are written back).

Allowed statuses: `Open`, `Resolved` / `Done`, `Closed (by design)` / `Wontfix`.

## Maintenance

- **Archive resolved/closed nits:** Run `stewardkit nits archive` to move resolved and closed rows into `archive/<category>.md` while keeping active files compact (`stewardkit doctor` emits a non-blocking `nits_hygiene` advisory reminder when resolved/closed nits accumulate).
- **One-way GitHub Issues sync:** Run `stewardkit nits sync-github` to mirror open nits to GitHub Issues (labeled `nit` and `nit:<category>`), link `#NN` back into the `Issue` column, and close issues when rows are marked resolved or closed (pass `--include-archive` and `--backfill-closed` for historical entries, or `--no-write` for CI).
- **Automated PR merge sync:** `.github/workflows/sync-nits.yml` runs `stewardkit nits sync-github --include-archive --no-write` automatically whenever a pull request touching `docs/nits/**` merges to `main` (plus manual `workflow_dispatch` with optional `backfill_closed` and `dry_run` inputs).
