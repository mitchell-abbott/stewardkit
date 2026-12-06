# Archived Ergonomics Nits

Resolved and closed nits archived from `docs/nits/ergonomics.md`.

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Closed (by design)` | #57 | `src/stewardkit/config.py` | Global Mode `external_state_dir` hashes the resolved invocation directory rather than the enclosing git repository root when run from a nested uninitialized subdirectory (currently pinned by design in `find_repo_root` so non-initialized subdirs stay at `start_dir`); revisit if monorepo Global Mode users prefer one shared external state directory per git repo (logged Dec 2, 2026, 6:22 PM CT; closed by design per owner approval, Dec 6, 2026, 11:57 AM CT). |
| `Resolved` | #58 | `CONTRIBUTING.md:49` | Optionally note user specialist skills or `--allow-missing-specialists` in the contributor `uv run stewardkit doctor` checklist (logged Dec 5, 2026, 2:02 AM CT; resolved in `chore/sweep-open-nits`, Dec 6, 2026, 10:18 AM CT). |
