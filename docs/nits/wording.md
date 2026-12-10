# Wording Nits

Optional prose, comments, and phrasing polish outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` | #93 | `docs/configuration.md:357` | Section 5 (`docs.nits_dir`) could cross-link Section 6.8 (`stewardkit nits archive`/`sync-github` and optional `Issue` column) (`NB1`, `feat/nits-archive-and-github-sync`, logged Dec 6, 2026, 3:35 PM CT). |
| `Open` | #94 | `docs/how-it-works.md:146` | `assert_contained_path` caller summary list could also name `nits` alongside `load_config`–`doctor` (already documented at line 187 and `SECURITY.md:20`) (`NB2`, `feat/nits-archive-and-github-sync`, logged Dec 6, 2026, 3:35 PM CT). |
| `Open` | | `docs/configuration.md:386` | Add `$HERMES_HOME` alongside `XDG/%APPDATA%` in the `stewardkit install-global --home` table row (`feat/hermes-harness-support`, logged Dec 9, 2026, 11:37 AM CT). |
| `Open` | | `src/stewardkit/harnesses.py:406`, `src/stewardkit/installer.py:658` | Align internal docstrings on `detect_installed_harnesses` and `install_global` from "root config directory" to "on-disk installation markers" to match `gemini` marker-file detection (`feat/expanded-harness-support`, logged Dec 9, 2026, 5:39 PM CT). |
| `Open` | | `src/stewardkit/installer.py:839-840`, `src/stewardkit/cli.py:658-662` | Minor backfill status/warning phrasing polish (`"already set to"` on omitted `harnesses` key and `"previous default list"` on explicit full list) (`feat/expanded-harness-support`, logged Dec 9, 2026, 6:03 PM CT). |
| `Open` | | `docs/configuration.md:377,381,441`, `skills/steward-sweep/SKILL.md:43` | Minor wording polish: note `--scaffold-docs` (`standard`/`strict`) on per-branch findings bullet, list `merge`/`-merge`/`!merge`/`merge=...` in `docs/configuration.md` alongside `docs/how-it-works.md`, and mirror `docs.findings = ""` in `steward-sweep` Step 3 bullet 2 (`feat/team-doc-conflict-mitigations`, logged Dec 9, 2026, 6:58 PM CT). |
| `Open` | | `README.md:100-102,136,186`, `docs/how-it-works.md:43`, `skills/steward-sweep/SKILL.md:77` | Minor wording polish: optionally note `bar.exempt_review_files` exclusion on baseline subsystem file lists, mirror Baseline Sweep in `docs/how-it-works.md:43` `steward-sweep` summary bullet, broaden `README.md` AI Prompts heading/intro (preserving TOC anchor), and qualify `README.md:186` summary on non-`light`/enabled `docs.findings`/`docs.nits_dir` (`feat/baseline-sweeps`, logged Dec 9, 2026, 7:17 PM CT). |
