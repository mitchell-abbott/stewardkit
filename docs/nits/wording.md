# Wording Nits

Optional prose, comments, and phrasing polish outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Location | Note |
| --- | --- | --- |
| `Open` | `docs/configuration.md:157` | Tighten `"unanchored patterns without / match both basename and repo-relative path"` to `"unanchored patterns without / match the filename (basename) at any depth"` (logged Dec 5, 2026, 1:08 AM CT). |
| `Open` | `docs/tests.md:173` | Optionally mention trailing `/.` and `**/` directory-only guards in the description for `test_blocked_staged_globs_negation_order_and_nested_paths` (logged Dec 5, 2026, 1:13 AM CT). |
| `Open` | `SECURITY.md:22`, `docs/how-it-works.md:127` | Optionally list `require_specialist_skills` in parenthetical locked-team-policy lists (logged Dec 5, 2026, 2:02 AM CT). |
| `Open` | `docs/how-it-works.md:129` | Optionally mention `specialists` alongside repo-scoped checks in the Excluded mode summary (logged Dec 5, 2026, 2:02 AM CT). |
| `Open` | `src/stewardkit/cli.py:821,962` | Optionally mention subagent delegation alongside `doctor` in `--require-specialist-skills` CLI help text (logged Dec 5, 2026, 2:02 AM CT). |
| `Open` | `docs/how-it-works.md:131` | Optionally clarify that `_cmd_config` passes resolved `cfg` whose sync fields are locked to shared `.stewardkit.toml`, whereas broken user/local configs fail earlier in `resolve_config_with_sources` (logged Dec 5, 2026, 2:19 AM CT). |
| `Open` | `rules/AGENTS.md:11`, `src/stewardkit/templates.py:79` | Optionally mention `/grep` alongside `run git commands` (`run git/grep commands`) in compact summaries if budget allows (logged Dec 5, 2026, 3:33 PM CT). |
| `Open` | `src/stewardkit/templates.py:73` | Optionally clarify `` (`local`/UTC) `` as `local -> UTC fallback` (or restore during the upcoming lossless template condensing pass) (logged Dec 5, 2026, 3:33 PM CT). |
| `Open` | `src/stewardkit/templates.py:62` | Minor wording polish around `honor gitignored .stewardkit.local.toml overrides only (never shared rules)` to remove brief ambiguity (`refactor/condense-rules-template`, logged Dec 5, 2026, 4:20 PM CT). |
| `Open` | `docs/configuration.md:131,199` | Colocated `tests.roots` example phrasing still mentions JS/TS specifically while line 472 lists all 9 supported languages (`feat/test-parity-c-family-languages`, logged Dec 5, 2026, 5:39 PM CT). |
| `Open` | `docs/how-it-works.md:210`, `src/stewardkit/test_parity.py:1460` | Dynamic-bullet list omits Catch2 dynamic `TEST_CASE(var)` registrations (`feat/test-parity-niche-systems-languages`, logged Dec 5, 2026, 6:16 PM CT). |
| `Open` | `CHANGELOG.md:11-12` | Consolidate the two `[Unreleased]` bullets mentioning 15 vs. 9 supported languages before cutting the next release (`feat/test-parity-niche-systems-languages`, logged Dec 5, 2026, 6:16 PM CT). |
| `Open` | `src/stewardkit/test_parsers/scala.py`, `src/stewardkit/test_parsers/elixir.py:404` | Trim docstrings/comments mentioning `WordSpec` in `scala.py` and single-line `describe("suite", do: ...)` in `elixir.py:404` (`feat/test-parity-niche-systems-languages`, logged Dec 5, 2026, 6:16 PM CT). |
| `Open` | `docs/how-it-works.md:217` | Tighten `"6-digit sequence areas"` for COBOL to `"6-column numeric sequence areas"` to reflect space-padded numeric sequence areas (`feat/test-parity-enterprise-data-languages`, logged Dec 5, 2026, 9:16 PM CT). |
| `Open` | `docs/how-it-works.md:242` | Broaden pre-existing `doctor` table row phrasing from `"non-UTF-8 parse errors"` to `"parse errors"` (`NB3`, `feat/test-parity-iac-policy-languages`, logged Dec 5, 2026, 9:49 PM CT). |
