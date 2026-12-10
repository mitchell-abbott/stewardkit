# Refactor Nits

Optional internal structural cleanups outside **The Bar** (sweep-exempt; addressed strictly on the owner's schedule).

| Status | Issue | Location | Note |
| --- | --- | --- | --- |
| `Open` | #59 | `src/stewardkit/config.py` | Split `config.py` into smaller internal submodules (`_paths.py`, `_schema.py`, `_loaders.py`, `_serialize.py`) while preserving public re-exports—pure internal readability and maintainability refactor deferred for a future cleanup pass to avoid unnecessary import churn (logged Dec 2, 2026, 6:22 PM CT). |
| `Open` | | `src/stewardkit/config.py:3073-3078` | Remove dead UTF-8 BOM check (`pos = 1 if text.startswith("\ufeff")`) in `replace_toml_harnesses_with_all` since `tomllib.loads` rejects leading BOM earlier (`feat/expanded-harness-support`, logged Dec 9, 2026, 6:03 PM CT). |
| `Open` | | `src/stewardkit/installer.py:1300-1312` | Export `backfill_harnesses_config` in `installer.__all__` (`feat/expanded-harness-support`, logged Dec 9, 2026, 6:03 PM CT). |
| `Open` | | `src/stewardkit/installer.py:823,900,919-931` | Optionally return the loaded `WorkflowConfig` from `_plan_harnesses_backfill` to avoid parsing `.stewardkit.toml` twice in `sync_repo`, and optionally pre-read existing target UTF-8 bytes before committing backfilled `.stewardkit.toml` (`feat/expanded-harness-support`, logged Dec 9, 2026, 6:03 PM CT). |
