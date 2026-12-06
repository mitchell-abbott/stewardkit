# Contributing to StewardKit

Thank you for your interest in contributing to `stewardkit`. This repository dogfoods its own strict workflow rules defined in [`.stewardkit.toml`](.stewardkit.toml) and [`AGENTS.md`](AGENTS.md).

## Prerequisites

- Python `>= 3.11`
- `git`
- [`uv`](https://docs.astral.sh/uv/)

## Development Setup

```bash
git clone https://github.com/mitchell-abbott/stewardkit.git
cd stewardkit
uv sync --dev
```

Optionally install the CLI in editable mode on your `PATH`:

```bash
uv tool install --editable .
```

## Workflow & Quality Rules

1. **Always work on a feature branch** (for example `feat/<topic>` or `fix/<topic>`). Never commit directly to `main`.
2. **Respect owner intent and locked docs:** [`docs/intent.md`](docs/intent.md) is the source of truth for intended behavior and is protected against unapproved edits. Do not alter `docs/intent.md` without explicit maintainer approval.
3. **Maintain 1:1 test-doc parity:** Every unit test under `tests/` must be documented under its matching `### tests/<file>.py` heading in [`docs/tests.md`](docs/tests.md) in the same change.
4. **Keep test figures out of Markdown:** Never place concrete test inputs, expected figures, or assertion outputs in `.md` files—describe behavior in words and keep figures inside unit tests.
5. **Preserve manifest and skill invariants:** Keep `plugin.json`, `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `rules/AGENTS.md` (`< 2,500` bytes, no YAML frontmatter), and all `skills/*/SKILL.md` files valid and compatible across harnesses (strict `name` + `description` frontmatter and the four standard headings: `When to use`, `Procedure`, `Pitfalls`, `Verification`).
6. **Keep user-facing docs current:** Update `README.md`, `docs/how-it-works.md`, and `CHANGELOG.md` whenever CLI flags, config keys, or runtime behaviors change.

## Verification Checklist

Run all checks locally before opening a pull request or running a review sweep:

```bash
# Run unit tests (optionally pass --basetemp <scratch-dir> and remove it afterward)
uv run pytest

# Verify 1:1 parity between tests/ and docs/tests.md (including doc-reader checks)
uv run stewardkit check-tests

# Verify managed harness rule blocks have zero drift
uv run stewardkit sync --check

# Run full environment, manifest, sync, git hygiene, and parity diagnostics
# (install at least one user-level specialist skill, or pass --allow-missing-specialists in headless/CI environments)
uv run stewardkit doctor
```

You can also enable the bundled [`pre-commit`](https://pre-commit.com/) hooks from [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml) to run `sync --check`, `check-tests`, and `doctor` automatically before commits.

## Pull Requests & Sweeps

- Keep pull requests focused on a single feature, fix, or refactor.
- Complete a diff-scoped read-only review sweep (fixing any kept findings by class with regression tests) before merging.
- Never commit `.env`, `.stewardkit.local.toml`, local databases, or private keys.
