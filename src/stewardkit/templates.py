"""Managed-block contract templates and optional starter doc scaffolds."""

from __future__ import annotations

import json
import re

from stewardkit.config import WorkflowConfig
from stewardkit.harnesses import RepoTarget
from stewardkit.markers import upsert_managed_block

_EMPTY_FRONTMATTER_RE = re.compile(r"\A(---\r?\n)(---[ \t]*(?:\r?\n|\Z))")
_FRONTMATTER_RE = re.compile(r"\A(---\r?\n)(.*?)(\r?\n---[ \t]*(?:\r?\n|\Z))", re.DOTALL)
_APPLY_TO_LINE_RE = re.compile(r"^(applyTo\s*:).*?(\r?)$", re.MULTILINE)


def render_copilot_frontmatter(apply_to: str) -> str:
    """Render YAML frontmatter for `.github/instructions/stewardkit.instructions.md`."""
    escaped = json.dumps(apply_to)
    return (
        "---\n"
        f"applyTo: {escaped}\n"
        'description: "Project workflow rules managed by stewardkit '
        '(specialists, branch-and-sweep, intent-first bar, test parity)."\n'
        "---"
    )


def _sync_copilot_frontmatter(existing: str, apply_to: str) -> str:
    """Keep the leading YAML frontmatter `applyTo:` synchronized with `cfg.copilot_apply_to`."""
    escaped = json.dumps(apply_to)
    empty_match = _EMPTY_FRONTMATTER_RE.match(existing)
    if empty_match:
        head, tail = empty_match.groups()
        eol = "\r\n" if "\r\n" in head else "\n"
        return f"{head}applyTo: {escaped}{eol}{tail}{existing[empty_match.end() :]}"

    match = _FRONTMATTER_RE.match(existing)
    if not match:
        eol = "\r\n" if "\r\n" in existing else "\n"
        fm = render_copilot_frontmatter(apply_to).replace("\n", eol)
        if not existing:
            return fm + eol
        if existing.startswith(("\r\n", "\n")):
            return fm + eol + existing
        return fm + eol + eol + existing

    head, body, tail = match.groups()
    if _APPLY_TO_LINE_RE.search(body):
        new_body = _APPLY_TO_LINE_RE.sub(
            lambda m: f"{m.group(1)} {escaped}{m.group(2)}", body, count=1
        )
    else:
        eol = "\r\n" if "\r\n" in head else "\n"
        new_body = f"applyTo: {escaped}{eol}{body}" if body else f"applyTo: {escaped}"
    return head + new_body + tail + existing[match.end() :]


_RULES_BLOCK_TEMPLATE = """\
## Workflow Contract (`stewardkit`)

Read `.stewardkit.toml` (`profile`, `git`, `hygiene`, `bar`, `docs`, `tests`) first; honor gitignored `.stewardkit.local.toml` overrides (never shared rules). Light profile streamlines review/findings/nits ceremony. Keep unmanaged rules in one canonical file (e.g., `AGENTS.md`); point secondary harness files to it.

### Specialists Do the Work
- Per `orchestration_mode`: bind every delegated task/subagent (any domain) to a matching user-installed specialist `SKILL.md`; subagents must read that `SKILL.md` first and cite the loaded skill; never invent generic skill-less subagents when a match exists (lead orchestrates; state rare exceptions), or switch hats per phase with an isolated clean-diff review pass.
- `skills_mode`: global only (never copy into repos). If no installed specialist matches a task's domain, warn the owner (pause for approval when `require_specialist_skills = true`; suggest `recommended_specialist_catalog` if set).

### Branches & Clean Sweep Gate
- Code on a feature branch, never `git.default_branch`; after a clean sweep (ask owner if no sweep skill), deliver per `git.delivery_mode`/`git.merge_strategy`. Never merge a PR before all required CI/status checks pass.
- Reviews cover only the branch diff and interaction surface (callers, readers, UI, data, docs), never whole-repo re-reads.

### Intent First, The Bar & Real Cases
- `docs.intent` is truth (`steward-init` onboards). Gaps are findings; propagate owner decisions (`docs.intent`, `docs.how_it_works`, README) same turn. Timestamps: `docs.timezone` (`local`/UTC) + `docs.clock_format`.
- **Only findings:** bugs; noisy/wrong alerts; safety bypasses; wrong docs; doc-reading tests (`tests.check_doc_readers`); `docs.tests` parity gaps (if `bar.require_tests_doc_parity = true`); avoidable manual steps.
- Non-findings (wording, style, coverage edges, refactors): if `docs.nits_dir` set, log in `<nits_dir>/<category>.md` (sweep-exempt; owner's schedule).
- If `bar.real_cases_only = true`, handle domain edge cases only with a verified real instance (entity, dates, source) cited in `docs.tests` (or test docstring/comment if `bar.require_tests_doc_parity = false`); drop hypotheticals, never safety/intent guards.

### Fix by Class, Fresh Re-Reviewers & Coherence
- Reviewers/repeat checkers are read-only (no shell); never edit while one runs. Pass `git diff --stat` + full `git diff <default_branch>..HEAD` (inline or scratchpad) and needed repo-wide grep/file-list outputs upfront; never ask them to inspect `.git/` or run git commands.
- Enumerate each failure class as failing tests under `tests.roots` (`tests.ignore_globs`); fix the whole class in one round.
- Re-reviews use a fresh same-specialty reviewer with prior report and tests; fix re-review findings in the same round.
- On same-spot conflicts, run a coherence check, pass both test sets, and log under "Same-spot choices" in `docs.how_it_works`.

### Tests, Parity & Findings Hygiene
- When `bar.require_tests_doc_parity = true`, map `docs.tests` 1:1 by category and `### <file>` (`stewardkit check-tests`).
- When `bar.no_test_figures_in_docs = true`, keep test figures only in unit tests, never `.md`; never hand-validate figures.
- `docs.findings` tracks status, findings, follow-ups; `bar.exempt_review_files` never flagged; dropped stay `Dropped` + reason. Zero-code/test rounds never re-trigger sweeps.

### Anti-Loop, Owner Lock & Hygiene
- Follow `hygiene.allow_overnight_loops` (`false` = stop at clean checkpoint). Pause on non-convergence or > `hygiene.max_followups_before_checkin` new follow-ups (`> 0`).
- Owner lock: never narrow rules, edit `bar.protected_files` unapproved, or weaken safety guards.
- If `hygiene.min_free_disk_gb > 0`, check free disk at `hygiene.disk_check_path` (default: repo root) before sweeps/fixes; use scratchpad `--basetemp` and clean temps. Never force-push or stage `git.blocked_staged_globs`."""


def render_rules_block(cfg: WorkflowConfig) -> str:
    """Render the concise, harness-agnostic workflow contract (< 4 KB).

    All configurable settings point generically to `.stewardkit.toml` rather than
    baking concrete configured values into synced rule files.
    """
    _ = cfg
    return _RULES_BLOCK_TEMPLATE


def render_target_content(
    target: RepoTarget,
    existing: str | None,
    cfg: WorkflowConfig,
) -> str:
    """Compute the desired file content for `target` without losing unmanaged content."""
    block = render_rules_block(cfg)
    if target.kind == "copilot_instructions":
        if existing is None:
            base = render_copilot_frontmatter(cfg.copilot_apply_to) + "\n"
            return upsert_managed_block(base, block, path_label=target.rel_path)
        synced = _sync_copilot_frontmatter(existing, cfg.copilot_apply_to)
        return upsert_managed_block(synced, block, path_label=target.rel_path)
    return upsert_managed_block(existing, block, path_label=target.rel_path)


def render_intent_scaffold() -> str:
    """Starter scaffold for the configured intent doc (`[stewardkit.docs].intent`)."""
    return (
        "# Project Intent\n\n"
        "Record owner-confirmed decisions about what this application must do and why.\n"
        "Code and tests must align with this document; gaps are review findings.\n\n"
        "## 1 Core Goals\n\n"
        "- `1.1`: Describe the primary goal and non-negotiable behavior.\n\n"
        "## 2 Safety & Boundaries\n\n"
        "- `2.1`: Document hard safety guards that must never be weakened without owner approval.\n"
    )


def render_how_it_works_scaffold() -> str:
    """Starter scaffold for the configured architecture/decisions doc (`[stewardkit.docs].how_it_works`)."""
    return (
        "# How It Works\n\n"
        "Record architecture, runtime behavior, and consolidated design decisions here.\n"
        "Keep one current entry per decision aligned with `[stewardkit.docs].intent` in `.stewardkit.toml`.\n\n"
        "## Architecture\n\n"
        "- Describe the core components and data flow.\n\n"
        "## Same-spot choices\n\n"
        "- Record settled multi-fix resolutions here when two fixes touch the same code path.\n"
    )


def render_tests_scaffold(cfg: WorkflowConfig | None = None) -> str:
    """Starter scaffold for the configured tests doc (`[stewardkit.docs].tests`)."""
    _ = cfg
    return (
        "# Tests\n\n"
        "Every test under `[stewardkit.tests].roots` (configured in `.stewardkit.toml`), "
        "with the application behavior it protects, grouped by category and `### <relative/path>` heading.\n"
        "Update this file in the same change whenever a test is added, renamed, or removed.\n"
        "When `[stewardkit.bar].no_test_figures_in_docs` is `true`, keep concrete test figures inside unit tests—never in Markdown.\n\n"
        "## 1 Core Behavior\n\n"
        "<!-- Add `### <test_root>/test_example.py` sections and `- test_name: Behavior protected.` bullets here. -->\n"
    )


def render_findings_scaffold(cfg: WorkflowConfig | None = None) -> str:
    """Starter scaffold for the configured findings doc (`[stewardkit.docs].findings`)."""
    _ = cfg
    return (
        "# Findings & Sweep Log\n\n"
        "Tracks the active branch's review rounds, kept findings, and follow-ups.\n"
        "Exempt from reviewer findings per `[stewardkit.bar].exempt_review_files` in `.stewardkit.toml`. "
        "Never delete dropped findings—mark them `Dropped` with the reason.\n"
        "Format timestamps per `[stewardkit.docs].timezone` and `[stewardkit.docs].clock_format`.\n\n"
        "## Current Branch\n\n"
        "| Branch | Status | Notes |\n"
        "| --- | --- | --- |\n"
        "| `<active-branch>` | Clean | Initialized with `stewardkit` (default branch in `[stewardkit.git].default_branch`) |\n\n"
        "## Kept Findings\n\n"
        "| ID | Status | Summary |\n"
        "| --- | --- | --- |\n"
        "| — | — | None yet |\n"
    )


def scaffold_nits_readme(cfg: WorkflowConfig | None = None) -> str:
    """Starter README scaffold for `[stewardkit.docs].nits_dir`/README.md."""
    _ = cfg
    return (
        "# Categorized Nits\n\n"
        "Items outside **The Bar** are **not** findings and are never fixed or built for by default.\n"
        "This folder (`[stewardkit.docs].nits_dir` in `.stewardkit.toml`) is exempt from review sweeps "
        "via `[stewardkit.bar].exempt_review_files`, never blocks merges, and is cleaned up strictly on the owner's schedule.\n\n"
        "## Categories\n\n"
        "Keep one Markdown file per category in this folder (never one giant `nits.md`), for example:\n\n"
        "- `style.md` — formatting, naming, and stylistic nits\n"
        "- `wording.md` — prose, comments, and phrasing polish\n"
        "- `coverage.md` — non-bug edge-case test ideas\n"
        "- `refactor.md` — optional structural cleanups\n"
        "- `dx.md` — developer ergonomics and local workflow conveniences\n\n"
        "## Entry Format\n\n"
        "| Status | Location | Note |\n"
        "| --- | --- | --- |\n"
        "| `Open` | `path/to/file` | Concise description (respect `[stewardkit.bar].no_test_figures_in_docs`) |\n\n"
        "Allowed statuses: `Open`, `Done`, `Wontfix`.\n"
    )
