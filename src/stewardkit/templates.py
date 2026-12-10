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

Read `.stewardkit.toml` (`profile`, keys below); honor gitignored `.stewardkit.local.toml` for local overrides only (never shared rules). Light profile trims review/findings/nits. Keep unmanaged rules in one canonical file (e.g., `AGENTS.md`); point secondary harness files to it.

- **Specialists (`orchestration_mode`; `skills_mode` global, never copy to repos):** Lead orchestrates (state rare exceptions). Bind every delegated task/subagent (any domain) to a matched installed specialist `SKILL.md` (read first, cite it); never invent skill-less subagents when matched; without subagents, switch hats per phase + isolated clean-diff review. Unmatched domain: warn owner (pause for approval if `require_specialist_skills = true`; suggest `recommended_specialist_catalog` if set).
- **Branches & sweep:** Feature branch only (never `git.default_branch`). Reviews inspect branch diff + interaction surface (callers, readers, UI, data, docs) only, never whole-repo re-reads. After clean sweep (ask owner if no sweep skill), deliver per `git.delivery_mode`/`git.merge_strategy`; never merge PRs before required CI/status checks pass.
- **Intent & Bar:** `docs.intent` is truth (`steward-init` onboards); gaps = findings; propagate owner decisions there, `docs.how_it_works`, and README same turn. Timestamps: `docs.timezone` (local->UTC fallback) + `docs.clock_format`. **Only findings:** bugs; noisy/wrong alerts; safety bypasses; wrong docs; doc-reading tests (`tests.check_doc_readers`); `docs.tests` parity gaps (if `bar.require_tests_doc_parity`: 1:1 by category + `### <file>`, `stewardkit check-tests`); avoidable manual steps. Non-findings (wording, style, coverage edges, refactors): if `docs.nits_dir` set, log in `<nits_dir>/<category>.md` (sweep-exempt; owner schedule). If `bar.real_cases_only`, domain edge cases need a verified real instance (entity, dates, source) in `docs.tests` (or test docstring/comment if parity off); drop hypotheticals, never safety/intent guards.
- **Reviews, fixes & coherence:** Reviewers/repeat checkers are read-only (no shell); never edit while running. Pass `git diff --stat` + full `git diff <default_branch>..HEAD` (inline/scratchpad) + needed repo-wide grep/file-list outputs upfront; never ask them to inspect `.git/` or run git/grep commands. Pin each failure class as failing tests in `tests.roots` (`tests.ignore_globs`) and fix the whole class in one round. Re-reviews: fresh same-specialty reviewer with prior report + tests; fix findings same round. Same-spot conflicts: coherence check, pass both test sets, log under "Same-spot choices" in `docs.how_it_works`.
- **Tests, findings & hygiene:** If `bar.no_test_figures_in_docs`, keep test figures in unit tests only (never `.md`; never hand-validate). `docs.findings` tracks status/findings/follow-ups; `bar.exempt_review_files` never flagged; dropped stay `Dropped` + reason; zero-code/test rounds never re-trigger sweeps. Honor `hygiene.allow_overnight_loops` (`false` = stop at clean checkpoint); pause on non-convergence or >`hygiene.max_followups_before_checkin` new follow-ups (>0). Owner lock: never narrow rules, edit `bar.protected_files` unapproved, or weaken safety guards. If `hygiene.min_free_disk_gb` >0, check free disk at `hygiene.disk_check_path` (default: repo root) before sweeps/fixes; use scratchpad `--basetemp`, clean temps. Never force-push or stage `git.blocked_staged_globs`."""


def render_rules_block(cfg: WorkflowConfig) -> str:
    """Render the concise, harness-agnostic workflow contract (< 3.5 KB).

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


def render_findings_dir_readme(cfg: WorkflowConfig | None = None) -> str:
    """Starter README scaffold for a per-branch findings directory (`[stewardkit.docs].findings`)."""
    _ = cfg
    return (
        "# Per-Branch Findings & Sweep Logs\n\n"
        "To avoid merge conflicts across concurrent feature branches, keep one Markdown file per active branch "
        "in this directory (`[stewardkit.docs].findings` in `.stewardkit.toml`) named `<branch-slug>.md` "
        "(for example, `feat-billing-retries.md`).\n\n"
        "- Exempt from reviewer findings per `[stewardkit.bar].exempt_review_files` in `.stewardkit.toml`.\n"
        "- Record each review round, kept findings, `Dropped` findings with reasons (never delete dropped items), "
        "and follow-ups in the active branch file.\n"
        "- Format timestamps per `[stewardkit.docs].timezone` and `[stewardkit.docs].clock_format`.\n"
        "- Delete or archive the branch file once the branch merges onto `[stewardkit.git].default_branch`.\n\n"
        "## Per-Branch Template\n\n"
        "Copy into `<branch-slug>.md` when starting a sweep:\n\n"
        "```markdown\n"
        "# Sweep Log: `<branch-name>`\n\n"
        "| Branch | Status | Notes |\n"
        "| --- | --- | --- |\n"
        "| `<branch-name>` | In progress | Target: `[stewardkit.git].default_branch` |\n\n"
        "## Kept Findings\n\n"
        "| ID | Status | Summary |\n"
        "| --- | --- | --- |\n"
        "| — | — | None yet |\n\n"
        "## Dropped Findings\n\n"
        "| ID | Status | Reason |\n"
        "| --- | --- | --- |\n"
        "| — | — | None yet |\n\n"
        "## Follow-Ups\n\n"
        "- None yet.\n"
        "```\n"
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
        "| Status | Issue | Location | Note |\n"
        "| --- | --- | --- | --- |\n"
        "| `Open` | | `path/to/file` | Concise description (respect `[stewardkit.bar].no_test_figures_in_docs`) |\n\n"
        "The `Issue` column is optional (3-column `| Status | Location | Note |` tables are also supported and "
        "automatically upgraded when GitHub issue links are written back).\n\n"
        "Allowed statuses: `Open`, `Resolved` / `Done`, `Closed (by design)` / `Wontfix`.\n\n"
        "## Maintenance\n\n"
        "- **Archive resolved/closed nits:** Run `stewardkit nits archive` to move resolved and closed rows into "
        "`archive/<category>.md` while keeping active files compact.\n"
        "- **One-way GitHub Issues sync:** Run `stewardkit nits sync-github` to mirror open nits to GitHub Issues "
        "(labeled `nit` and `nit:<category>`), link `#NN` back into the `Issue` column, and close issues when rows "
        "are marked resolved or closed.\n"
    )
