"""Deterministic findings ledger management for `stewardkit findings`."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
import os
from pathlib import Path
import re

from stewardkit._time_utils import format_configured_timestamp
from stewardkit.config import (
    ConfigError,
    WorkflowConfig,
    _atomic_write_text,
    _is_symlink_or_junction,
    _validate_rel_path,
    assert_contained_path,
    external_state_base,
    external_state_dir,
    resolve_config_with_sources,
    resolve_path_strict_cycles,
)
from stewardkit.nits import (
    _FENCE_OPEN_RE,
    _WINDOWS_RESERVED_STEMS,
    _assert_contained_maybe_uncreated,
    _detect_current_git_branch,
    _escape_md_table_pipes,
    _format_md_inline_code,
    _format_md_table_row,
    _is_separator_row,
    _mkdir_contained_no_symlinks,
    _sanitize_md_cell_input,
    _split_lf_lines,
    _split_md_table_row,
    _unescape_md_table_pipes,
)
from stewardkit.templates import render_findings_scaffold
from stewardkit.test_parsers import read_regular_utf8_bounded

_MERGE_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_NON_SLUG_RE = re.compile(r"[^A-Za-z0-9_-]++")
_MULTI_DASH_RE = re.compile(r"-{2,}+")
_RESERVED_BRANCH_SLUGS: frozenset[str] = frozenset({"readme", "archive"}) | _WINDOWS_RESERVED_STEMS
_DISALLOWED_RECORD_STATUSES: frozenset[str] = frozenset(
    {"delete", "deleted", "remove", "removed"}
)
_PLACEHOLDER_MARKERS: frozenset[str] = frozenset({"", "-", "--", "\u2014", "\u2013", "none", "none yet"})
_H2_RE = re.compile(r"^##[ \t]++(.+)$")
_H1_RE = re.compile(r"^#[ \t]++")
_ARCHIVE_COL_GROUPS: tuple[tuple[str, ...], ...] = (
    ("branch",),
    ("started",),
    ("completed", "merged"),
    ("merge commit", "commit", "sha"),
    ("summary", "notes"),
)
_ARCHIVE_GROUP_KEYWORDS: tuple[str, ...] = tuple(
    kw for group in _ARCHIVE_COL_GROUPS for kw in group
)


class FindingsError(RuntimeError):
    """Operational error raised during `stewardkit findings` commands."""


@dataclass
class FindingsActionResult:
    """Structured result returned by `record_finding`, `drop_finding`, `complete_branch`, and `archive_findings`."""

    action: str
    mode: str
    state_mode: str
    storage_mode: str
    file: str
    archive_file: str = ""
    branch: str = ""
    finding_id: str = ""
    status: str = ""
    timestamp: str = ""
    created_file: bool = False
    updated_existing: bool = False
    archived_count: int = 0
    deleted: bool = False
    written: bool = False
    dry_run: bool = False
    rendered_markdown: str = ""
    detail: str = ""


@dataclass(frozen=True)
class _Section:
    heading: str
    start_idx: int
    end_idx: int


@dataclass
class _MdTable:
    header_idx: int
    sep_idx: int
    end_idx: int
    header_cells: list[str]
    sep_cells: list[str]
    rows: list[list[str]]


@dataclass(frozen=True)
class _FindingsContext:
    root: Path
    cfg: WorkflowConfig
    mode: str
    state_mode: str
    storage_mode: str
    branch: str
    branch_slug: str
    containment_root: Path
    target_path: Path | None
    findings_dir_abs: Path | None
    file_label: str


def slugify_branch_name(branch: str) -> str:
    """Convert a git branch name into a safe `<branch-slug>` filename stem."""
    cleaned = _sanitize_md_cell_input(branch, "branch", required=True, error_cls=FindingsError)
    slug = _NON_SLUG_RE.sub("-", cleaned.lower())
    slug = _MULTI_DASH_RE.sub("-", slug).strip("-_")
    if not slug or slug in _RESERVED_BRANCH_SLUGS or len(slug) > 120:
        raise FindingsError(
            f"branch name {branch!r} produces invalid or reserved findings slug {slug!r}"
        )
    return slug


def _validate_merge_commit(sha: str) -> str:
    cleaned = _sanitize_md_cell_input(sha, "merge_commit", required=False, error_cls=FindingsError)
    if not cleaned:
        return ""
    if _MERGE_COMMIT_RE.fullmatch(cleaned) is None:
        raise FindingsError(
            f"invalid merge commit SHA {sha!r}: expected 7 to 64 hexadecimal characters"
        )
    return cleaned


def _normalize_id_cell(cell: str) -> str:
    """Unwrap inline backtick fences and unescape GFM pipes to compare finding IDs."""
    text = cell.strip()
    if text.startswith("`"):
        lead = 0
        while lead < len(text) and text[lead] == "`":
            lead += 1
        fence = "`" * lead
        if len(text) >= 2 * lead and text.endswith(fence):
            inner = text[lead:-lead]
            if len(inner) >= 2 and inner.startswith(" ") and inner.endswith(" ") and inner.strip():
                inner = inner[1:-1]
            text = inner.strip()
    return _unescape_md_table_pipes(text)


def _is_placeholder_row(cells: Sequence[str]) -> bool:
    if not cells:
        return True
    first = _normalize_id_cell(cells[0]).lower()
    if first not in {"", "-", "--", "\u2014", "\u2013"}:
        return False
    return all(_normalize_id_cell(c).lower() in _PLACEHOLDER_MARKERS for c in cells)


def _find_sections(lines: Sequence[str]) -> list[_Section]:
    """Locate all level-2 (`##`) Markdown sections outside fenced code blocks."""
    starts: list[tuple[str, int]] = []
    in_fence_prefix = ""
    total = len(lines)

    for idx, raw_line in enumerate(lines):
        stripped_lead = raw_line.lstrip(" ")
        indent = len(raw_line) - len(stripped_lead)

        if in_fence_prefix:
            if (
                indent <= 3
                and stripped_lead.startswith(in_fence_prefix)
                and not stripped_lead.lstrip(in_fence_prefix[0]).strip()
            ):
                in_fence_prefix = ""
            continue

        fm = _FENCE_OPEN_RE.match(raw_line)
        if fm is not None:
            fence_seq = fm.group(1)
            info = fm.group(2)
            if not (fence_seq[0] == "`" and "`" in info):
                in_fence_prefix = fence_seq
                continue

        m2 = _H2_RE.match(raw_line)
        if m2 is not None:
            heading = m2.group(1).strip()
            if heading:
                starts.append((heading, idx))
        elif idx > 0 and _H1_RE.match(raw_line) and starts:
            starts.append(("", idx))

    sections: list[_Section] = []
    for pos, (heading, start_idx) in enumerate(starts):
        if not heading:
            continue
        end_idx = starts[pos + 1][1] if pos + 1 < len(starts) else total
        sections.append(_Section(heading=heading, start_idx=start_idx, end_idx=end_idx))
    return sections


def _find_table_in_range(lines: Sequence[str], start: int, end: int) -> _MdTable | None:
    """Return the first GFM table within `lines[start:end]` outside fenced code blocks."""
    in_fence_prefix = ""
    limit = min(end, len(lines))
    for idx in range(max(0, start), limit - 1):
        raw_line = lines[idx]
        stripped_lead = raw_line.lstrip(" ")
        indent = len(raw_line) - len(stripped_lead)

        if in_fence_prefix:
            if (
                indent <= 3
                and stripped_lead.startswith(in_fence_prefix)
                and not stripped_lead.lstrip(in_fence_prefix[0]).strip()
            ):
                in_fence_prefix = ""
            continue

        fm = _FENCE_OPEN_RE.match(raw_line)
        if fm is not None:
            fence_seq = fm.group(1)
            info = fm.group(2)
            if not (fence_seq[0] == "`" and "`" in info):
                in_fence_prefix = fence_seq
                continue

        hdr = _split_md_table_row(raw_line)
        if hdr is None or len(hdr) < 2:
            continue
        sep = _split_md_table_row(lines[idx + 1])
        if sep is None or len(sep) != len(hdr) or not _is_separator_row(sep):
            continue

        rows: list[list[str]] = []
        row_idx = idx + 2
        while row_idx < limit:
            cells = _split_md_table_row(lines[row_idx])
            if cells is None or len(cells) != len(hdr):
                break
            rows.append(cells)
            row_idx += 1

        return _MdTable(
            header_idx=idx,
            sep_idx=idx + 1,
            end_idx=row_idx,
            header_cells=hdr,
            sep_cells=sep,
            rows=rows,
        )
    return None


def _replace_table_rows(
    lines: Sequence[str],
    table: _MdTable,
    new_rows: Sequence[Sequence[str]],
) -> list[str]:
    rendered = [_format_md_table_row(r) for r in new_rows]
    return [*lines[: table.sep_idx + 1], *rendered, *lines[table.end_idx :]]


def _render_lines(lines: Sequence[str]) -> str:
    trimmed = list(lines)
    while trimmed and not trimmed[-1].strip():
        trimmed.pop()
    return "\n".join(trimmed) + "\n" if trimmed else ""


def _render_per_branch_scaffold(branch_name: str, default_branch: str) -> str:
    branch_cell = _format_md_inline_code(_escape_md_table_pipes(branch_name))
    default_cell = _format_md_inline_code(_escape_md_table_pipes(default_branch))
    return (
        f"# Sweep Log: {branch_cell}\n\n"
        "| Branch | Status | Notes |\n"
        "| --- | --- | --- |\n"
        f"| {branch_cell} | In progress | Target: {default_cell} |\n\n"
        "## Kept Findings\n\n"
        "| ID | Status | Summary |\n"
        "| --- | --- | --- |\n"
        "| \u2014 | \u2014 | None yet |\n\n"
        "## Dropped Findings\n\n"
        "| ID | Status | Reason |\n"
        "| --- | --- | --- |\n"
        "| \u2014 | \u2014 | None yet |\n\n"
        "## Follow-Ups\n\n"
        "- None yet.\n"
    )


def _render_single_file_scaffold(cfg: WorkflowConfig, branch_name: str) -> str:
    base = render_findings_scaffold(cfg)
    if branch_name:
        branch_cell = _format_md_inline_code(_escape_md_table_pipes(branch_name))
        base = base.replace("`<active-branch>`", branch_cell, 1)
    return base


def _resolve_findings_context(
    repo_root: Path,
    *,
    branch: str | None,
    home_dir: Path | None,
    require_branch: bool = False,
) -> _FindingsContext:
    try:
        root = resolve_path_strict_cycles(Path(repo_root).expanduser())
    except (OSError, RuntimeError) as exc:
        raise ConfigError(f"unable to resolve repository directory {repo_root}: {exc}") from exc
    if not root.exists():
        raise ConfigError(f"repository directory does not exist: {repo_root}")
    if not root.is_dir():
        raise ConfigError(f"repository path is not a directory: {root}")

    cfg, _sources = resolve_config_with_sources(root, home_dir=home_dir)
    if cfg.mode == "excluded":
        raise FindingsError("repository is excluded from stewardkit (projectless.exclude_paths)")

    raw_branch = _detect_current_git_branch(root) if branch is None else branch
    effective_branch = _sanitize_md_cell_input(
        raw_branch, "branch", required=False, error_cls=FindingsError
    )

    if cfg.mode == "global":
        state_mode = cfg.projectless.state_mode
        if require_branch and not effective_branch:
            raise FindingsError("unable to determine active branch; pass --branch explicitly")
        if state_mode == "chat":
            return _FindingsContext(
                root=root,
                cfg=cfg,
                mode="global",
                state_mode="chat",
                storage_mode="chat",
                branch=effective_branch,
                branch_slug="",
                containment_root=root,
                target_path=None,
                findings_dir_abs=None,
                file_label="",
            )
        state_base = external_state_base(home_dir=home_dir)
        ext_root = external_state_dir(root, home=home_dir)
        target_path = _assert_contained_maybe_uncreated(
            ext_root / "findings.md",
            ext_root,
            anchor=state_base,
            error_cls=FindingsError,
        )
        if target_path.exists() and target_path.is_dir():
            raise FindingsError(f"external findings path is a directory, not a file: {target_path}")
        return _FindingsContext(
            root=root,
            cfg=cfg,
            mode="global",
            state_mode="external",
            storage_mode="single_file",
            branch=effective_branch,
            branch_slug="",
            containment_root=state_base,
            target_path=target_path,
            findings_dir_abs=None,
            file_label=str(target_path),
        )

    # Project Mode
    if not cfg.docs.findings:
        raise FindingsError("docs.findings is disabled in .stewardkit.toml")

    rel_findings = _validate_rel_path(cfg.docs.findings, "docs.findings")
    abs_findings = assert_contained_path(root / rel_findings, root, allow_symlinks=False)

    is_single_file = rel_findings.lower().endswith(".md") or (
        abs_findings.exists() and abs_findings.is_file()
    )
    if is_single_file:
        if abs_findings.exists() and abs_findings.is_dir():
            raise FindingsError(f"docs.findings path is a directory, not a file: {rel_findings}")
        if require_branch and not effective_branch:
            raise FindingsError("unable to determine active branch; pass --branch explicitly")
        return _FindingsContext(
            root=root,
            cfg=cfg,
            mode="project",
            state_mode="",
            storage_mode="single_file",
            branch=effective_branch,
            branch_slug="",
            containment_root=root,
            target_path=abs_findings,
            findings_dir_abs=None,
            file_label=abs_findings.relative_to(root).as_posix(),
        )

    # Per-branch directory mode
    if abs_findings.exists() and not abs_findings.is_dir():
        raise FindingsError(f"docs.findings directory path is not a directory: {rel_findings}")
    if not effective_branch:
        raise FindingsError(
            "unable to determine active branch for per-branch findings directory; pass --branch explicitly"
        )
    slug = slugify_branch_name(effective_branch)
    target_path = assert_contained_path(abs_findings / f"{slug}.md", root, allow_symlinks=False)
    if target_path.name.lower() == "readme.md":
        raise FindingsError("refusing to target README.md as a branch findings file")
    if target_path.exists() and target_path.is_dir():
        raise FindingsError(f"branch findings target is a directory: {target_path}")
    return _FindingsContext(
        root=root,
        cfg=cfg,
        mode="project",
        state_mode="",
        storage_mode="per_branch_dir",
        branch=effective_branch,
        branch_slug=slug,
        containment_root=root,
        target_path=target_path,
        findings_dir_abs=abs_findings,
        file_label=target_path.relative_to(root).as_posix(),
    )


def _read_existing_or_scaffold(ctx: _FindingsContext) -> tuple[list[str], bool]:
    """Read target findings file with `O_NOFOLLOW`, or return a fresh starter scaffold."""
    assert ctx.target_path is not None
    if _is_symlink_or_junction(ctx.target_path):
        raise ConfigError(
            f"refusing to read or modify symlink or junction: {ctx.target_path}"
        )
    if ctx.target_path.exists():
        try:
            text = read_regular_utf8_bounded(ctx.target_path, nofollow=True)
        except (OSError, UnicodeDecodeError) as exc:
            raise FindingsError(f"unable to read findings file {ctx.file_label}: {exc}") from exc
        return _split_lf_lines(text), False

    if ctx.storage_mode == "per_branch_dir":
        scaffold = _render_per_branch_scaffold(ctx.branch, ctx.cfg.git.default_branch)
    else:
        scaffold = _render_single_file_scaffold(ctx.cfg, ctx.branch)
    return _split_lf_lines(scaffold), True


def _write_contained_file(
    target_path: Path,
    containment_root: Path,
    text: str,
    *,
    error_cls: type[Exception] = ConfigError,
) -> None:
    _mkdir_contained_no_symlinks(
        target_path.parent,
        anchor=containment_root,
        error_cls=error_cls,
    )
    try:
        verified = assert_contained_path(target_path, containment_root, allow_symlinks=False)
    except ConfigError as exc:
        if error_cls is ConfigError:
            raise
        raise error_cls(str(exc)) from exc
    if _is_symlink_or_junction(verified):
        raise error_cls(f"refusing to write symlink or junction: {verified}")
    _atomic_write_text(verified, text)


def _find_section_by_keywords(sections: Sequence[_Section], keywords: Sequence[str]) -> _Section | None:
    for sec in sections:
        lower = sec.heading.lower()
        if any(kw in lower for kw in keywords):
            return sec
    return None


def _col_index(headers: Sequence[str], names: Sequence[str]) -> int | None:
    lowered = [h.strip().lower() for h in headers]
    for exact in names:
        for idx, col in enumerate(lowered):
            if col == exact:
                return idx
    for prefix in names:
        for idx, col in enumerate(lowered):
            if col.startswith(prefix):
                return idx
    return None


def _update_branch_status_table(
    lines: list[str],
    *,
    storage_mode: str,
    branch: str,
    status_text: str,
    notes_text: str | None = None,
    started_text: str | None = None,
) -> tuple[list[str], str]:
    """Update the Current Branch status table in place; returns `(updated_lines, started_value)`."""
    sections = _find_sections(lines)
    table: _MdTable | None = None
    if storage_mode == "per_branch_dir":
        first_end = sections[0].start_idx if sections else len(lines)
        table = _find_table_in_range(lines, 0, first_end)
    if table is None:
        branch_sec = _find_section_by_keywords(sections, ("current branch",))
        if branch_sec is not None:
            table = _find_table_in_range(lines, branch_sec.start_idx + 1, branch_sec.end_idx)
    if table is None:
        return lines, "\u2014"

    branch_col = _col_index(table.header_cells, ("branch",))
    started_col = _col_index(table.header_cells, ("started",))
    status_col = _col_index(table.header_cells, ("status",))
    notes_col = _col_index(table.header_cells, ("notes", "next gate", "summary"))

    started_val = "\u2014"
    width = len(table.header_cells)
    rows = [list(r) for r in table.rows]
    if not rows:
        rows = [["\u2014"] * width]
    row = rows[0]

    if started_col is not None:
        prior_branch = _normalize_id_cell(row[branch_col]) if branch_col is not None else ""
        is_prior_placeholder = (
            not prior_branch
            or prior_branch.lower() in _PLACEHOLDER_MARKERS
            or (prior_branch.startswith("<") and prior_branch.endswith(">"))
        )
        same_branch = (
            branch_col is not None
            and bool(branch)
            and not is_prior_placeholder
            and prior_branch == branch
        )
        raw_started = row[started_col].strip()
        has_real_started = (
            bool(raw_started)
            and raw_started.lower() not in _PLACEHOLDER_MARKERS
            and not (raw_started.startswith("<") and raw_started.endswith(">"))
        )
        if same_branch and has_real_started:
            started_val = raw_started
        elif not branch and has_real_started:
            started_val = raw_started
        elif started_text is not None:
            escaped_started = _escape_md_table_pipes(started_text)
            row[started_col] = escaped_started
            started_val = escaped_started
        else:
            row[started_col] = "\u2014"
            started_val = "\u2014"

    if branch_col is not None and branch:
        row[branch_col] = _format_md_inline_code(_escape_md_table_pipes(branch))
    if status_col is not None:
        row[status_col] = _escape_md_table_pipes(status_text)
    if notes_col is not None and notes_text is not None:
        row[notes_col] = _escape_md_table_pipes(notes_text)

    rows[0] = row
    return _replace_table_rows(lines, table, rows), started_val


def _insert_step_bullet(lines: list[str], section: _Section, bullet_line: str) -> list[str]:
    """Insert a timestamped step bullet inside `section` before its findings table."""
    table = _find_table_in_range(lines, section.start_idx + 1, section.end_idx)
    search_end = table.header_idx if table is not None else section.end_idx

    last_bullet_idx: int | None = None
    for idx in range(section.start_idx + 1, search_end):
        if lines[idx].startswith("- "):
            last_bullet_idx = idx

    if last_bullet_idx is not None:
        insert_at = last_bullet_idx + 1
        return [*lines[:insert_at], bullet_line, *lines[insert_at:]]

    # Insert cleanly right after the `##` heading with surrounding blank lines
    insert_at = section.start_idx + 1
    while insert_at < search_end and not lines[insert_at].strip():
        insert_at += 1
    before = list(lines[: section.start_idx + 1])
    after = list(lines[insert_at:])
    if after and after[0].strip():
        return [*before, "", bullet_line, "", *after]
    return [*before, "", bullet_line, *after]


def _build_finding_row(
    headers: Sequence[str],
    *,
    id_cell: str,
    status_cell: str,
    summary_cell: str,
    triage_cell: str,
    bar_cell: str,
    existing_row: Sequence[str] | None = None,
    triage_provided: bool = False,
    bar_provided: bool = False,
) -> list[str]:
    id_col = _col_index(headers, ("id",))
    triage_col = _col_index(headers, ("triage",))
    bar_col = _col_index(headers, ("bar",))
    status_col = _col_index(headers, ("status",))
    summary_col = _col_index(headers, ("summary", "reason", "notes"))

    row = list(existing_row) if existing_row is not None else ["\u2014"] * len(headers)
    if id_col is not None:
        row[id_col] = id_cell
    if triage_col is not None:
        if existing_row is None or triage_provided:
            row[triage_col] = triage_cell
    if bar_col is not None:
        if existing_row is None or bar_provided:
            row[bar_col] = bar_cell
    if status_col is not None:
        row[status_col] = status_cell
    if summary_col is not None:
        row[summary_col] = summary_cell
    return row


def record_finding(
    repo_root: Path,
    *,
    finding_id: str,
    status: str,
    summary: str,
    triage: str = "",
    bar: str = "",
    branch: str | None = None,
    branch_status: str | None = None,
    step: str | None = None,
    dry_run: bool = False,
    home_dir: Path | None = None,
    now: datetime | None = None,
) -> FindingsActionResult:
    """Record or update a finding row in the configured findings log without ever deleting rows."""
    clean_id = _sanitize_md_cell_input(finding_id, "id", required=True, error_cls=FindingsError)
    clean_status = _sanitize_md_cell_input(status, "status", required=True, error_cls=FindingsError)
    if clean_status.strip("`").strip().lower() in _DISALLOWED_RECORD_STATUSES:
        raise FindingsError(
            "findings rows are never deleted; use `stewardkit findings drop --reason ...` to mark a finding Dropped"
        )
    clean_summary = _sanitize_md_cell_input(summary, "summary", required=True, error_cls=FindingsError)
    clean_triage = _sanitize_md_cell_input(triage, "triage", required=False, error_cls=FindingsError)
    clean_bar = _sanitize_md_cell_input(bar, "bar", required=False, error_cls=FindingsError)
    clean_branch_status = (
        _sanitize_md_cell_input(branch_status, "branch_status", required=False, error_cls=FindingsError)
        if branch_status is not None
        else None
    )
    clean_step = (
        _sanitize_md_cell_input(step, "step", required=False, error_cls=FindingsError)
        if step is not None
        else None
    )

    ctx = _resolve_findings_context(repo_root, branch=branch, home_dir=home_dir)
    timestamp = format_configured_timestamp(ctx.cfg.docs.timezone, ctx.cfg.docs.clock_format, now=now)

    id_cell = _format_md_inline_code(_escape_md_table_pipes(clean_id))
    status_cell = _escape_md_table_pipes(clean_status)
    summary_cell = _escape_md_table_pipes(clean_summary)
    triage_cell = _escape_md_table_pipes(clean_triage or "Keep")
    bar_cell = _escape_md_table_pipes(clean_bar or "\u2014")
    step_bullet = (
        f"- **{clean_step} ({timestamp}):** {clean_summary}"
        if clean_step
        else ""
    )

    if ctx.storage_mode == "chat":
        if clean_triage or clean_bar:
            row_md = _format_md_table_row([id_cell, triage_cell, bar_cell, status_cell, summary_cell])
        else:
            row_md = _format_md_table_row([id_cell, status_cell, summary_cell])
        snippet_lines: list[str] = []
        if clean_branch_status:
            snippet_lines.append(f"Branch status: {clean_branch_status} ({timestamp})")
        if step_bullet:
            snippet_lines.append(step_bullet)
        snippet_lines.append(row_md)
        return FindingsActionResult(
            action="record",
            mode=ctx.mode,
            state_mode=ctx.state_mode,
            storage_mode=ctx.storage_mode,
            file="",
            branch=ctx.branch,
            finding_id=clean_id,
            status=clean_status,
            timestamp=timestamp,
            written=False,
            dry_run=dry_run,
            rendered_markdown="\n".join(snippet_lines),
            detail=f"rendered finding {clean_id} for chat output",
        )

    lines, created_file = _read_existing_or_scaffold(ctx)
    if clean_branch_status:
        lines, _started = _update_branch_status_table(
            lines,
            storage_mode=ctx.storage_mode,
            branch=ctx.branch,
            status_text=clean_branch_status,
            started_text=timestamp,
        )

    sections = _find_sections(lines)
    kept_sec = _find_section_by_keywords(sections, ("kept findings", "active branch"))
    table: _MdTable | None = None
    if kept_sec is not None:
        table = _find_table_in_range(lines, kept_sec.start_idx + 1, kept_sec.end_idx)

    updated_existing = False
    rendered_row = ""

    if table is not None and _col_index(table.header_cells, ("id",)) is not None:
        id_col = _col_index(table.header_cells, ("id",))
        assert id_col is not None
        new_rows: list[list[str]] = []
        for existing in table.rows:
            if _normalize_id_cell(existing[id_col]) == clean_id:
                updated_row = _build_finding_row(
                    table.header_cells,
                    id_cell=id_cell,
                    status_cell=status_cell,
                    summary_cell=summary_cell,
                    triage_cell=triage_cell,
                    bar_cell=bar_cell,
                    existing_row=existing,
                    triage_provided=bool(clean_triage),
                    bar_provided=bool(clean_bar),
                )
                new_rows.append(updated_row)
                rendered_row = _format_md_table_row(updated_row)
                updated_existing = True
            else:
                new_rows.append(existing)
        if not updated_existing:
            new_rows = [r for r in new_rows if not _is_placeholder_row(r)]
            appended = _build_finding_row(
                table.header_cells,
                id_cell=id_cell,
                status_cell=status_cell,
                summary_cell=summary_cell,
                triage_cell=triage_cell,
                bar_cell=bar_cell,
            )
            new_rows.append(appended)
            rendered_row = _format_md_table_row(appended)
        lines = _replace_table_rows(lines, table, new_rows)
    else:
        if clean_triage or clean_bar:
            hdr_line = "| ID | Triage | Bar | Status | Summary |"
            sep_line = "| --- | --- | --- | --- | --- |"
            rendered_row = _format_md_table_row(
                [id_cell, triage_cell, bar_cell, status_cell, summary_cell]
            )
        else:
            hdr_line = "| ID | Status | Summary |"
            sep_line = "| --- | --- | --- |"
            rendered_row = _format_md_table_row([id_cell, status_cell, summary_cell])
        if kept_sec is not None:
            insert_at = kept_sec.end_idx
            while insert_at > kept_sec.start_idx + 1 and not lines[insert_at - 1].strip():
                insert_at -= 1
            table_block = ["", hdr_line, sep_line, rendered_row, ""]
            lines = [*lines[:insert_at], *table_block, *lines[insert_at:]]
        else:
            if lines and lines[-1].strip():
                lines.append("")
            lines.extend(["## Kept Findings", "", hdr_line, sep_line, rendered_row])

    if step_bullet:
        sections_after = _find_sections(lines)
        kept_after = _find_section_by_keywords(sections_after, ("kept findings", "active branch"))
        if kept_after is not None:
            lines = _insert_step_bullet(lines, kept_after, step_bullet)

    updated_text = _render_lines(lines)
    written = False
    if not dry_run:
        assert ctx.target_path is not None
        write_err_cls: type[Exception] = FindingsError if ctx.mode == "global" else ConfigError
        _write_contained_file(
            ctx.target_path,
            ctx.containment_root,
            updated_text,
            error_cls=write_err_cls,
        )
        written = True

    verb = "updated" if updated_existing else "recorded"
    return FindingsActionResult(
        action="record",
        mode=ctx.mode,
        state_mode=ctx.state_mode,
        storage_mode=ctx.storage_mode,
        file=ctx.file_label,
        branch=ctx.branch,
        finding_id=clean_id,
        status=clean_status,
        timestamp=timestamp,
        created_file=created_file,
        updated_existing=updated_existing,
        written=written,
        dry_run=dry_run,
        rendered_markdown=rendered_row,
        detail=f"{verb} finding {clean_id} ({clean_status})",
    )


def drop_finding(
    repo_root: Path,
    *,
    finding_id: str,
    reason: str,
    summary: str = "",
    branch: str | None = None,
    dry_run: bool = False,
    home_dir: Path | None = None,
    now: datetime | None = None,
) -> FindingsActionResult:
    """Mark a finding `Dropped` with a mandatory reason and timestamp (never deletes rows)."""
    clean_id = _sanitize_md_cell_input(finding_id, "id", required=True, error_cls=FindingsError)
    clean_reason = _sanitize_md_cell_input(reason, "reason", required=True, error_cls=FindingsError)
    clean_summary = _sanitize_md_cell_input(summary, "summary", required=False, error_cls=FindingsError)

    ctx = _resolve_findings_context(repo_root, branch=branch, home_dir=home_dir)
    timestamp = format_configured_timestamp(ctx.cfg.docs.timezone, ctx.cfg.docs.clock_format, now=now)

    id_cell = _format_md_inline_code(_escape_md_table_pipes(clean_id))
    dropped_detail = (
        f"{clean_summary} \u2014 Dropped: {clean_reason} ({timestamp})"
        if clean_summary
        else f"{clean_reason} ({timestamp})"
    )
    dropped_detail_cell = _escape_md_table_pipes(dropped_detail)

    if ctx.storage_mode == "chat":
        row_md = _format_md_table_row([id_cell, "Dropped", dropped_detail_cell])
        return FindingsActionResult(
            action="drop",
            mode=ctx.mode,
            state_mode=ctx.state_mode,
            storage_mode=ctx.storage_mode,
            file="",
            branch=ctx.branch,
            finding_id=clean_id,
            status="Dropped",
            timestamp=timestamp,
            written=False,
            dry_run=dry_run,
            rendered_markdown=row_md,
            detail=f"rendered Dropped finding {clean_id} for chat output",
        )

    lines, created_file = _read_existing_or_scaffold(ctx)
    sections = _find_sections(lines)
    kept_sec = _find_section_by_keywords(sections, ("kept findings", "active branch"))
    dropped_sec = _find_section_by_keywords(sections, ("dropped findings",))

    kept_table = (
        _find_table_in_range(lines, kept_sec.start_idx + 1, kept_sec.end_idx)
        if kept_sec is not None
        else None
    )
    dropped_table = (
        _find_table_in_range(lines, dropped_sec.start_idx + 1, dropped_sec.end_idx)
        if dropped_sec is not None
        else None
    )

    updated_existing = False
    rendered_row = ""

    # 1. Update matching row in place if already present in Kept Findings or Dropped Findings
    for candidate_table in (kept_table, dropped_table):
        if candidate_table is None:
            continue
        id_col = _col_index(candidate_table.header_cells, ("id",))
        if id_col is None:
            continue
        match_idx: int | None = None
        for idx, existing in enumerate(candidate_table.rows):
            if _normalize_id_cell(existing[id_col]) == clean_id:
                match_idx = idx
                break
        if match_idx is None:
            continue

        existing = list(candidate_table.rows[match_idx])
        triage_col = _col_index(candidate_table.header_cells, ("triage",))
        status_col = _col_index(candidate_table.header_cells, ("status",))
        text_col = _col_index(candidate_table.header_cells, ("reason", "summary", "notes"))

        if triage_col is not None:
            existing[triage_col] = "Dropped"
        if status_col is not None:
            existing[status_col] = "Dropped"
        if text_col is not None:
            prior = existing[text_col].strip()
            if clean_summary:
                existing[text_col] = dropped_detail_cell
            elif prior and prior.lower() not in _PLACEHOLDER_MARKERS and candidate_table is kept_table:
                suffix = _escape_md_table_pipes(f"Dropped: {clean_reason} ({timestamp})")
                existing[text_col] = f"{prior} \u2014 {suffix}"
            else:
                existing[text_col] = dropped_detail_cell

        new_rows = list(candidate_table.rows)
        new_rows[match_idx] = existing
        rendered_row = _format_md_table_row(existing)
        lines = _replace_table_rows(lines, candidate_table, new_rows)
        updated_existing = True
        break

    # 2. Otherwise append to `## Dropped Findings` (preferred when present) or `## Kept Findings`
    if not updated_existing:
        target_table = dropped_table if dropped_table is not None else kept_table
        if target_table is not None and _col_index(target_table.header_cells, ("id",)) is not None:
            new_rows = [r for r in target_table.rows if not _is_placeholder_row(r)]
            appended = _build_finding_row(
                target_table.header_cells,
                id_cell=id_cell,
                status_cell="Dropped",
                summary_cell=dropped_detail_cell,
                triage_cell="Dropped",
                bar_cell="\u2014",
            )
            new_rows.append(appended)
            rendered_row = _format_md_table_row(appended)
            lines = _replace_table_rows(lines, target_table, new_rows)
        else:
            rendered_row = _format_md_table_row([id_cell, "Dropped", dropped_detail_cell])
            if lines and lines[-1].strip():
                lines.append("")
            lines.extend(
                [
                    "## Dropped Findings",
                    "",
                    "| ID | Status | Reason |",
                    "| --- | --- | --- |",
                    rendered_row,
                ]
            )

    updated_text = _render_lines(lines)
    written = False
    if not dry_run:
        assert ctx.target_path is not None
        write_err_cls: type[Exception] = FindingsError if ctx.mode == "global" else ConfigError
        _write_contained_file(
            ctx.target_path,
            ctx.containment_root,
            updated_text,
            error_cls=write_err_cls,
        )
        written = True

    return FindingsActionResult(
        action="drop",
        mode=ctx.mode,
        state_mode=ctx.state_mode,
        storage_mode=ctx.storage_mode,
        file=ctx.file_label,
        branch=ctx.branch,
        finding_id=clean_id,
        status="Dropped",
        timestamp=timestamp,
        created_file=created_file,
        updated_existing=updated_existing,
        written=written,
        dry_run=dry_run,
        rendered_markdown=rendered_row,
        detail=f"marked finding {clean_id} Dropped",
    )


def complete_branch(
    repo_root: Path,
    *,
    summary: str,
    branch: str | None = None,
    merge_commit: str = "",
    dry_run: bool = False,
    home_dir: Path | None = None,
    now: datetime | None = None,
) -> FindingsActionResult:
    """Record branch completion with timestamp, optional merge commit SHA, and summary."""
    clean_summary = _sanitize_md_cell_input(summary, "summary", required=True, error_cls=FindingsError)
    clean_sha = _validate_merge_commit(merge_commit)

    ctx = _resolve_findings_context(
        repo_root,
        branch=branch,
        home_dir=home_dir,
        require_branch=True,
    )
    timestamp = format_configured_timestamp(ctx.cfg.docs.timezone, ctx.cfg.docs.clock_format, now=now)
    status_label = f"Completed ({timestamp})"
    branch_cell = _format_md_inline_code(_escape_md_table_pipes(ctx.branch))
    sha_cell = _format_md_inline_code(clean_sha) if clean_sha else "\u2014"
    summary_cell = _escape_md_table_pipes(clean_summary)

    if ctx.storage_mode == "chat":
        row_md = _format_md_table_row([branch_cell, "\u2014", timestamp, sha_cell, summary_cell])
        return FindingsActionResult(
            action="complete",
            mode=ctx.mode,
            state_mode=ctx.state_mode,
            storage_mode=ctx.storage_mode,
            file="",
            branch=ctx.branch,
            status=status_label,
            timestamp=timestamp,
            written=False,
            dry_run=dry_run,
            rendered_markdown=row_md,
            detail=f"rendered completion row for {ctx.branch} for chat output",
        )

    lines, created_file = _read_existing_or_scaffold(ctx)

    if ctx.storage_mode == "per_branch_dir":
        notes_text = (
            f"{clean_summary} (merge commit `{clean_sha}`)" if clean_sha else clean_summary
        )
        lines, _started = _update_branch_status_table(
            lines,
            storage_mode="per_branch_dir",
            branch=ctx.branch,
            status_text=status_label,
            notes_text=notes_text,
        )
        rendered_row = _format_md_table_row(
            [branch_cell, _escape_md_table_pipes(status_label), _escape_md_table_pipes(notes_text)]
        )
    else:
        lines, started_val = _update_branch_status_table(
            lines,
            storage_mode="single_file",
            branch=ctx.branch,
            status_text=status_label,
            notes_text=clean_summary,
        )
        sections = _find_sections(lines)
        comp_sec = _find_section_by_keywords(sections, ("completed branches",))
        comp_table = (
            _find_table_in_range(lines, comp_sec.start_idx + 1, comp_sec.end_idx)
            if comp_sec is not None
            else None
        )
        if comp_table is not None:
            comp_row = ["\u2014"] * len(comp_table.header_cells)
            b_col = _col_index(comp_table.header_cells, ("branch",))
            s_col = _col_index(comp_table.header_cells, ("started",))
            c_col = _col_index(comp_table.header_cells, ("completed", "merged"))
            m_col = _col_index(comp_table.header_cells, ("merge commit", "commit", "sha"))
            sum_col = _col_index(comp_table.header_cells, ("summary", "notes"))
            if b_col is not None:
                comp_row[b_col] = branch_cell
            if s_col is not None:
                comp_row[s_col] = started_val
            if c_col is not None:
                comp_row[c_col] = timestamp
            if m_col is not None:
                comp_row[m_col] = sha_cell
            if sum_col is not None:
                comp_row[sum_col] = summary_cell
            existing_rows = [r for r in comp_table.rows if not _is_placeholder_row(r)]
            new_rows = [comp_row, *existing_rows]
            rendered_row = _format_md_table_row(comp_row)
            lines = _replace_table_rows(lines, comp_table, new_rows)
        else:
            comp_row = [branch_cell, started_val, timestamp, sha_cell, summary_cell]
            rendered_row = _format_md_table_row(comp_row)
            if lines and lines[-1].strip():
                lines.append("")
            lines.extend(
                [
                    "## Completed Branches",
                    "",
                    "| Branch | Started | Completed | Merge Commit | Summary |",
                    "| --- | --- | --- | --- | --- |",
                    rendered_row,
                ]
            )

    updated_text = _render_lines(lines)
    written = False
    if not dry_run:
        assert ctx.target_path is not None
        write_err_cls: type[Exception] = FindingsError if ctx.mode == "global" else ConfigError
        _write_contained_file(
            ctx.target_path,
            ctx.containment_root,
            updated_text,
            error_cls=write_err_cls,
        )
        written = True

    return FindingsActionResult(
        action="complete",
        mode=ctx.mode,
        state_mode=ctx.state_mode,
        storage_mode=ctx.storage_mode,
        file=ctx.file_label,
        branch=ctx.branch,
        status=status_label,
        timestamp=timestamp,
        created_file=created_file,
        written=written,
        dry_run=dry_run,
        rendered_markdown=rendered_row,
        detail=f"completed branch {ctx.branch}",
    )


def _index_archive_headers(
    norm_headers: Sequence[str],
) -> tuple[dict[str, int], dict[int, int]]:
    """Index lowercased headers into `(exact_map, group_idx -> first_col_idx)` in `O(C)`."""
    exact_map: dict[str, int] = {}
    prefix_map: dict[str, int] = {}
    remaining_prefixes = list(_ARCHIVE_GROUP_KEYWORDS)
    for idx, col in enumerate(norm_headers):
        exact_map.setdefault(col, idx)
        if remaining_prefixes:
            still_remaining: list[str] = []
            for kw in remaining_prefixes:
                if col.startswith(kw):
                    prefix_map[kw] = idx
                else:
                    still_remaining.append(kw)
            remaining_prefixes = still_remaining

    group_map: dict[int, int] = {}
    for group_idx, group in enumerate(_ARCHIVE_COL_GROUPS):
        matched_idx: int | None = None
        for kw in group:
            if kw in exact_map:
                matched_idx = exact_map[kw]
                break
        if matched_idx is None:
            for kw in group:
                if kw in prefix_map:
                    matched_idx = prefix_map[kw]
                    break
        if matched_idx is not None:
            group_map[group_idx] = matched_idx
    return exact_map, group_map


def _build_archive_col_map(
    src_headers: Sequence[str],
    dst_headers: Sequence[str],
) -> tuple[list[int | None], bool]:
    """Precompute `(dst_idx -> src_idx | None, matched_any)` in `O(C_src + C_dst)`."""
    src_norm = [h.strip().lower() for h in src_headers]
    dst_norm = [h.strip().lower() for h in dst_headers]
    dst_width = len(dst_norm)
    if src_norm == dst_norm:
        return list(range(dst_width)), bool(dst_width)

    src_exact, src_groups = _index_archive_headers(src_norm)
    _dst_exact, dst_groups = _index_archive_headers(dst_norm)

    col_map: list[int | None] = [None] * dst_width
    matched_any = False

    # 1. Exact lowercased header name match (first occurrence in src_headers)
    for dst_idx, d_name in enumerate(dst_norm):
        src_idx = src_exact.get(d_name)
        if src_idx is not None:
            col_map[dst_idx] = src_idx
            matched_any = True

    # 2. Semantic Completed Branches column group match (e.g., `Started (CT)` <-> `Started`)
    for group_idx, dst_idx in dst_groups.items():
        if col_map[dst_idx] is not None:
            continue
        src_idx = src_groups.get(group_idx)
        if src_idx is not None:
            col_map[dst_idx] = src_idx
            matched_any = True

    return col_map, matched_any


def _reconcile_archive_row(
    row: Sequence[str],
    src_headers: Sequence[str],
    dst_headers: Sequence[str],
    *,
    col_map_info: tuple[list[int | None], bool] | None = None,
) -> list[str]:
    """Reconcile a Completed Branches row to match `dst_headers` column count and order."""
    dst_width = len(dst_headers)
    if dst_width == 0:
        return []

    if col_map_info is None or len(col_map_info[0]) != dst_width:
        col_map, matched_any = _build_archive_col_map(src_headers, dst_headers)
    else:
        col_map, matched_any = col_map_info

    if matched_any:
        row_len = len(row)
        reconciled = ["\u2014"] * dst_width
        row_matched = False
        for dst_idx, src_idx in enumerate(col_map):
            if src_idx is not None and src_idx < row_len:
                reconciled[dst_idx] = row[src_idx]
                row_matched = True
        if row_matched:
            return reconciled

    # 3. Positional fallback when headers share no recognizable column names
    if len(row) <= dst_width:
        return [*row, *(["\u2014"] * (dst_width - len(row)))]
    if dst_width == 1:
        return ["; ".join(row)]
    return [*row[: dst_width - 1], "; ".join(row[dst_width - 1 :])]


def archive_findings(
    repo_root: Path,
    *,
    branch: str | None = None,
    delete: bool = False,
    keep_recent: int = 0,
    dry_run: bool = False,
    home_dir: Path | None = None,
    now: datetime | None = None,
) -> FindingsActionResult:
    """Archive completed branch history (single-file) or archive/delete a per-branch findings file."""
    _ = now
    if keep_recent < 0:
        raise FindingsError("--keep-recent must be >= 0")

    ctx = _resolve_findings_context(
        repo_root,
        branch=branch,
        home_dir=home_dir,
        require_branch=False,
    )

    if ctx.storage_mode == "chat":
        return FindingsActionResult(
            action="archive",
            mode=ctx.mode,
            state_mode=ctx.state_mode,
            storage_mode=ctx.storage_mode,
            file="",
            branch=ctx.branch,
            written=False,
            dry_run=dry_run,
            rendered_markdown="",
            detail="Global Mode (chat) stores no findings files on disk",
        )

    assert ctx.target_path is not None

    if ctx.storage_mode == "per_branch_dir":
        assert ctx.findings_dir_abs is not None
        src_path = ctx.target_path
        if src_path.name.lower() == "readme.md":
            raise FindingsError("refusing to archive or delete README.md")
        if _is_symlink_or_junction(src_path):
            raise ConfigError(f"refusing to archive or delete symlink or junction: {src_path}")
        if not src_path.exists():
            raise FindingsError(f"branch findings file not found: {ctx.file_label}")
        try:
            _ = read_regular_utf8_bounded(src_path, nofollow=True)
        except (OSError, UnicodeDecodeError) as exc:
            raise FindingsError(f"unable to read branch findings file {ctx.file_label}: {exc}") from exc

        if delete:
            if not dry_run:
                verified = assert_contained_path(src_path, ctx.containment_root, allow_symlinks=False)
                if _is_symlink_or_junction(verified):
                    raise ConfigError(f"refusing to delete symlink or junction: {verified}")
                verified.unlink()
            return FindingsActionResult(
                action="archive",
                mode=ctx.mode,
                state_mode=ctx.state_mode,
                storage_mode=ctx.storage_mode,
                file=ctx.file_label,
                branch=ctx.branch,
                archived_count=0,
                deleted=True,
                written=not dry_run,
                dry_run=dry_run,
                detail=f"deleted {ctx.file_label}",
            )

        archive_dir = assert_contained_path(
            ctx.findings_dir_abs / "archive",
            ctx.containment_root,
            allow_symlinks=False,
        )
        if archive_dir.exists() and not archive_dir.is_dir():
            raise FindingsError("findings archive path is not a directory")
        dst_path = assert_contained_path(
            archive_dir / f"{ctx.branch_slug}.md",
            ctx.containment_root,
            allow_symlinks=False,
        )
        if _is_symlink_or_junction(dst_path):
            raise ConfigError(f"refusing to overwrite symlink or junction: {dst_path}")
        dst_rel = dst_path.relative_to(ctx.root).as_posix()

        if not dry_run:
            _mkdir_contained_no_symlinks(
                archive_dir,
                anchor=ctx.containment_root,
                error_cls=ConfigError,
            )
            verified_src = assert_contained_path(src_path, ctx.containment_root, allow_symlinks=False)
            verified_dst = assert_contained_path(dst_path, ctx.containment_root, allow_symlinks=False)
            if _is_symlink_or_junction(verified_src) or _is_symlink_or_junction(verified_dst):
                raise ConfigError("refusing to move across symlink or junction")
            os.replace(verified_src, verified_dst)

        return FindingsActionResult(
            action="archive",
            mode=ctx.mode,
            state_mode=ctx.state_mode,
            storage_mode=ctx.storage_mode,
            file=ctx.file_label,
            archive_file=dst_rel,
            branch=ctx.branch,
            archived_count=1,
            deleted=False,
            written=not dry_run,
            dry_run=dry_run,
            detail=f"archived {ctx.file_label} -> {dst_rel}",
        )

    # Single-file mode (Project Mode single-file or Global external mode)
    if delete:
        raise FindingsError(
            "--delete is not allowed in single-file findings mode (single-file history is never deleted)"
        )
    if _is_symlink_or_junction(ctx.target_path):
        raise ConfigError(f"refusing to read or modify symlink or junction: {ctx.target_path}")
    if not ctx.target_path.exists():
        return FindingsActionResult(
            action="archive",
            mode=ctx.mode,
            state_mode=ctx.state_mode,
            storage_mode=ctx.storage_mode,
            file=ctx.file_label,
            archived_count=0,
            written=False,
            dry_run=dry_run,
            detail="findings file does not exist",
        )

    try:
        main_text = read_regular_utf8_bounded(ctx.target_path, nofollow=True)
    except (OSError, UnicodeDecodeError) as exc:
        raise FindingsError(f"unable to read findings file {ctx.file_label}: {exc}") from exc

    lines = _split_lf_lines(main_text)
    sections = _find_sections(lines)
    comp_sec = _find_section_by_keywords(sections, ("completed branches",))
    if comp_sec is None:
        return FindingsActionResult(
            action="archive",
            mode=ctx.mode,
            state_mode=ctx.state_mode,
            storage_mode=ctx.storage_mode,
            file=ctx.file_label,
            archived_count=0,
            written=False,
            dry_run=dry_run,
            detail="no Completed Branches section to archive",
        )
    comp_table = _find_table_in_range(lines, comp_sec.start_idx + 1, comp_sec.end_idx)
    if comp_table is None:
        return FindingsActionResult(
            action="archive",
            mode=ctx.mode,
            state_mode=ctx.state_mode,
            storage_mode=ctx.storage_mode,
            file=ctx.file_label,
            archived_count=0,
            written=False,
            dry_run=dry_run,
            detail="no Completed Branches table to archive",
        )

    real_rows = [r for r in comp_table.rows if not _is_placeholder_row(r)]
    kept_rows = real_rows[:keep_recent]
    to_archive = real_rows[keep_recent:]
    if not to_archive:
        return FindingsActionResult(
            action="archive",
            mode=ctx.mode,
            state_mode=ctx.state_mode,
            storage_mode=ctx.storage_mode,
            file=ctx.file_label,
            archived_count=0,
            written=False,
            dry_run=dry_run,
            detail=f"no Completed Branches rows beyond keep_recent={keep_recent}",
        )

    raw_archive_path = ctx.target_path.parent / "findings-archive.md"
    if ctx.mode == "global":
        archive_path = _assert_contained_maybe_uncreated(
            raw_archive_path,
            ctx.target_path.parent,
            anchor=ctx.containment_root,
            error_cls=FindingsError,
        )
        archive_label = str(archive_path)
    else:
        archive_path = assert_contained_path(raw_archive_path, ctx.containment_root, allow_symlinks=False)
        archive_label = archive_path.relative_to(ctx.root).as_posix()

    if archive_path == ctx.target_path or archive_path.name.lower() == ctx.target_path.name.lower():
        raise FindingsError(
            f"refusing to archive {ctx.file_label} into itself "
            f"(findings file is named {ctx.target_path.name})"
        )

    if _is_symlink_or_junction(archive_path):
        raise ConfigError(f"refusing to read or modify symlink or junction: {archive_path}")

    if archive_path.exists():
        if archive_path.is_dir():
            raise FindingsError(f"findings archive path is a directory, not a file: {archive_label}")
        try:
            existing_archive_text = read_regular_utf8_bounded(archive_path, nofollow=True)
        except (OSError, UnicodeDecodeError) as exc:
            raise FindingsError(f"unable to read archive file {archive_label}: {exc}") from exc
        arch_lines = _split_lf_lines(existing_archive_text)
    else:
        arch_lines = [
            "# Archived Completed Branches",
            "",
            f"Completed branch history archived from `{ctx.file_label}`.",
            "",
            _format_md_table_row(comp_table.header_cells),
            _format_md_table_row(comp_table.sep_cells),
        ]

    arch_table = _find_table_in_range(arch_lines, 0, len(arch_lines))
    if arch_table is not None:
        existing_real = [r for r in arch_table.rows if not _is_placeholder_row(r)]
        existing_rendered = {_format_md_table_row(r) for r in existing_real}
        merged_arch_rows = list(existing_real)
        col_map_info = _build_archive_col_map(
            comp_table.header_cells,
            arch_table.header_cells,
        )
        for row in to_archive:
            reconciled = _reconcile_archive_row(
                row,
                comp_table.header_cells,
                arch_table.header_cells,
                col_map_info=col_map_info,
            )
            rendered = _format_md_table_row(reconciled)
            if rendered not in existing_rendered:
                existing_rendered.add(rendered)
                merged_arch_rows.append(reconciled)
        arch_lines = _replace_table_rows(arch_lines, arch_table, merged_arch_rows)
    else:
        existing_set = {ln.strip() for ln in arch_lines}
        if arch_lines and arch_lines[-1].strip():
            arch_lines.append("")
        arch_lines.append(_format_md_table_row(comp_table.header_cells))
        arch_lines.append(_format_md_table_row(comp_table.sep_cells))
        for row in to_archive:
            rendered = _format_md_table_row(row)
            if rendered not in existing_set:
                existing_set.add(rendered)
                arch_lines.append(rendered)

    updated_main_lines = _replace_table_rows(lines, comp_table, kept_rows)
    updated_archive_text = _render_lines(arch_lines)
    updated_main_text = _render_lines(updated_main_lines)

    written = False
    if not dry_run:
        # Write archive first so a mid-run failure can never lose completed branch history
        write_err_cls = FindingsError if ctx.mode == "global" else ConfigError
        _write_contained_file(
            archive_path,
            ctx.containment_root,
            updated_archive_text,
            error_cls=write_err_cls,
        )
        _write_contained_file(
            ctx.target_path,
            ctx.containment_root,
            updated_main_text,
            error_cls=write_err_cls,
        )
        written = True

    return FindingsActionResult(
        action="archive",
        mode=ctx.mode,
        state_mode=ctx.state_mode,
        storage_mode=ctx.storage_mode,
        file=ctx.file_label,
        archive_file=archive_label,
        archived_count=len(to_archive),
        written=written,
        dry_run=dry_run,
        detail=f"archived {len(to_archive)} completed branch row(s) to {archive_label}",
    )
