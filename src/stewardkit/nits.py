"""Pure-stdlib categorized nits logging, archiving, and one-way GitHub Issues synchronization."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess
from typing import Any

from stewardkit._git_utils import _decode_utf8, _run_git
from stewardkit._time_utils import format_configured_timestamp
from stewardkit.config import (
    ConfigError,
    _atomic_write_text,
    _is_anchored_path,
    _is_symlink_or_junction,
    _validate_rel_path,
    assert_contained_path,
    external_state_base,
    external_state_dir,
    load_config,
    resolve_config_with_sources,
    resolve_path_strict_cycles,
)
from stewardkit.test_parsers import read_regular_utf8_bounded

NIT_MARKER_RE = re.compile(r"<!--\s*stewardkit-nit:\s*([0-9a-fA-F]{16})\s*-->")
_GH_ISSUE_LIST_LIMIT = 1000
_GITHUB_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$")
_GITHUB_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_GITHUB_HTTPS_RE = re.compile(
    r"^https?://(?:[^/@]+@)?github\.com/([^/\s]+/[^/\s]+?)(?:\.git)?/?$",
    re.IGNORECASE,
)
_GITHUB_SSH_RE = re.compile(
    r"^(?:ssh://)?git@github\.com(?::\d+)?[:/]([^/\s]+/[^/\s]+?)(?:\.git)?/?$",
    re.IGNORECASE,
)
_ISSUE_URL_RE = re.compile(
    r"(?:^|[\s`\[(])https?://[^\s`\[\]()]+/issues/(\d+)(?:[/?#][^\s`\[\]()]*+)?"
)
_ISSUE_HASH_RE = re.compile(r"(?:^|[\s`\[(])#(\d+)")
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_SEP_CELL_RE = re.compile(r"^:?-+:?$")
_STATUS_DELIMS = frozenset(" (:;,-/\u2014\u2013")
_LIFECYCLE_VERB_RE = re.compile(
    r"^(?:resolved|closed|done|fixed|completed|wontfix|won't\s+fix|dropped|verified)(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)
_CATEGORY_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,48}$")
_WINDOWS_RESERVED_STEMS: frozenset[str] = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)
_RESERVED_NIT_CATEGORIES: frozenset[str] = (
    frozenset({"readme", "archive", "nits"}) | _WINDOWS_RESERVED_STEMS
)
_UNESCAPED_PIPE_RE = re.compile(r"(?<!\\)(\\*+)(\|)")
_CELL_LINE_BREAK_RE = re.compile(r"[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]++")
_DISALLOWED_MD_CTRL_RE = re.compile(
    r"[\x01-\x08\x0e-\x1b\x1f\x7f-\x84\x86-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]++"
)
_BACKTICK_RUN_RE = re.compile(r"`++")

CommandRunner = Callable[[Sequence[str], Path], subprocess.CompletedProcess[str]]


class NitsError(RuntimeError):
    """Operational error raised during `stewardkit nits` commands (e.g., git/gh failures)."""


@dataclass
class NitRow:
    """Single row parsed from a categorized nits Markdown table."""

    status: str
    location: str
    note: str
    issue: str = ""
    issue_number: int | None = None
    status_bucket: str = "unknown"
    fingerprint: str = ""
    raw_cells: list[str] = field(default_factory=list)


@dataclass
class NitsFile:
    """Parsed representation of a single `<nits_dir>/<category>.md` (or archive) file."""

    path: Path
    rel_posix: str
    category: str
    has_table: bool
    prefix_lines: list[str]
    suffix_lines: list[str]
    header_cells: list[str]
    separator_cells: list[str]
    status_col: int
    issue_col: int | None
    location_col: int
    note_col: int
    rows: list[NitRow] = field(default_factory=list)


@dataclass
class AddNitResult:
    """Structured result returned by `add_nit`."""

    category: str
    file: str
    status: str
    issue: str
    location: str
    note: str
    timestamp: str
    rendered_row: str
    created_file: bool
    written: bool
    dry_run: bool
    mode: str
    state_mode: str


@dataclass
class ArchiveResult:
    """Structured result returned by `archive_nits`."""

    nits_dir: str
    dry_run: bool
    archived_count: int = 0
    deduplicated_count: int = 0
    open_remaining: int = 0
    files_updated: list[str] = field(default_factory=list)
    archive_files_updated: list[str] = field(default_factory=list)
    by_category: dict[str, int] = field(default_factory=dict)


@dataclass
class SyncGithubResult:
    """Structured result returned by `sync_nits_github`."""

    github_repo: str
    nits_dir: str
    dry_run: bool
    no_write: bool
    labels_ensured: list[str] = field(default_factory=list)
    created: list[str] = field(default_factory=list)
    linked: list[str] = field(default_factory=list)
    closed: list[str] = field(default_factory=list)
    unchanged: int = 0
    skipped_unlinked_closed: int = 0
    state_mismatches: list[str] = field(default_factory=list)
    files_updated: list[str] = field(default_factory=list)


def classify_nit_status(raw_status: str) -> str:
    """Normalize a nit status cell into `'open'`, `'resolved'`, `'closed'`, or `'unknown'`."""
    cleaned = raw_status.strip().strip("`").strip().replace("\u2019", "'").lower()
    if cleaned == "open":
        return "open"
    for prefix in ("done", "resolved", "fixed", "completed"):
        if cleaned == prefix or (
            cleaned.startswith(prefix) and cleaned[len(prefix)] in _STATUS_DELIMS
        ):
            return "resolved"
    for prefix in ("wontfix", "won't fix", "closed", "dropped"):
        if cleaned == prefix or (
            cleaned.startswith(prefix) and cleaned[len(prefix)] in _STATUS_DELIMS
        ):
            return "closed"
    return "unknown"


def extract_issue_number(cell: str) -> int | None:
    """Extract a GitHub issue number from `.../issues/123`, `[#123](...)`, or `#123`.

    Checks explicit `/issues/<num>` URLs before `#<num>` references so notices
    containing unrelated `#123` mentions cannot shadow a created issue URL.
    """
    text = cell.strip()
    if not text:
        return None
    for regex in (_ISSUE_URL_RE, _ISSUE_HASH_RE):
        m = regex.search(text)
        if m is not None:
            num = int(m.group(1))
            if num > 0:
                return num
    return None


def _find_matching_open_paren(text: str, close_idx: int) -> int | None:
    depth = 0
    for pos in range(close_idx, -1, -1):
        ch = text[pos]
        if ch == ")":
            depth += 1
        elif ch == "(":
            depth -= 1
            if depth == 0:
                return pos
    return None


def _strip_trailing_lifecycle_clauses(note: str) -> str:
    """Strip balanced trailing lifecycle parentheticals and inline `; <lifecycle>...` clauses."""
    cur = note.strip()
    while True:
        base = cur[:-1].rstrip() if cur.endswith(".") else cur
        if not base.endswith(")"):
            break
        open_idx = _find_matching_open_paren(base, len(base) - 1)
        if open_idx is None:
            break
        inner = base[open_idx + 1 : -1]
        norm_inner = inner.strip().replace("\u2019", "'")
        if _LIFECYCLE_VERB_RE.match(norm_inner):
            cur = base[:open_idx].rstrip()
            continue

        depth = 0
        split_pos: int | None = None
        for pos, ch in enumerate(inner):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            elif ch == ";" and depth == 0:
                rhs = inner[pos + 1 :].strip().replace("\u2019", "'")
                if _LIFECYCLE_VERB_RE.match(rhs):
                    split_pos = pos
                    break
        if split_pos is not None:
            kept_inner = inner[:split_pos].rstrip()
            cur = f"{base[:open_idx]}({kept_inner})" if kept_inner else base[:open_idx].rstrip()
            continue
        break
    return cur


def compute_nit_fingerprint(category: str, location: str, note: str) -> str:
    """Compute a stable 16-hex-char SHA-256 fingerprint across status/lifecycle transitions."""
    norm_cat = category.strip().lower()
    norm_loc = " ".join(location.strip().strip("`").strip().lower().split())

    cleaned_note = _strip_trailing_lifecycle_clauses(note).rstrip(".").strip()
    norm_note = " ".join(cleaned_note.lower().split())

    payload = f"{norm_cat}\n{norm_loc}\n{norm_note}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def format_nit_marker(fingerprint: str) -> str:
    """Format the hidden HTML comment marker embedded in synced GitHub Issue bodies."""
    return f"<!-- stewardkit-nit: {fingerprint} -->"


def _is_escaped_at(text: str, idx: int) -> bool:
    backslashes = 0
    pos = idx - 1
    while pos >= 0 and text[pos] == "\\":
        backslashes += 1
        pos -= 1
    return (backslashes % 2) == 1


def _split_md_table_row(line: str) -> list[str] | None:
    """Split a Markdown table row on unescaped `|` only, preserving `\\|` inside cells."""
    stripped = line.strip()
    if len(stripped) < 2 or not stripped.startswith("|") or not stripped.endswith("|"):
        return None
    if _is_escaped_at(stripped, len(stripped) - 1):
        return None

    inner = stripped[1:-1]
    cells: list[str] = []
    cur: list[str] = []
    for idx, ch in enumerate(inner):
        if ch == "|" and not _is_escaped_at(inner, idx):
            cells.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    cells.append("".join(cur).strip())
    return cells


def _is_separator_row(cells: Sequence[str]) -> bool:
    return bool(cells) and all(bool(_SEP_CELL_RE.match(c.strip())) for c in cells)


def _format_md_table_row(cells: Sequence[str]) -> str:
    return "| " + " | ".join(cells) + " |"


def _split_lf_lines(text: str) -> list[str]:
    """Split text strictly on LF/CRLF/CR line endings (never C0/Unicode separators)."""
    if not text:
        return []
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if normalized.endswith("\n"):
        normalized = normalized[:-1]
    return normalized.split("\n")


def parse_nits_text(text: str, *, path: Path, rel_posix: str, category: str) -> NitsFile:
    """Parse a categorized nits Markdown document (3-column or 4-column table in any column order)."""
    lines = _split_lf_lines(text)
    total = len(lines)

    table_start: int | None = None
    header_cells: list[str] = []
    sep_cells: list[str] = []
    col_map: dict[str, int] = {}
    in_fence_prefix = ""

    for idx in range(total - 1):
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
        if hdr is None or len(hdr) not in {3, 4}:
            continue
        sep = _split_md_table_row(lines[idx + 1])
        if sep is None or len(sep) != len(hdr) or not _is_separator_row(sep):
            continue
        lower_cols = [c.strip().lower() for c in hdr]
        if len(set(lower_cols)) != len(lower_cols):
            continue
        col_set = set(lower_cols)
        if col_set not in ({"status", "location", "note"}, {"status", "issue", "location", "note"}):
            continue
        table_start = idx
        header_cells = hdr
        sep_cells = sep
        col_map = {name: i for i, name in enumerate(lower_cols)}
        break

    if table_start is None:
        return NitsFile(
            path=path,
            rel_posix=rel_posix,
            category=category,
            has_table=False,
            prefix_lines=lines,
            suffix_lines=[],
            header_cells=[],
            separator_cells=[],
            status_col=0,
            issue_col=None,
            location_col=1,
            note_col=2,
            rows=[],
        )

    status_col = col_map["status"]
    issue_col = col_map.get("issue")
    location_col = col_map["location"]
    note_col = col_map["note"]
    expected_width = len(header_cells)

    rows: list[NitRow] = []
    row_idx = table_start + 2
    while row_idx < total:
        cells = _split_md_table_row(lines[row_idx])
        if cells is None or len(cells) != expected_width:
            break
        status = cells[status_col]
        issue = cells[issue_col] if issue_col is not None else ""
        location = cells[location_col]
        note = cells[note_col]
        rows.append(
            NitRow(
                status=status,
                location=location,
                note=note,
                issue=issue,
                issue_number=extract_issue_number(issue),
                status_bucket=classify_nit_status(status),
                fingerprint=compute_nit_fingerprint(category, location, note),
                raw_cells=list(cells),
            )
        )
        row_idx += 1

    return NitsFile(
        path=path,
        rel_posix=rel_posix,
        category=category,
        has_table=True,
        prefix_lines=lines[:table_start],
        suffix_lines=lines[row_idx:],
        header_cells=header_cells,
        separator_cells=sep_cells,
        status_col=status_col,
        issue_col=issue_col,
        location_col=location_col,
        note_col=note_col,
        rows=rows,
    )


def parse_nits_file(path: Path, *, repo_root: Path) -> NitsFile:
    """Read and parse a contained nits Markdown file."""
    rel_posix = path.relative_to(repo_root).as_posix()
    text = read_regular_utf8_bounded(path, nofollow=True)
    return parse_nits_text(text, path=path, rel_posix=rel_posix, category=path.stem)


def render_nits_file(nits_file: NitsFile, *, force_issue_col: bool = False) -> str:
    """Render `nits_file` back to Markdown, upgrading to 4 columns if issue links are present."""
    if not nits_file.has_table:
        body = "\n".join(nits_file.prefix_lines)
        return body + ("\n" if body or nits_file.prefix_lines else "")

    needs_issue_col = (
        force_issue_col
        or nits_file.issue_col is not None
        or any(bool(r.issue.strip()) for r in nits_file.rows)
    )

    out_lines: list[str] = list(nits_file.prefix_lines)
    if nits_file.issue_col is None and needs_issue_col:
        # Upgrade 3-column table cleanly to canonical `| Status | Issue | Location | Note |`
        out_lines.append("| Status | Issue | Location | Note |")
        out_lines.append("| --- | --- | --- | --- |")
        for r in nits_file.rows:
            out_lines.append(_format_md_table_row([r.status, r.issue, r.location, r.note]))
    else:
        out_lines.append(_format_md_table_row(nits_file.header_cells))
        out_lines.append(_format_md_table_row(nits_file.separator_cells))
        width = len(nits_file.header_cells)
        for r in nits_file.rows:
            cells = [""] * width
            cells[nits_file.status_col] = r.status
            if nits_file.issue_col is not None:
                cells[nits_file.issue_col] = r.issue
            cells[nits_file.location_col] = r.location
            cells[nits_file.note_col] = r.note
            out_lines.append(_format_md_table_row(cells))

    out_lines.extend(nits_file.suffix_lines)
    return "\n".join(out_lines) + "\n"


def _resolve_repo_and_nits_dir(
    repo_root: Path,
    nits_dir: str | None = None,
) -> tuple[Path, str, Path]:
    """Resolve `repo_root` and validate the contained relative `<nits_dir>` path (refusing symlinks)."""
    try:
        root = resolve_path_strict_cycles(Path(repo_root).expanduser())
    except (OSError, RuntimeError) as exc:
        raise ConfigError(f"unable to resolve repository directory {repo_root}: {exc}") from exc
    if not root.exists():
        raise ConfigError(f"repository directory does not exist: {repo_root}")
    if not root.is_dir():
        raise ConfigError(f"repository path is not a directory: {root}")

    if nits_dir is not None:
        rel_dir = _validate_rel_path(nits_dir, "nits_dir")
    else:
        cfg = load_config(root, include_local=False, include_user=False)
        if not cfg.docs.nits_dir:
            raise ConfigError(
                "docs.nits_dir is disabled in .stewardkit.toml; pass --nits-dir to specify a directory"
            )
        rel_dir = _validate_rel_path(cfg.docs.nits_dir, "docs.nits_dir")

    abs_dir = assert_contained_path(root / rel_dir, root, allow_symlinks=False)
    if abs_dir.exists() and not abs_dir.is_dir():
        raise ConfigError(f"nits_dir path is not a directory: {rel_dir}")
    return root, rel_dir, abs_dir


def discover_nits_files(
    repo_root: Path,
    nits_dir_abs: Path,
    *,
    include_archive: bool = False,
) -> list[Path]:
    """Return sorted contained `*.md` category files (excluding `README.md`), optionally including `archive/`."""
    if not nits_dir_abs.exists():
        return []

    found: list[Path] = []
    for child in sorted(nits_dir_abs.iterdir(), key=lambda p: p.name):
        if child.name.lower() == "readme.md":
            continue
        if child.is_dir() and not _is_symlink_or_junction(child):
            continue
        if child.suffix.lower() != ".md":
            continue
        contained = assert_contained_path(child, repo_root, allow_symlinks=False)
        if contained.is_file():
            found.append(contained)

    if include_archive:
        archive_raw = nits_dir_abs / "archive"
        if archive_raw.exists() or _is_symlink_or_junction(archive_raw):
            archive_dir = assert_contained_path(archive_raw, repo_root, allow_symlinks=False)
            if not archive_dir.is_dir():
                raise ConfigError(f"nits archive path is not a directory: {archive_dir}")
            for child in sorted(archive_dir.iterdir(), key=lambda p: p.name):
                if child.name.lower() == "readme.md":
                    continue
                if child.is_dir() and not _is_symlink_or_junction(child):
                    continue
                if child.suffix.lower() != ".md":
                    continue
                contained = assert_contained_path(child, repo_root, allow_symlinks=False)
                if contained.is_file():
                    found.append(contained)

    return found


def count_nits(repo_root: Path, nits_dir: str) -> tuple[int, int]:
    """Return `(open_count, archivable_count)` across active `<nits_dir>/*.md` files."""
    root, _rel_dir, abs_dir = _resolve_repo_and_nits_dir(repo_root, nits_dir=nits_dir)
    if not abs_dir.exists():
        return 0, 0

    open_count = 0
    archivable_count = 0
    for fpath in discover_nits_files(root, abs_dir, include_archive=False):
        parsed = parse_nits_file(fpath, repo_root=root)
        for row in parsed.rows:
            if row.status_bucket == "open":
                open_count += 1
            elif row.status_bucket in {"resolved", "closed"}:
                archivable_count += 1
    return open_count, archivable_count


def _category_title(category: str) -> str:
    if category.lower() == "dx":
        return "DX"
    return category.replace("-", " ").replace("_", " ").title()


@dataclass(frozen=True)
class _NitsTarget:
    """Resolved nits storage target and containment roots for Project or Global External Mode."""

    repo_root: Path
    containment_root: Path
    label_root: Path
    nits_dir_label: str
    abs_dir: Path
    ext_root: Path | None
    write_err_cls: type[Exception]


def _resolve_nits_target_for_command(
    repo_root: Path,
    *,
    nits_dir: str | None = None,
    home_dir: Path | None = None,
) -> _NitsTarget:
    """Resolve effective config mode (`project`, `global`, `excluded`) and safe nits storage target."""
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
        raise NitsError("directory is excluded by user config (projectless.exclude_paths)")

    if cfg.mode == "global":
        if nits_dir is not None:
            raise NitsError("--nits-dir cannot be used in Global Mode (zero-footprint)")
        if cfg.projectless.state_mode == "chat":
            raise NitsError(
                "Global Mode state_mode = 'chat' keeps nits in chat only (zero-footprint); "
                "set projectless.state_mode = 'external' or initialize .stewardkit.toml to archive/sync nits"
            )
        state_base = external_state_base(home_dir=home_dir)
        ext_root = external_state_dir(root, home=home_dir)
        abs_dir = _assert_contained_maybe_uncreated(
            ext_root / "nits",
            ext_root,
            anchor=state_base,
            error_cls=NitsError,
        )
        if abs_dir.exists() and not abs_dir.is_dir():
            raise ConfigError(f"external nits path is not a directory: {abs_dir}")
        return _NitsTarget(
            repo_root=root,
            containment_root=state_base,
            label_root=abs_dir.parent,
            nits_dir_label=str(abs_dir),
            abs_dir=abs_dir,
            ext_root=ext_root,
            write_err_cls=NitsError,
        )

    if nits_dir is not None:
        rel_dir = _validate_rel_path(nits_dir, "nits_dir")
    else:
        if not cfg.docs.nits_dir:
            raise ConfigError(
                "docs.nits_dir is disabled in .stewardkit.toml; pass --nits-dir to specify a directory"
            )
        rel_dir = _validate_rel_path(cfg.docs.nits_dir, "docs.nits_dir")

    abs_dir = assert_contained_path(root / rel_dir, root, allow_symlinks=False)
    if abs_dir.exists() and not abs_dir.is_dir():
        raise ConfigError(f"nits_dir path is not a directory: {rel_dir}")
    return _NitsTarget(
        repo_root=root,
        containment_root=root,
        label_root=root,
        nits_dir_label=rel_dir,
        abs_dir=abs_dir,
        ext_root=None,
        write_err_cls=ConfigError,
    )


def archive_nits(
    repo_root: Path,
    *,
    nits_dir: str | None = None,
    dry_run: bool = False,
    home_dir: Path | None = None,
) -> ArchiveResult:
    """Move resolved/closed rows from `<nits_dir>/<cat>.md` into `<nits_dir>/archive/<cat>.md`."""
    target = _resolve_nits_target_for_command(
        repo_root,
        nits_dir=nits_dir,
        home_dir=home_dir,
    )
    abs_dir = target.abs_dir
    result = ArchiveResult(nits_dir=target.nits_dir_label, dry_run=dry_run)
    if not abs_dir.exists():
        return result

    active_paths = discover_nits_files(target.containment_root, abs_dir, include_archive=False)
    archive_raw = abs_dir / "archive"
    if target.ext_root is not None:
        archive_dir = _assert_contained_maybe_uncreated(
            archive_raw,
            target.ext_root,
            anchor=target.containment_root,
            error_cls=NitsError,
        )
    else:
        archive_dir = assert_contained_path(
            archive_raw,
            target.containment_root,
            allow_symlinks=False,
        )
    if archive_dir.exists() and not archive_dir.is_dir():
        raise ConfigError(f"nits archive path is not a directory: {target.nits_dir_label}/archive")

    for fpath in active_paths:
        active = parse_nits_file(fpath, repo_root=target.label_root)
        kept: list[NitRow] = []
        to_archive: list[NitRow] = []
        for row in active.rows:
            if row.status_bucket in {"resolved", "closed"}:
                to_archive.append(row)
            else:
                kept.append(row)
                if row.status_bucket == "open":
                    result.open_remaining += 1

        if not to_archive:
            continue

        if target.ext_root is not None:
            arch_path = _assert_contained_maybe_uncreated(
                archive_dir / fpath.name,
                target.ext_root,
                anchor=target.containment_root,
                error_cls=NitsError,
            )
        else:
            arch_path = assert_contained_path(
                archive_dir / fpath.name,
                target.containment_root,
                allow_symlinks=False,
            )
        arch_rel = arch_path.relative_to(target.label_root).as_posix()
        if arch_path.exists():
            if not arch_path.is_file():
                raise ConfigError(f"archive target is not a file: {arch_rel}")
            archive_doc = parse_nits_file(arch_path, repo_root=target.label_root)
            if not archive_doc.has_table:
                raise ConfigError(f"existing archive file has no valid nits table: {arch_rel}")
        else:
            title = _category_title(active.category)
            use_four = active.issue_col is not None or any(bool(r.issue.strip()) for r in to_archive)
            if use_four:
                hdr = ["Status", "Issue", "Location", "Note"]
                sep = ["---", "---", "---", "---"]
                s_col, i_col, l_col, n_col = 0, 1, 2, 3
            else:
                hdr = ["Status", "Location", "Note"]
                sep = ["---", "---", "---"]
                s_col, i_col, l_col, n_col = 0, None, 1, 2
            archive_doc = NitsFile(
                path=arch_path,
                rel_posix=arch_rel,
                category=active.category,
                has_table=True,
                prefix_lines=[
                    f"# Archived {title} Nits",
                    "",
                    f"Resolved and closed nits archived from `{active.rel_posix}`.",
                    "",
                ],
                suffix_lines=[],
                header_cells=hdr,
                separator_cells=sep,
                status_col=s_col,
                issue_col=i_col,
                location_col=l_col,
                note_col=n_col,
                rows=[],
            )

        existing_issues: set[int] = {
            r.issue_number for r in archive_doc.rows if r.issue_number is not None
        }
        existing_by_fp: dict[tuple[str, str], NitRow] = {
            (r.fingerprint, r.status_bucket): r for r in archive_doc.rows
        }
        added_rows: list[NitRow] = []
        backfilled_archive = False
        for row in to_archive:
            fp_key = (row.fingerprint, row.status_bucket)
            if row.issue_number is not None and row.issue_number in existing_issues:
                result.deduplicated_count += 1
                continue
            existing_fp_row = existing_by_fp.get(fp_key)
            if existing_fp_row is not None:
                if existing_fp_row.issue_number is None and row.issue_number is not None:
                    existing_fp_row.issue = row.issue
                    existing_fp_row.issue_number = row.issue_number
                    existing_issues.add(row.issue_number)
                    backfilled_archive = True
                result.deduplicated_count += 1
                continue
            if row.issue_number is not None:
                existing_issues.add(row.issue_number)
            existing_by_fp[fp_key] = row
            added_rows.append(row)

        archive_doc.rows.extend(added_rows)
        active.rows = kept

        force_archive_four = (
            archive_doc.issue_col is not None
            or active.issue_col is not None
            or any(bool(r.issue.strip()) for r in archive_doc.rows)
        )

        result.archived_count += len(to_archive)
        result.by_category[active.category] = len(to_archive)
        result.files_updated.append(active.rel_posix)
        archive_changed = bool(added_rows) or backfilled_archive or not arch_path.exists()
        if archive_changed:
            result.archive_files_updated.append(arch_rel)

        if not dry_run:
            if archive_changed:
                _write_contained_nits_file(
                    arch_path,
                    target.containment_root,
                    render_nits_file(archive_doc, force_issue_col=force_archive_four),
                    create_parents=True,
                    error_cls=target.write_err_cls,
                )
            _write_contained_nits_file(
                fpath,
                target.containment_root,
                render_nits_file(active),
                create_parents=False,
                error_cls=target.write_err_cls,
            )

    return result


def _is_valid_github_repo(value: str) -> bool:
    parts = value.split("/")
    if len(parts) != 2:
        return False
    owner, repo = parts
    if not _GITHUB_OWNER_RE.match(owner):
        return False
    if not _GITHUB_NAME_RE.match(repo):
        return False
    if repo in {".", ".."} or repo.startswith("-"):
        return False
    return True


def parse_github_remote_url(url: str) -> str | None:
    """Parse `owner/repo` from HTTPS or SSH GitHub remote URLs, or return `None`."""
    cleaned = url.strip()
    if not cleaned:
        return None
    for regex in (_GITHUB_HTTPS_RE, _GITHUB_SSH_RE):
        m = regex.match(cleaned)
        if m is not None:
            candidate = m.group(1)
            if _is_valid_github_repo(candidate):
                return candidate
    return None


def _default_runner(cmd: Sequence[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            list(cmd),
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError as exc:
        exe = cmd[0] if cmd else "command"
        raise NitsError(
            f"required CLI `{exe}` was not found on PATH"
            + (
                "; install https://cli.github.com/ and run `gh auth login`"
                if exe == "gh"
                else ""
            )
        ) from exc


def _run_checked(runner: CommandRunner, cmd: Sequence[str], cwd: Path) -> str:
    proc = runner(cmd, cwd)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"exit status {proc.returncode}").strip()
        raise NitsError(f"command failed ({' '.join(cmd[:4])}): {err}")
    return proc.stdout


def resolve_github_repo(
    repo_root: Path,
    github_repo: str | None = None,
    *,
    runner: CommandRunner | None = None,
) -> str:
    """Resolve and validate `owner/repo` from explicit argument or `git remote get-url origin`."""
    if github_repo is not None:
        candidate = github_repo.strip()
        if not _is_valid_github_repo(candidate):
            raise ConfigError(
                f"invalid GitHub repository {github_repo!r} (expected OWNER/REPO)"
            )
        return candidate

    run = runner or _default_runner
    proc = run(["git", "remote", "get-url", "origin"], repo_root)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise NitsError(
            f"unable to detect GitHub repo from `git remote get-url origin`: {err or 'no origin remote'}; "
            "pass --repo OWNER/REPO explicitly"
        )
    parsed = parse_github_remote_url(proc.stdout)
    if parsed is None:
        raise NitsError(
            f"origin remote URL is not a recognized GitHub repository ({proc.stdout.strip()!r}); "
            "pass --repo OWNER/REPO explicitly"
        )
    return parsed


def _unescape_md_table_pipes(text: str) -> str:
    """Unescape Markdown table pipe escapes (`\\|` -> `|`) when rendering outside tables."""
    return text.replace("\\|", "|")


def _build_issue_title(category: str, row: NitRow) -> str:
    clean_loc = " ".join(_unescape_md_table_pipes(row.location).strip().strip("`").split())
    clean_note = " ".join(_unescape_md_table_pipes(row.note).strip().split())
    prefix = f"[nit/{category}] "
    body = f"{clean_loc}: {clean_note}" if clean_loc and clean_note else (clean_loc or clean_note or "nit")
    full = prefix + body
    if len(full) <= 120:
        return full
    return full[:117].rstrip() + "..."


def _build_issue_body(nits_file: NitsFile, row: NitRow) -> str:
    rendered_location = _unescape_md_table_pipes(row.location)
    rendered_note = _unescape_md_table_pipes(row.note)
    return (
        f"**Category:** `{nits_file.category}`\n"
        f"**File:** `{nits_file.rel_posix}`\n"
        f"**Location:** {rendered_location}\n"
        f"**Status:** {row.status}\n\n"
        f"{rendered_note}\n\n"
        f"{format_nit_marker(row.fingerprint)}\n"
    )


def _label_meta(label: str) -> tuple[str, str]:
    if label == "nit":
        return "d4c5f9", "Out-of-bar nit tracked by stewardkit"
    cat = label.split(":", 1)[1] if ":" in label else label
    return "bfdadc", f"Out-of-bar {cat} nit tracked by stewardkit"


def sync_nits_github(
    repo_root: Path,
    *,
    github_repo: str | None = None,
    nits_dir: str | None = None,
    include_archive: bool = False,
    backfill_closed: bool = False,
    no_write: bool = False,
    dry_run: bool = False,
    runner: CommandRunner | None = None,
    home_dir: Path | None = None,
) -> SyncGithubResult:
    """One-way sync categorized nits Markdown tables to GitHub Issues via `gh`."""
    target = _resolve_nits_target_for_command(
        repo_root,
        nits_dir=nits_dir,
        home_dir=home_dir,
    )
    root = target.repo_root
    run = runner or _default_runner
    owner_repo = resolve_github_repo(root, github_repo=github_repo, runner=run)

    result = SyncGithubResult(
        github_repo=owner_repo,
        nits_dir=target.nits_dir_label,
        dry_run=dry_run,
        no_write=no_write,
    )

    paths = discover_nits_files(
        target.containment_root,
        target.abs_dir,
        include_archive=include_archive,
    )
    parsed_files = [parse_nits_file(p, repo_root=target.label_root) for p in paths]
    if not any(nf.rows for nf in parsed_files):
        return result

    # 1. Bulk-fetch existing `nit`-labeled issues
    issues_raw = _run_checked(
        run,
        [
            "gh",
            "issue",
            "list",
            "--repo",
            owner_repo,
            "--label",
            "nit",
            "--state",
            "all",
            "--limit",
            str(_GH_ISSUE_LIST_LIMIT),
            "--json",
            "number,state,stateReason,title,body",
        ],
        root,
    )
    try:
        issues_list = json.loads(issues_raw or "[]")
    except json.JSONDecodeError as exc:
        raise NitsError(f"failed to parse `gh issue list` JSON: {exc.msg}") from exc
    if not isinstance(issues_list, list):
        raise NitsError("unexpected non-list JSON returned by `gh issue list`")

    issues_by_num: dict[int, dict[str, Any]] = {}
    issues_by_fp: dict[str, dict[str, Any]] = {}
    for item in issues_list:
        if not isinstance(item, dict) or not isinstance(item.get("number"), int):
            continue
        num = item["number"]
        issues_by_num[num] = item
        body = str(item.get("body") or "")
        m = NIT_MARKER_RE.search(body)
        if m is not None:
            fp = m.group(1).lower()
            prev = issues_by_fp.get(fp)
            if prev is None:
                issues_by_fp[fp] = item
            else:
                prev_open = str(prev.get("state", "")).upper() == "OPEN"
                cur_open = str(item.get("state", "")).upper() == "OPEN"
                if (cur_open and not prev_open) or (cur_open == prev_open and num < prev["number"]):
                    issues_by_fp[fp] = item

    # Fail closed if the issue list hit `_GH_ISSUE_LIST_LIMIT` and any unmatched nit would be created
    if len(issues_list) >= _GH_ISSUE_LIST_LIMIT:
        has_unmatched_to_create = any(
            row.issue_number is None
            and row.fingerprint not in issues_by_fp
            and (
                row.status_bucket == "open"
                or (backfill_closed and row.status_bucket in {"resolved", "closed"})
            )
            for nf in parsed_files
            for row in nf.rows
        )
        if has_unmatched_to_create:
            raise NitsError(
                f"`gh issue list` returned {len(issues_list)} issues (limit {_GH_ISSUE_LIST_LIMIT}), "
                "so unmatched nits cannot be safely deduplicated without risking duplicate GitHub issues; "
                "link existing issue numbers explicitly or reduce nit-labeled issues below the limit"
            )

    # 2. Bulk-fetch labels and ensure `nit` + needed `nit:<category>` labels exist
    labels_raw = _run_checked(
        run,
        [
            "gh",
            "label",
            "list",
            "--repo",
            owner_repo,
            "--limit",
            "200",
            "--json",
            "name",
        ],
        root,
    )
    try:
        labels_list = json.loads(labels_raw or "[]")
    except json.JSONDecodeError as exc:
        raise NitsError(f"failed to parse `gh label list` JSON: {exc.msg}") from exc
    if not isinstance(labels_list, list):
        raise NitsError("unexpected non-list JSON returned by `gh label list`")
    existing_labels = {
        str(item["name"]).lower()
        for item in labels_list
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    }

    needed_labels: list[str] = []
    seen_needed: set[str] = set()
    for nf in parsed_files:
        file_needs_create = any(
            row.issue_number is None
            and row.fingerprint not in issues_by_fp
            and (
                row.status_bucket == "open"
                or (backfill_closed and row.status_bucket in {"resolved", "closed"})
            )
            for row in nf.rows
        )
        if file_needs_create:
            for lbl in ("nit", f"nit:{nf.category}"):
                if lbl.lower() not in existing_labels and lbl.lower() not in seen_needed:
                    seen_needed.add(lbl.lower())
                    needed_labels.append(lbl)

    for lbl in needed_labels:
        result.labels_ensured.append(lbl)
        if not dry_run:
            color, desc = _label_meta(lbl)
            _run_checked(
                run,
                [
                    "gh",
                    "label",
                    "create",
                    lbl,
                    "--repo",
                    owner_repo,
                    "--color",
                    color,
                    "--description",
                    desc,
                    "--force",
                ],
                root,
            )
            existing_labels.add(lbl.lower())

    def _flush_file(nf: NitsFile) -> None:
        if no_write or dry_run:
            return
        _write_contained_nits_file(
            nf.path,
            target.containment_root,
            render_nits_file(nf),
            create_parents=False,
            error_cls=target.write_err_cls,
        )
        if nf.rel_posix not in result.files_updated:
            result.files_updated.append(nf.rel_posix)

    def _resolve_issue_by_number(num: int) -> dict[str, Any]:
        cached = issues_by_num.get(num)
        if cached is not None:
            return cached
        view_raw = _run_checked(
            run,
            [
                "gh",
                "issue",
                "view",
                str(num),
                "--repo",
                owner_repo,
                "--json",
                "number,state,stateReason,title,body",
            ],
            root,
        )
        try:
            viewed = json.loads(view_raw)
        except json.JSONDecodeError as exc:
            raise NitsError(f"failed to parse `gh issue view {num}` JSON: {exc.msg}") from exc
        if not isinstance(viewed, dict) or not isinstance(viewed.get("number"), int):
            raise NitsError(f"unexpected JSON returned by `gh issue view {num}`")
        issues_by_num[num] = viewed
        return viewed

    # 3. Reconcile each nit row
    for nf in parsed_files:
        file_dirty = False
        for row in nf.rows:
            matched: dict[str, Any] | None = None
            if row.issue_number is not None:
                matched = _resolve_issue_by_number(row.issue_number)
            elif row.fingerprint in issues_by_fp:
                matched = issues_by_fp[row.fingerprint]
                raw_matched_num = matched.get("number")
                if raw_matched_num is not None:
                    matched_num = int(raw_matched_num)
                    row.issue_number = matched_num
                    row.issue = f"#{matched_num}"
                    file_dirty = True
                    result.linked.append(f"{nf.rel_posix}: #{matched_num} ({row.fingerprint})")
                else:
                    result.linked.append(f"{nf.rel_posix}: (new) ({row.fingerprint})")

            if matched is not None:
                raw_num = matched.get("number")
                num_label = f"#{int(raw_num)}" if raw_num is not None else "(new)"
                gh_state = str(matched.get("state", "")).upper()
                if row.status_bucket == "open":
                    if gh_state == "CLOSED":
                        result.state_mismatches.append(
                            f"{nf.rel_posix}: {num_label} is CLOSED on GitHub but Open in markdown "
                            "(not auto-reopened)"
                        )
                    else:
                        result.unchanged += 1
                elif row.status_bucket in {"resolved", "closed"}:
                    if gh_state == "OPEN":
                        reason = "completed" if row.status_bucket == "resolved" else "not planned"
                        comment = (
                            f"Resolved in {nf.rel_posix}."
                            if row.status_bucket == "resolved"
                            else f"Closed in {nf.rel_posix}."
                        )
                        if not dry_run and raw_num is not None:
                            _run_checked(
                                run,
                                [
                                    "gh",
                                    "issue",
                                    "close",
                                    str(int(raw_num)),
                                    "--repo",
                                    owner_repo,
                                    "--reason",
                                    reason,
                                    "--comment",
                                    comment,
                                ],
                                root,
                            )
                        matched["state"] = "CLOSED"
                        result.closed.append(f"{nf.rel_posix}: {num_label} ({reason})")
                    else:
                        result.unchanged += 1
                else:
                    result.unchanged += 1
                continue

            # Unmatched row
            if row.status_bucket == "open":
                title = _build_issue_title(nf.category, row)
                if dry_run:
                    issues_by_fp[row.fingerprint] = {
                        "number": None,
                        "state": "OPEN",
                        "stateReason": None,
                        "title": title,
                        "body": "",
                    }
                    result.created.append(f"{nf.rel_posix}: {title}")
                    continue
                body = _build_issue_body(nf, row)
                out = _run_checked(
                    run,
                    [
                        "gh",
                        "issue",
                        "create",
                        "--repo",
                        owner_repo,
                        "--title",
                        title,
                        "--body",
                        body,
                        "--label",
                        "nit",
                        "--label",
                        f"nit:{nf.category}",
                    ],
                    root,
                )
                created_num = extract_issue_number(out)
                if created_num is None:
                    raise NitsError(
                        f"unable to parse issue number from `gh issue create` output: {out.strip()!r}"
                    )
                created_obj = {
                    "number": created_num,
                    "state": "OPEN",
                    "stateReason": None,
                    "title": title,
                    "body": body,
                }
                issues_by_num[created_num] = created_obj
                issues_by_fp[row.fingerprint] = created_obj
                row.issue_number = created_num
                row.issue = f"#{created_num}"
                result.created.append(f"{nf.rel_posix}: #{created_num} {title}")
                _flush_file(nf)
                file_dirty = False
                continue

            if row.status_bucket in {"resolved", "closed"}:
                if not backfill_closed:
                    result.skipped_unlinked_closed += 1
                    continue
                title = _build_issue_title(nf.category, row)
                reason = "completed" if row.status_bucket == "resolved" else "not planned"
                comment = (
                    f"Resolved in {nf.rel_posix}."
                    if row.status_bucket == "resolved"
                    else f"Closed in {nf.rel_posix}."
                )
                if dry_run:
                    issues_by_fp[row.fingerprint] = {
                        "number": None,
                        "state": "CLOSED",
                        "stateReason": reason.upper().replace(" ", "_"),
                        "title": title,
                        "body": "",
                    }
                    result.created.append(f"{nf.rel_posix}: {title}")
                    result.closed.append(f"{nf.rel_posix}: (new) ({reason})")
                    continue
                body = _build_issue_body(nf, row)
                out = _run_checked(
                    run,
                    [
                        "gh",
                        "issue",
                        "create",
                        "--repo",
                        owner_repo,
                        "--title",
                        title,
                        "--body",
                        body,
                        "--label",
                        "nit",
                        "--label",
                        f"nit:{nf.category}",
                    ],
                    root,
                )
                created_num = extract_issue_number(out)
                if created_num is None:
                    raise NitsError(
                        f"unable to parse issue number from `gh issue create` output: {out.strip()!r}"
                    )
                created_obj = {
                    "number": created_num,
                    "state": "OPEN",
                    "stateReason": None,
                    "title": title,
                    "body": body,
                }
                issues_by_num[created_num] = created_obj
                issues_by_fp[row.fingerprint] = created_obj
                row.issue_number = created_num
                row.issue = f"#{created_num}"
                result.created.append(f"{nf.rel_posix}: #{created_num} {title}")
                # Persist link incrementally before closing so mid-run failures never orphan the link
                _flush_file(nf)
                file_dirty = False
                _run_checked(
                    run,
                    [
                        "gh",
                        "issue",
                        "close",
                        str(created_num),
                        "--repo",
                        owner_repo,
                        "--reason",
                        reason,
                        "--comment",
                        comment,
                    ],
                    root,
                )
                created_obj["state"] = "CLOSED"
                result.closed.append(f"{nf.rel_posix}: #{created_num} ({reason})")
                continue

            result.unchanged += 1

        if file_dirty:
            _flush_file(nf)

    return result


def _sanitize_md_cell_input(
    value: str,
    field_name: str,
    *,
    required: bool = True,
    error_cls: type[Exception] = NitsError,
) -> str:
    """Validate cell text (no NUL bytes, collapse line breaks to spaces, strip control/BiDi chars)."""
    if not isinstance(value, str):
        raise error_cls(f"{field_name} must be a string")
    if "\x00" in value:
        raise error_cls(f"{field_name} must not contain NUL bytes")
    cleaned = _CELL_LINE_BREAK_RE.sub(" ", value)
    cleaned = _DISALLOWED_MD_CTRL_RE.sub("", cleaned).strip()
    if required and not cleaned:
        raise error_cls(f"{field_name} must be non-empty")
    return cleaned


def _escape_md_table_pipes(text: str) -> str:
    """Escape unescaped GFM table pipes (`|` -> `\\|`) in strictly linear time."""
    return _UNESCAPED_PIPE_RE.sub(
        lambda m: m.group(1) + ("|" if len(m.group(1)) % 2 == 1 else "\\|"),
        text,
    )


def _format_md_inline_code(text: str) -> str:
    """Wrap `text` in a GFM-safe inline code span using dynamic backtick fences."""
    max_run = max((len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(text)), default=0)
    fence = "`" * (max_run + 1)
    needs_pad = (
        text.startswith("`")
        or text.endswith("`")
        or (len(text) >= 2 and text.startswith(" ") and text.endswith(" ") and bool(text.strip()))
    )
    if needs_pad:
        return f"{fence} {text} {fence}"
    return f"{fence}{text}{fence}"


def _detect_current_git_branch(repo_root: Path) -> str:
    """Return current git branch name, or `""` for non-git dirs or detached HEAD."""
    proc = _run_git(repo_root, "rev-parse", "--abbrev-ref", "HEAD")
    if proc is None or proc.returncode != 0:
        return ""
    branch = _decode_utf8(proc.stdout).strip()
    if not branch or branch == "HEAD":
        return ""
    return branch


def _has_logged_provenance(note: str) -> bool:
    """Return True if `note` already ends with a `(..., logged ...)` or `(logged ...)` suffix."""
    cur = note.strip()
    base = cur[:-1].rstrip() if cur.endswith(".") else cur
    if not base.endswith(")"):
        return False
    open_idx = _find_matching_open_paren(base, len(base) - 1)
    if open_idx is None:
        return False
    inner = base[open_idx + 1 : -1].strip().lower()
    return inner.startswith("logged ") or ", logged " in inner


def _relative_parts_lexical(child: Path, bases: Sequence[Path]) -> tuple[str, ...] | None:
    """Return lexical path parts of `child` relative to the first matching `base`, or `None`."""
    for base in bases:
        try:
            return child.relative_to(base).parts
        except ValueError:
            continue
    return None


def _ensure_anchor_dir(raw_anchor: Path, *, error_cls: type[Exception]) -> Path:
    """Ensure `raw_anchor` exists as a directory without traversing symlinks in uncreated segments."""
    if raw_anchor.exists():
        if not raw_anchor.is_dir():
            raise error_cls(f"state anchor is not a directory: {raw_anchor}")
        try:
            return resolve_path_strict_cycles(raw_anchor)
        except (OSError, RuntimeError) as exc:
            raise error_cls(f"unable to resolve state anchor {raw_anchor}: {exc}") from exc

    to_create: list[Path] = []
    cur = raw_anchor
    while True:
        try:
            is_link = _is_symlink_or_junction(cur)
        except OSError as exc:
            raise error_cls(f"unable to inspect state anchor component {cur}: {exc}") from exc
        if is_link:
            raise error_cls(f"refusing to traverse or modify symlink or junction: {cur}")
        if cur.exists():
            if not cur.is_dir():
                raise error_cls(f"state anchor ancestor is not a directory: {cur}")
            break
        to_create.append(cur)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent

    for seg in reversed(to_create):
        try:
            if _is_symlink_or_junction(seg):
                raise error_cls(f"refusing to traverse or modify symlink or junction: {seg}")
            seg.mkdir(exist_ok=True)
            if _is_symlink_or_junction(seg):
                raise error_cls(f"refusing to traverse or modify symlink or junction: {seg}")
            if not seg.is_dir():
                raise error_cls(f"state anchor component is not a directory: {seg}")
        except OSError as exc:
            raise error_cls(f"unable to create state anchor directory {seg}: {exc}") from exc

    try:
        return resolve_path_strict_cycles(raw_anchor)
    except (OSError, RuntimeError) as exc:
        raise error_cls(f"unable to resolve state anchor {raw_anchor}: {exc}") from exc


def _assert_contained_maybe_uncreated(
    target: Path,
    container: Path,
    *,
    anchor: Path | None = None,
    error_cls: type[Exception] = NitsError,
) -> Path:
    """Verify `target` stays inside `container` and `anchor` with no symlinks/junctions.

    Walks downward component-by-component from the resolved `anchor` through every
    intermediate path component of `container` and `target`, checking
    `_is_symlink_or_junction` on every component before any resolution or `mkdir`.
    """
    raw_anchor = Path(anchor if anchor is not None else container).expanduser()
    try:
        if not raw_anchor.exists() and _is_symlink_or_junction(raw_anchor):
            raise error_cls(f"refusing to traverse or modify symlink or junction: {raw_anchor}")
    except OSError as exc:
        raise error_cls(f"unable to inspect state anchor {raw_anchor}: {exc}") from exc

    try:
        anchor_resolved = resolve_path_strict_cycles(raw_anchor)
    except (OSError, RuntimeError) as exc:
        raise error_cls(f"unable to resolve state anchor {raw_anchor}: {exc}") from exc
    if anchor_resolved.exists() and not anchor_resolved.is_dir():
        raise error_cls(f"state anchor is not a directory: {anchor_resolved}")

    raw_container = Path(container).expanduser()
    container_rel = _relative_parts_lexical(raw_container, (anchor_resolved, raw_anchor))
    if container_rel is None:
        raise error_cls(f"state container {container} escapes anchor {anchor_resolved}")

    cur = anchor_resolved
    for part in container_rel:
        if part in {"", "."}:
            continue
        if part == "..":
            cur = cur.parent
            if not cur.is_relative_to(anchor_resolved):
                raise error_cls(f"state container {container} escapes anchor {anchor_resolved}")
            continue
        cur = cur / part
        try:
            is_link = _is_symlink_or_junction(cur)
        except OSError as exc:
            raise error_cls(f"unable to inspect path component {cur}: {exc}") from exc
        if is_link:
            raise error_cls(f"refusing to traverse or modify symlink or junction: {cur}")
        if cur.exists() and not cur.is_dir():
            raise error_cls(f"state container component is not a directory: {cur}")

    walked_container = cur

    raw_target = Path(target).expanduser()
    if not _is_anchored_path(target) and not _is_anchored_path(raw_target):
        target_rel: tuple[str, ...] | None = raw_target.parts
    else:
        target_rel = _relative_parts_lexical(raw_target, (walked_container, raw_container))
    if target_rel is None:
        raise error_cls(f"path {target} escapes state container {walked_container}")

    target_parts = [p for p in target_rel if p not in {"", "."}]
    cur = walked_container
    for idx, part in enumerate(target_parts):
        if part == "..":
            cur = cur.parent
            if not cur.is_relative_to(walked_container) or not cur.is_relative_to(anchor_resolved):
                raise error_cls(f"path {target} escapes state container {walked_container}")
            continue
        cur = cur / part
        try:
            is_link = _is_symlink_or_junction(cur)
        except OSError as exc:
            raise error_cls(f"unable to inspect path component {cur}: {exc}") from exc
        if is_link:
            raise error_cls(f"refusing to traverse or modify symlink or junction: {cur}")
        is_last = idx == len(target_parts) - 1
        if not is_last and cur.exists() and not cur.is_dir():
            raise error_cls(f"path component is not a directory: {cur}")

    try:
        resolved = resolve_path_strict_cycles(cur)
    except (OSError, RuntimeError) as exc:
        raise error_cls(f"unable to resolve path {target}: {exc}") from exc
    if not resolved.is_relative_to(walked_container) or not resolved.is_relative_to(anchor_resolved):
        raise error_cls(f"path {target} resolves outside state container {walked_container}")
    return resolved


def _mkdir_contained_no_symlinks(
    directory: Path,
    *,
    anchor: Path,
    error_cls: type[Exception] = NitsError,
) -> Path:
    """Create `directory` downward from `anchor` one component at a time, rejecting symlinks/junctions."""
    raw_anchor = Path(anchor).expanduser()
    anchor_resolved = _ensure_anchor_dir(raw_anchor, error_cls=error_cls)

    raw_dir = Path(directory).expanduser()
    if not _is_anchored_path(directory) and not _is_anchored_path(raw_dir):
        rel_parts: tuple[str, ...] | None = raw_dir.parts
    else:
        rel_parts = _relative_parts_lexical(raw_dir, (anchor_resolved, raw_anchor))
    if rel_parts is None:
        raise error_cls(f"directory {directory} escapes anchor {anchor_resolved}")

    cur = anchor_resolved
    for part in rel_parts:
        if part in {"", "."}:
            continue
        if part == "..":
            cur = cur.parent
            if not cur.is_relative_to(anchor_resolved):
                raise error_cls(f"directory {directory} escapes anchor {anchor_resolved}")
            continue
        cur = cur / part
        try:
            is_link = _is_symlink_or_junction(cur)
        except OSError as exc:
            raise error_cls(f"unable to inspect directory component {cur}: {exc}") from exc
        if is_link:
            raise error_cls(f"refusing to traverse or modify symlink or junction: {cur}")
        if not cur.exists():
            try:
                cur.mkdir(exist_ok=True)
            except OSError as exc:
                raise error_cls(f"unable to create directory {cur}: {exc}") from exc
        try:
            is_link_after = _is_symlink_or_junction(cur)
        except OSError as exc:
            raise error_cls(f"unable to inspect directory component {cur}: {exc}") from exc
        if is_link_after:
            raise error_cls(f"refusing to traverse or modify symlink or junction: {cur}")
        if not cur.is_dir():
            raise error_cls(f"path component is not a directory: {cur}")

    try:
        return assert_contained_path(cur, anchor_resolved, allow_symlinks=False)
    except ConfigError as exc:
        if error_cls is ConfigError:
            raise
        raise error_cls(str(exc)) from exc


def _write_contained_nits_file(
    path: Path,
    containment_root: Path,
    text: str,
    *,
    create_parents: bool = False,
    error_cls: type[Exception] = ConfigError,
) -> None:
    """Re-verify ancestor-directory and leaf containment immediately before atomic write."""
    if create_parents:
        try:
            _mkdir_contained_no_symlinks(
                path.parent,
                anchor=containment_root,
                error_cls=error_cls,
            )
        except ConfigError as exc:
            if error_cls is ConfigError:
                raise
            raise error_cls(str(exc)) from exc
    try:
        verified = assert_contained_path(path, containment_root, allow_symlinks=False)
    except ConfigError as exc:
        if error_cls is ConfigError:
            raise
        raise error_cls(str(exc)) from exc
    if _is_symlink_or_junction(verified):
        raise error_cls(f"refusing to write symlink or junction: {verified}")
    _atomic_write_text(verified, text)


def _format_row_for_nits_file(nits_file: NitsFile, row: NitRow, *, force_issue_col: bool) -> str:
    if nits_file.issue_col is None and force_issue_col:
        return _format_md_table_row([row.status, row.issue, row.location, row.note])
    width = len(nits_file.header_cells)
    cells = [""] * width
    cells[nits_file.status_col] = row.status
    if nits_file.issue_col is not None:
        cells[nits_file.issue_col] = row.issue
    cells[nits_file.location_col] = row.location
    cells[nits_file.note_col] = row.note
    return _format_md_table_row(cells)


def add_nit(
    repo_root: Path,
    *,
    category: str,
    location: str,
    note: str,
    status: str = "Open",
    issue: str = "",
    branch: str | None = None,
    nits_dir: str | None = None,
    no_new_nits: bool = False,
    dry_run: bool = False,
    home_dir: Path | None = None,
    now: datetime | None = None,
) -> AddNitResult:
    """Deterministically append a GFM-escaped, timestamped nit entry to `<nits_dir>/<category>.md`."""
    if no_new_nits:
        raise NitsError("adding new nits is blocked (--no-new-nits is active)")

    if not isinstance(category, str) or "\x00" in category:
        raise NitsError("category must be a non-empty string without NUL bytes")
    cat = category.strip().lower()
    if not _CATEGORY_NAME_RE.fullmatch(cat) or cat in _RESERVED_NIT_CATEGORIES:
        raise NitsError(
            f"invalid nit category {category!r}: must match ^[a-z0-9][a-z0-9_-]{{0,48}}$ "
            "and must not be a reserved name (readme, archive, nits, or Windows device names)"
        )

    clean_location = _sanitize_md_cell_input(location, "location", required=True)
    clean_note = _sanitize_md_cell_input(note, "note", required=True)
    raw_status = _sanitize_md_cell_input(status, "status", required=True)
    if (
        len(raw_status) >= 2
        and raw_status.startswith("`")
        and raw_status.endswith("`")
        and "`" not in raw_status[1:-1]
    ):
        clean_status = raw_status[1:-1].strip()
    else:
        clean_status = raw_status
    if not clean_status or classify_nit_status(clean_status) == "unknown":
        raise NitsError(
            f"invalid nit status {status!r}: expected Open, Resolved/Done, or Closed/Wontfix"
        )
    clean_issue = _sanitize_md_cell_input(issue, "issue", required=False)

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
        raise NitsError("repository is excluded from stewardkit (projectless.exclude_paths)")

    raw_branch = _detect_current_git_branch(root) if branch is None else branch
    effective_branch = _sanitize_md_cell_input(raw_branch, "branch", required=False)

    timestamp = format_configured_timestamp(cfg.docs.timezone, cfg.docs.clock_format, now=now)
    if _has_logged_provenance(clean_note):
        full_note = clean_note
    elif effective_branch:
        full_note = f"{clean_note} ({effective_branch}, logged {timestamp})"
    else:
        full_note = f"{clean_note} (logged {timestamp})"

    status_cell = _format_md_inline_code(_escape_md_table_pipes(clean_status))
    issue_cell = _escape_md_table_pipes(clean_issue) if clean_issue else ""
    location_cell = _format_md_inline_code(_escape_md_table_pipes(clean_location))
    note_cell = _escape_md_table_pipes(full_note)

    if cfg.mode == "global":
        if nits_dir is not None:
            raise NitsError(
                "--nits-dir cannot be used in Global Mode; files are never written inside the repository"
            )
        state_mode = cfg.projectless.state_mode
        if state_mode == "chat":
            rendered_row = _format_md_table_row([status_cell, issue_cell, location_cell, note_cell])
            return AddNitResult(
                category=cat,
                file="",
                status=clean_status,
                issue=clean_issue,
                location=clean_location,
                note=full_note,
                timestamp=timestamp,
                rendered_row=rendered_row,
                created_file=False,
                written=False,
                dry_run=dry_run,
                mode="global",
                state_mode="chat",
            )
        state_base = external_state_base(home_dir=home_dir)
        ext_root = external_state_dir(root, home=home_dir)
        abs_dir = _assert_contained_maybe_uncreated(
            ext_root / "nits",
            ext_root,
            anchor=state_base,
            error_cls=NitsError,
        )
        if abs_dir.exists() and not abs_dir.is_dir():
            raise ConfigError(f"external nits path is not a directory: {abs_dir}")
        target_path = _assert_contained_maybe_uncreated(
            abs_dir / f"{cat}.md",
            ext_root,
            anchor=state_base,
            error_cls=NitsError,
        )
        containment_root = state_base
        file_label = str(target_path)
    else:
        state_mode = ""
        effective_nits_dir = nits_dir if nits_dir is not None else cfg.docs.nits_dir
        if not effective_nits_dir:
            raise NitsError(
                "docs.nits_dir is disabled in .stewardkit.toml; pass --nits-dir to specify a directory"
            )
        rel_dir = _validate_rel_path(
            effective_nits_dir,
            "nits_dir" if nits_dir is not None else "docs.nits_dir",
        )
        abs_dir = assert_contained_path(root / rel_dir, root, allow_symlinks=False)
        if abs_dir.exists() and not abs_dir.is_dir():
            raise ConfigError(f"nits_dir path is not a directory: {rel_dir}")
        target_path = assert_contained_path(abs_dir / f"{cat}.md", root, allow_symlinks=False)
        containment_root = root
        file_label = target_path.relative_to(root).as_posix()

    if _is_symlink_or_junction(target_path):
        raise ConfigError(
            f"refusing to read or modify symlink or junction: {target_path}"
        )

    if target_path.exists():
        try:
            existing_text = read_regular_utf8_bounded(target_path, nofollow=True)
        except (OSError, UnicodeDecodeError) as exc:
            raise NitsError(f"unable to read existing nits file {file_label}: {exc}") from exc
        parsed = parse_nits_text(existing_text, path=target_path, rel_posix=file_label, category=cat)
        if not parsed.has_table:
            raise NitsError(f"existing nits file has no valid nits table: {file_label}")
        new_row = NitRow(
            status=status_cell,
            location=location_cell,
            note=note_cell,
            issue=issue_cell,
            issue_number=extract_issue_number(issue_cell),
            status_bucket=classify_nit_status(clean_status),
            fingerprint=compute_nit_fingerprint(cat, location_cell, note_cell),
        )
        parsed.rows.append(new_row)
        upgrade_four = (parsed.issue_col is None) and bool(issue_cell)
        rendered_row = _format_row_for_nits_file(parsed, new_row, force_issue_col=upgrade_four)
        updated_text = render_nits_file(parsed, force_issue_col=upgrade_four)
        created_file = False
    else:
        title = _category_title(cat)
        rendered_row = _format_md_table_row([status_cell, issue_cell, location_cell, note_cell])
        updated_text = (
            f"# {title} Nits\n\n"
            f"Out-of-bar items in the `{cat}` category (sweep-exempt; addressed strictly on the owner's schedule).\n\n"
            "| Status | Issue | Location | Note |\n"
            "| --- | --- | --- | --- |\n"
            f"{rendered_row}\n"
        )
        created_file = True

    written = False
    if not dry_run:
        write_err_cls: type[Exception] = NitsError if cfg.mode == "global" else ConfigError
        _write_contained_nits_file(
            target_path,
            containment_root,
            updated_text,
            create_parents=True,
            error_cls=write_err_cls,
        )
        written = True

    return AddNitResult(
        category=cat,
        file=file_label,
        status=clean_status,
        issue=clean_issue,
        location=clean_location,
        note=full_note,
        timestamp=timestamp,
        rendered_row=rendered_row,
        created_file=created_file,
        written=written,
        dry_run=dry_run,
        mode=cfg.mode,
        state_mode=state_mode,
    )
