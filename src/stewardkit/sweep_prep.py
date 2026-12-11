"""Pre-sweep verification and frozen review handoff bundle generator."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import subprocess
from typing import Any

from stewardkit.config import (
    CONFIG_FILENAME,
    ConfigError,
    WorkflowConfig,
    _atomic_write_text,
    _is_symlink_loop_error,
    _strip_win_extended_prefix,
    assert_contained_path,
    load_config,
    resolve_config_with_sources,
    resolve_path_strict_cycles,
)
from stewardkit.doctor import (
    CheckResult,
    _check_disk_space,
    _check_git_hygiene,
    _check_repo_sync,
    _check_tests_parity,
    has_failures,
)
from stewardkit.test_parity import find_doc_reader_tests

_BACKTICK_RUN_RE = re.compile(r"`+")
_PIPE_ESCAPE_RE = re.compile(r"(\\*)(\|)")
_OID_HEX_RE = re.compile(r"[0-9a-f]{40,64}")
_MAX_SYMLINK_HOPS = 40


class SweepPrepError(RuntimeError):
    """Raised when `prepare_sweep` cannot validate git/config state or write the bundle."""


@dataclass(frozen=True)
class ChangedFile:
    """Single file changed between `base_sha` and `head_sha`."""

    status: str
    path: str
    old_path: str | None = None
    exempt: bool = False


@dataclass
class SweepPrepReport:
    """Structured result from `prepare_sweep` including checks, diff, and rendered bundle."""

    ok: bool
    mode: str
    repo_root: Path
    git_toplevel: Path
    branch: str
    base_ref: str
    base_sha: str
    head_sha: str
    merge_base: str | None
    dirty: bool
    dirty_files: list[str]
    checks: list[CheckResult]
    reviewable_files: list[ChangedFile]
    exempt_files: list[ChangedFile]
    diff_stat: str
    diff_text: str
    diff_bytes: int
    zero_change_exit: bool
    bundle_markdown: str
    bundle_path: Path | None = None


def _run_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[bytes] | None:
    """Run a git command with raw UTF-8 bytes captured (never invokes a shell)."""
    try:
        return subprocess.run(
            ["git", "-C", str(cwd), *args],
            capture_output=True,
            check=False,
        )
    except OSError:
        return None


def _decode_utf8(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace")


def _validate_base_ref(ref: str) -> str:
    """Reject empty, option-like, whitespace, or control-char git refs."""
    if not isinstance(ref, str) or not ref:
        raise SweepPrepError("base ref must be a non-empty git ref")
    if ref.startswith("-"):
        raise SweepPrepError(f"invalid base ref {ref!r}: must not start with '-'")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in ref):
        raise SweepPrepError(
            f"invalid base ref {ref!r}: must not contain whitespace or control characters"
        )
    return ref


def _to_repo_rel(git_path: str, repo_subpath: str) -> tuple[str, bool]:
    """Convert a git-toplevel-relative POSIX path to a `repo_root`-relative POSIX path.

    Returns `(rel_path, inside_repo_subpath)`.
    """
    norm = git_path.lstrip("/")
    if not repo_subpath:
        return norm, True
    prefix = f"{repo_subpath}/"
    if norm.startswith(prefix):
        return norm[len(prefix) :], True
    if norm == repo_subpath:
        return ".", True
    return norm, False


def _parse_porcelain_z(raw: str, repo_subpath: str) -> list[str]:
    """Parse `git status --porcelain -z` output into deduplicated repo-relative paths."""
    tokens = raw.split("\0")
    dirty: list[str] = []
    seen: set[str] = set()
    idx = 0
    total = len(tokens)
    while idx < total:
        entry = tokens[idx]
        idx += 1
        if not entry or len(entry) < 4:
            continue
        xy = entry[:2]
        path_str = entry[3:]
        rel, _inside = _to_repo_rel(path_str, repo_subpath)
        if rel and rel not in seen:
            seen.add(rel)
            dirty.append(rel)
        # In porcelain v1 -z, rename/copy entries append an extra NUL-terminated source path.
        if "R" in xy or "C" in xy:
            if idx < total:
                idx += 1
    return dirty


def _normalize_exempt_patterns(patterns: Sequence[str]) -> tuple[str, ...]:
    out: list[str] = []
    for raw in patterns:
        norm = raw.replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        norm = norm.strip("/")
        if norm:
            out.append(norm)
    return tuple(out)


def _is_path_exempt(rel_path: str, exempt_patterns: tuple[str, ...]) -> bool:
    norm = rel_path
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.strip("/")
    if not norm:
        return False
    for ex in exempt_patterns:
        if norm == ex or norm.startswith(ex + "/"):
            return True
    return False


def _parse_diff_name_status_z(
    raw: str,
    repo_subpath: str,
    exempt_patterns: tuple[str, ...],
) -> tuple[list[ChangedFile], list[ChangedFile], list[str]]:
    """Parse `git diff --name-status -z` into `(reviewable, exempt, exempt_git_paths)`."""
    tokens = raw.split("\0")
    reviewable: list[ChangedFile] = []
    exempt: list[ChangedFile] = []
    reviewable_git_paths: set[str] = set()
    exempt_git_candidates: list[str] = []

    idx = 0
    total = len(tokens)
    while idx < total:
        status = tokens[idx]
        idx += 1
        if not status:
            continue
        if status[0] in {"R", "C"}:
            if idx + 1 >= total:
                break
            old_git = tokens[idx]
            new_git = tokens[idx + 1]
            idx += 2
            old_rel, old_inside = _to_repo_rel(old_git, repo_subpath)
            new_rel, new_inside = _to_repo_rel(new_git, repo_subpath)
            is_exempt = (
                old_inside
                and new_inside
                and _is_path_exempt(old_rel, exempt_patterns)
                and _is_path_exempt(new_rel, exempt_patterns)
            )
            cf = ChangedFile(status=status, path=new_rel, old_path=old_rel, exempt=is_exempt)
            if is_exempt:
                exempt.append(cf)
                exempt_git_candidates.extend((old_git, new_git))
            else:
                reviewable.append(cf)
                reviewable_git_paths.add(old_git)
                reviewable_git_paths.add(new_git)
        else:
            if idx >= total:
                break
            git_path = tokens[idx]
            idx += 1
            rel, inside = _to_repo_rel(git_path, repo_subpath)
            is_exempt = inside and _is_path_exempt(rel, exempt_patterns)
            cf = ChangedFile(status=status, path=rel, old_path=None, exempt=is_exempt)
            if is_exempt:
                exempt.append(cf)
                exempt_git_candidates.append(git_path)
            else:
                reviewable.append(cf)
                reviewable_git_paths.add(git_path)

    exempt_git_paths: list[str] = []
    seen_exempt: set[str] = set()
    for p in exempt_git_candidates:
        if p not in reviewable_git_paths and p not in seen_exempt:
            seen_exempt.add(p)
            exempt_git_paths.append(p)

    return reviewable, exempt, exempt_git_paths


def _check_doc_readers(repo_root: Path, cfg: WorkflowConfig) -> CheckResult:
    if not cfg.tests.check_doc_readers:
        if cfg.mode == "project":
            return CheckResult(
                "tests_parity",
                "PASS",
                "disabled by config (bar.require_tests_doc_parity = false, tests.check_doc_readers = false)",
            )
        return CheckResult(
            "tests_parity",
            "PASS",
            "skipped (tests.check_doc_readers = false)",
        )
    parse_errors: list[str] = []
    doc_readers = find_doc_reader_tests(
        repo_root,
        test_roots=cfg.tests.roots,
        ignore_globs=cfg.tests.ignore_globs,
        parse_errors=parse_errors,
    )
    if doc_readers or parse_errors:
        parts: list[str] = []
        if doc_readers:
            parts.append(f"doc_readers={len(doc_readers)}")
        if parse_errors:
            parts.append(f"parse_errors={len(parse_errors)}")
        return CheckResult("tests_parity", "FAIL", ", ".join(parts))
    if cfg.mode == "project":
        return CheckResult(
            "tests_parity",
            "PASS",
            "0 doc-reader violations (tests parity disabled)",
        )
    return CheckResult("tests_parity", "PASS", "0 doc-reader violations in global mode")


def _run_pre_sweep_checks(
    repo_root: Path,
    cfg: WorkflowConfig,
    *,
    branch: str,
    effective_base: str,
    dirty: bool,
    dirty_files: list[str],
    disk_usage_fn: Callable[[Path], Any] | None = None,
) -> list[CheckResult]:
    checks: list[CheckResult] = [
        _check_disk_space(repo_root, cfg, disk_usage_fn=disk_usage_fn),
    ]

    if cfg.mode == "project":
        shared_cfg = load_config(repo_root, include_local=False, include_user=False)
        checks.append(
            _check_repo_sync(
                repo_root,
                loaded_cfg=shared_cfg,
                config_error=None,
                mode=cfg.mode,
            )
        )
        if cfg.bar.require_tests_doc_parity:
            checks.append(_check_tests_parity(repo_root, cfg))
        else:
            checks.append(_check_doc_readers(repo_root, cfg))
    else:
        checks.append(
            CheckResult(
                "repo_sync",
                "PASS",
                f"skipped (global mode — no {CONFIG_FILENAME})",
            )
        )
        checks.append(_check_doc_readers(repo_root, cfg))

    checks.append(_check_git_hygiene(repo_root, cfg))

    if not dirty:
        checks.append(CheckResult("working_tree", "PASS", "working tree is clean"))
    else:
        checks.append(
            CheckResult(
                "working_tree",
                "WARN",
                f"{len(dirty_files)} uncommitted/untracked path(s) — checkpoint-commit before freezing review",
            )
        )

    normalized_base = effective_base.removeprefix("refs/heads/")
    if branch == normalized_base or branch == cfg.git.default_branch:
        checks.append(
            CheckResult(
                "branch_target",
                "WARN",
                f"currently on base/default branch '{branch}' — work on a feature branch",
            )
        )
    else:
        branch_label = "detached HEAD" if branch == "HEAD" else f"feature branch '{branch}'"
        checks.append(
            CheckResult(
                "branch_target",
                "PASS",
                f"{branch_label} against '{effective_base}'",
            )
        )

    return checks


def _sanitize_inline_control_chars(value: str) -> str:
    out: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch == "\r":
            out.append("\\r")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    return "".join(out)


def _render_inline_code(value: str) -> str:
    """Render `value` as a safe CommonMark §6.1 inline code span."""
    sanitized = _sanitize_inline_control_chars(value)
    max_run = max((len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(sanitized)), default=0)
    delim = "`" * (max_run + 1)
    needs_space_pad = sanitized.startswith("`") or sanitized.endswith("`") or (
        sanitized.startswith(" ")
        and sanitized.endswith(" ")
        and sanitized.strip(" ") != ""
    )
    if needs_space_pad:
        return f"{delim} {sanitized} {delim}"
    return f"{delim}{sanitized}{delim}"


def _escape_md_cell(value: str) -> str:
    sanitized = _sanitize_inline_control_chars(value)
    return _PIPE_ESCAPE_RE.sub(lambda m: ("\\" * (2 * len(m.group(1)) + 1)) + "|", sanitized)


def _safe_backtick_fence(content: str) -> str:
    max_run = max((len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(content)), default=0)
    return "`" * max(3, max_run + 1)


def _render_fenced_block(content: str, lang: str) -> str:
    fence = _safe_backtick_fence(content)
    body = content if content.endswith("\n") else f"{content}\n"
    return f"{fence}{lang}\n{body}{fence}"


def _format_changed_file_bullet(cf: ChangedFile) -> str:
    status_code = _render_inline_code(cf.status)
    if cf.old_path is not None:
        return (
            f"- {status_code} {_render_inline_code(cf.old_path)} "
            f"-> {_render_inline_code(cf.path)}"
        )
    return f"- {status_code} {_render_inline_code(cf.path)}"


def render_handoff_bundle(
    *,
    mode: str,
    branch: str,
    base_ref: str,
    base_sha: str,
    head_sha: str,
    merge_base: str | None,
    dirty: bool,
    dirty_files: Sequence[str],
    checks: Sequence[CheckResult],
    skip_checks: bool,
    reviewable_files: Sequence[ChangedFile],
    exempt_files: Sequence[ChangedFile],
    diff_stat: str,
    diff_text: str,
    zero_change_exit: bool,
) -> str:
    """Render the self-contained Frozen Review Handoff Bundle Markdown document."""
    wt_label = "clean" if not dirty else f"dirty ({len(dirty_files)} paths)"
    lines: list[str] = [
        "# Frozen Review Handoff Bundle",
        "",
        "> Do not attempt to read .git/; the complete frozen diff is provided below.",
        "",
        f"- **Mode:** {_render_inline_code(mode)}",
        f"- **Branch:** {_render_inline_code(branch)}",
        f"- **Base:** {_render_inline_code(base_ref)} at {_render_inline_code(base_sha)}",
        f"- **HEAD:** {_render_inline_code(head_sha)}",
        (
            f"- **Merge-Base:** {_render_inline_code(merge_base)}"
            if merge_base
            else "- **Merge-Base:** `none`"
        ),
        f"- **Working Tree:** {wt_label}",
        f"- **Zero-Change Exit:** {'yes' if zero_change_exit else 'no'}",
        "",
        "## Pre-Sweep Verification",
        "",
    ]

    if skip_checks:
        lines.append("_Checks skipped via `--skip-checks`._")
    else:
        lines.append("| Status | Check | Detail |")
        lines.append("| --- | --- | --- |")
        for chk in checks:
            lines.append(
                f"| {_escape_md_cell(chk.status)} | {_escape_md_cell(_render_inline_code(chk.name))} "
                f"| {_escape_md_cell(chk.detail)} |"
            )

    lines.extend(
        [
            "",
            "## Changed Files",
            "",
            f"### Reviewable Files ({len(reviewable_files)})",
            "",
        ]
    )
    if reviewable_files:
        lines.extend(_format_changed_file_bullet(cf) for cf in reviewable_files)
    else:
        lines.append("_None._")

    lines.extend(
        [
            "",
            f"### Exempt Files ({len(exempt_files)})",
            "",
        ]
    )
    if exempt_files:
        lines.extend(_format_changed_file_bullet(cf) for cf in exempt_files)
    else:
        lines.append("_None._")

    lines.extend(["", "## Diff Stat", ""])
    if diff_stat:
        lines.append(_render_fenced_block(diff_stat, "text"))
    else:
        lines.append("_No non-exempt changes._")

    lines.extend(["", "## Full Frozen Diff", ""])
    if zero_change_exit or not diff_text:
        lines.append("_No non-exempt changes (zero-change exit)._")
    else:
        lines.append(_render_fenced_block(diff_text, "diff"))

    lines.append("")
    return "\n".join(lines)


def _is_symlink_or_junction(path: Path) -> bool:
    return path.is_symlink() or (
        hasattr(os.path, "isjunction") and bool(os.path.isjunction(path))
    )


def _find_repo_ancestor(path: Path, resolved_repo: Path) -> Path | None:
    if path.is_relative_to(resolved_repo):
        return resolved_repo
    for anc in (path, *path.parents):
        try:
            if _is_symlink_or_junction(anc):
                continue
            if os.path.samefile(anc, resolved_repo):
                return anc
        except OSError:
            continue
    return None


def _split_walk_anchor(path: Path, default_base: Path) -> tuple[Path, tuple[str, ...]]:
    if path.is_absolute():
        return Path(path.anchor), path.parts[1:]
    if os.name == "nt" and (path.drive or path.root):
        if path.drive:
            drive_cwd = Path(
                _strip_win_extended_prefix(
                    str(resolve_path_strict_cycles(Path(os.path.abspath(path.drive))))
                )
            )
            return drive_cwd, path.parts[1:]
        return Path(default_base.drive + path.root), path.parts[1:]
    return default_base, path.parts


def _write_bundle_safely(out_path: Path | str, repo_root: Path, bundle_markdown: str) -> Path:
    """Safely write `bundle_markdown` to `out_path`, rejecting symlinks and repo escapes."""
    if isinstance(out_path, str) and not out_path.strip():
        raise SweepPrepError("output path must be non-empty")

    raw_out = Path(_strip_win_extended_prefix(str(Path(out_path).expanduser())))
    try:
        resolved_repo = Path(
            _strip_win_extended_prefix(str(resolve_path_strict_cycles(repo_root)))
        )
    except (OSError, RuntimeError) as exc:
        raise SweepPrepError(f"unable to resolve repository root {repo_root}: {exc}") from exc

    try:
        cwd_resolved = Path(
            _strip_win_extended_prefix(str(resolve_path_strict_cycles(Path.cwd())))
        )
        current, initial_parts = _split_walk_anchor(raw_out, cwd_resolved)
    except (OSError, RuntimeError) as exc:
        raise SweepPrepError(f"unable to resolve output path {raw_out}: {exc}") from exc

    pending: deque[str] = deque(initial_parts)
    symlink_hops = 0

    while pending:
        part = pending.popleft()
        if part in {"", "."}:
            continue
        if part == "..":
            try:
                cur_st = os.stat(current)
            except (FileNotFoundError, NotADirectoryError) as exc:
                raise SweepPrepError(
                    f"cannot traverse parent '..' from non-directory path: {current}"
                ) from exc
            except OSError as exc:
                raise SweepPrepError(f"unable to inspect output path {current}: {exc}") from exc
            if not stat.S_ISDIR(cur_st.st_mode):
                raise SweepPrepError(
                    f"cannot traverse parent '..' from non-directory path: {current}"
                )
            current = current.parent
            continue

        try:
            cur_st = os.stat(current)
        except FileNotFoundError:
            cur_st = None
        except NotADirectoryError as exc:
            raise SweepPrepError(f"path component is not a directory: {current}") from exc
        except OSError as exc:
            raise SweepPrepError(f"unable to inspect output path {current}: {exc}") from exc
        if cur_st is not None and not stat.S_ISDIR(cur_st.st_mode):
            raise SweepPrepError(f"path component is not a directory: {current}")

        candidate = current / part
        try:
            is_link = _is_symlink_or_junction(candidate)
        except OSError as exc:
            raise SweepPrepError(f"unable to inspect output path {candidate}: {exc}") from exc

        inside_repo = _find_repo_ancestor(current, resolved_repo) is not None
        is_final_leaf = not any(p not in {"", "."} for p in pending)

        if is_link:
            if inside_repo:
                raise SweepPrepError(
                    f"refusing to traverse or write through symlink inside repository: {candidate}"
                )
            if is_final_leaf:
                raise SweepPrepError(f"refusing to write bundle through symlink: {candidate}")

            try:
                link_st = os.stat(candidate)
            except OSError as exc:
                if _is_symlink_loop_error(exc):
                    raise SweepPrepError(
                        f"symlink loop detected in output path: {out_path}"
                    ) from exc
                if isinstance(exc, (FileNotFoundError, NotADirectoryError)):
                    raise SweepPrepError(
                        f"refusing to traverse dangling or non-directory symlink: {candidate}"
                    ) from exc
                raise SweepPrepError(f"unable to inspect symlink {candidate}: {exc}") from exc
            if not stat.S_ISDIR(link_st.st_mode):
                raise SweepPrepError(
                    f"refusing to traverse dangling or non-directory symlink: {candidate}"
                )

            symlink_hops += 1
            if symlink_hops > _MAX_SYMLINK_HOPS:
                raise SweepPrepError(f"symlink loop detected in output path: {out_path}")

            try:
                raw_target = _strip_win_extended_prefix(os.readlink(candidate))
                target_path = Path(raw_target)
                target_base, target_parts = _split_walk_anchor(target_path, current)
            except (OSError, RuntimeError) as exc:
                raise SweepPrepError(f"unable to resolve symlink {candidate}: {exc}") from exc

            current = target_base
            pending.extendleft(reversed(target_parts))
            continue

        try:
            current = Path(_strip_win_extended_prefix(str(candidate.resolve(strict=True))))
        except (OSError, RuntimeError):
            current = candidate

    try:
        if _is_symlink_or_junction(current):
            raise SweepPrepError(f"refusing to write bundle through symlink: {current}")
        if current.is_dir():
            raise SweepPrepError(
                f"output path must be a regular file, not a directory: {current}"
            )
        if current.exists() and not current.is_file():
            raise SweepPrepError(f"output path must be a regular file: {current}")
    except SweepPrepError:
        raise
    except OSError as exc:
        raise SweepPrepError(f"unable to inspect output path {current}: {exc}") from exc

    matched_repo_anc = _find_repo_ancestor(current, resolved_repo)
    if matched_repo_anc is not None:
        current = resolved_repo / current.relative_to(matched_repo_anc)
        try:
            current = assert_contained_path(current, resolved_repo, allow_symlinks=False)
        except ConfigError as exc:
            raise SweepPrepError(str(exc)) from exc

    try:
        current.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write_text(current, bundle_markdown)
    except OSError as exc:
        raise SweepPrepError(f"unable to write bundle to {current}: {exc}") from exc

    return current


def prepare_sweep(
    repo_root: Path,
    *,
    base_ref: str | None = None,
    out_path: Path | str | None = None,
    skip_checks: bool = False,
    home_dir: Path | None = None,
    disk_usage_fn: Callable[[Path], Any] | None = None,
) -> SweepPrepReport:
    """Run pre-sweep checks and build a frozen diff handoff bundle for `repo_root`."""
    raw_repo = Path(repo_root).expanduser()
    try:
        root = resolve_path_strict_cycles(raw_repo)
    except (OSError, RuntimeError) as exc:
        raise SweepPrepError(f"unable to resolve repository directory {repo_root}: {exc}") from exc
    if not root.exists():
        raise SweepPrepError(f"repository directory does not exist: {repo_root}")
    if not root.is_dir():
        raise SweepPrepError(f"repository path is not a directory: {root}")

    resolved_home = (
        resolve_path_strict_cycles(Path(home_dir).expanduser()) if home_dir is not None else None
    )
    cfg, _sources = resolve_config_with_sources(root, home_dir=resolved_home)
    if cfg.mode == "excluded":
        raise SweepPrepError(
            "directory is excluded by user config (projectless.exclude_paths)"
        )

    toplevel_proc = _run_git(root, "rev-parse", "--show-toplevel")
    if toplevel_proc is None or toplevel_proc.returncode != 0:
        raise SweepPrepError("not a git repository")
    toplevel_str = _decode_utf8(toplevel_proc.stdout).strip()
    if not toplevel_str:
        raise SweepPrepError("not a git repository")
    try:
        git_toplevel = resolve_path_strict_cycles(Path(toplevel_str))
    except (OSError, RuntimeError) as exc:
        raise SweepPrepError(f"unable to resolve git toplevel {toplevel_str}: {exc}") from exc

    try:
        rel_sub = root.relative_to(git_toplevel)
    except ValueError as exc:
        raise SweepPrepError(
            f"repository path {root} is outside git worktree {git_toplevel}"
        ) from exc
    repo_subpath = "" if rel_sub == Path(".") else rel_sub.as_posix()
    scope = f":(literal){repo_subpath}" if repo_subpath else "."

    effective_base = _validate_base_ref(
        base_ref if base_ref is not None else cfg.git.default_branch
    )

    head_proc = _run_git(git_toplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
    if head_proc is None or head_proc.returncode != 0 or not _decode_utf8(head_proc.stdout).strip():
        raise SweepPrepError("HEAD has no commits yet")
    head_sha = _decode_utf8(head_proc.stdout).strip()
    if not _OID_HEX_RE.fullmatch(head_sha):
        raise SweepPrepError(f"unexpected HEAD commit OID: {head_sha!r}")

    base_proc = _run_git(
        git_toplevel, "rev-parse", "--verify", "--quiet", f"{effective_base}^{{commit}}"
    )
    if base_proc is None or base_proc.returncode != 0 or not _decode_utf8(base_proc.stdout).strip():
        raise SweepPrepError(
            f"base ref {effective_base!r} could not be resolved; pass --base <ref>"
        )
    base_sha = _decode_utf8(base_proc.stdout).strip()
    if not _OID_HEX_RE.fullmatch(base_sha):
        raise SweepPrepError(
            f"unexpected base commit OID for {effective_base!r}: {base_sha!r}"
        )

    branch_proc = _run_git(git_toplevel, "rev-parse", "--abbrev-ref", "HEAD")
    branch = (
        _decode_utf8(branch_proc.stdout).strip()
        if branch_proc is not None and branch_proc.returncode == 0
        else "HEAD"
    ) or "HEAD"

    mb_proc = _run_git(git_toplevel, "merge-base", base_sha, head_sha)
    merge_base: str | None = None
    if mb_proc is not None and mb_proc.returncode == 0:
        mb_text = _decode_utf8(mb_proc.stdout).strip()
        if mb_text and _OID_HEX_RE.fullmatch(mb_text):
            merge_base = mb_text

    status_proc = _run_git(
        git_toplevel,
        "-c",
        "core.quotepath=false",
        "status",
        "--porcelain",
        "-z",
        "--",
        scope,
    )
    if status_proc is None or status_proc.returncode != 0:
        err_msg = _decode_utf8(status_proc.stderr).strip() if status_proc is not None else "git unavailable"
        raise SweepPrepError(f"unable to inspect git working tree status: {err_msg}")
    dirty_files = _parse_porcelain_z(_decode_utf8(status_proc.stdout), repo_subpath)
    dirty = bool(dirty_files)

    if skip_checks:
        checks: list[CheckResult] = []
        ok = True
    else:
        checks = _run_pre_sweep_checks(
            root,
            cfg,
            branch=branch,
            effective_base=effective_base,
            dirty=dirty,
            dirty_files=dirty_files,
            disk_usage_fn=disk_usage_fn,
        )
        ok = not has_failures(checks)

    diff_range = f"{base_sha}..{head_sha}"
    name_status_proc = _run_git(
        git_toplevel,
        "-c",
        "core.quotepath=false",
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--name-status",
        "-z",
        diff_range,
        "--",
        scope,
    )
    if name_status_proc is None or name_status_proc.returncode != 0:
        err_msg = (
            _decode_utf8(name_status_proc.stderr).strip()
            if name_status_proc is not None
            else "git unavailable"
        )
        raise SweepPrepError(f"unable to list changed files: {err_msg}")

    exempt_patterns = _normalize_exempt_patterns(cfg.bar.exempt_review_files)
    reviewable_files, exempt_files, exempt_git_paths = _parse_diff_name_status_z(
        _decode_utf8(name_status_proc.stdout),
        repo_subpath,
        exempt_patterns,
    )

    if not reviewable_files:
        diff_stat = ""
        diff_text = ""
        diff_bytes = 0
        zero_change_exit = True
    else:
        zero_change_exit = False
        pathspecs = ["--", scope, *(f":(exclude,literal){p}" for p in exempt_git_paths)]

        stat_proc = _run_git(
            git_toplevel,
            "-c",
            "core.quotepath=false",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--stat",
            diff_range,
            *pathspecs,
        )
        if stat_proc is None or stat_proc.returncode != 0:
            err_msg = (
                _decode_utf8(stat_proc.stderr).strip()
                if stat_proc is not None
                else "git unavailable"
            )
            raise SweepPrepError(f"unable to generate diff stat: {err_msg}")
        diff_stat = _decode_utf8(stat_proc.stdout).rstrip("\r\n")

        diff_proc = _run_git(
            git_toplevel,
            "-c",
            "core.quotepath=false",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            diff_range,
            *pathspecs,
        )
        if diff_proc is None or diff_proc.returncode != 0:
            err_msg = (
                _decode_utf8(diff_proc.stderr).strip()
                if diff_proc is not None
                else "git unavailable"
            )
            raise SweepPrepError(f"unable to generate frozen diff: {err_msg}")
        diff_text = _decode_utf8(diff_proc.stdout)
        diff_bytes = len(diff_text.encode("utf-8"))

    bundle_markdown = render_handoff_bundle(
        mode=cfg.mode,
        branch=branch,
        base_ref=effective_base,
        base_sha=base_sha,
        head_sha=head_sha,
        merge_base=merge_base,
        dirty=dirty,
        dirty_files=dirty_files,
        checks=checks,
        skip_checks=skip_checks,
        reviewable_files=reviewable_files,
        exempt_files=exempt_files,
        diff_stat=diff_stat,
        diff_text=diff_text,
        zero_change_exit=zero_change_exit,
    )

    bundle_path: Path | None = None
    if out_path is not None:
        bundle_path = _write_bundle_safely(out_path, root, bundle_markdown)

    return SweepPrepReport(
        ok=ok,
        mode=cfg.mode,
        repo_root=root,
        git_toplevel=git_toplevel,
        branch=branch,
        base_ref=effective_base,
        base_sha=base_sha,
        head_sha=head_sha,
        merge_base=merge_base,
        dirty=dirty,
        dirty_files=dirty_files,
        checks=checks,
        reviewable_files=reviewable_files,
        exempt_files=exempt_files,
        diff_stat=diff_stat,
        diff_text=diff_text,
        diff_bytes=diff_bytes,
        zero_change_exit=zero_change_exit,
        bundle_markdown=bundle_markdown,
        bundle_path=bundle_path,
    )
