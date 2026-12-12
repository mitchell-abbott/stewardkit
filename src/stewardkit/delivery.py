"""Delivery preflight gate verification (`check-delivery`) and safe ephemeral cleanup (`cleanup`)."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import fnmatch
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
from typing import Any

from stewardkit._git_utils import (
    _decode_utf8,
    _parse_porcelain_z,
    _run_git,
    _validate_git_ref,
)
from stewardkit.check_bar import (
    CheckBarError,
    _check_no_test_figures_gate,
    _check_protected_files,
)
from stewardkit.config import (
    CONFIG_FILENAME,
    ConfigError,
    _is_symlink_or_junction,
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
from stewardkit.sweep_prep import _check_doc_readers

GhRunner = Callable[[Sequence[str], Path], subprocess.CompletedProcess[str] | None]

_GH_PR_VIEW_CMD: tuple[str, ...] = (
    "gh",
    "pr",
    "view",
    "--json",
    "number,state,baseRefName,mergeStateStatus,statusCheckRollup",
)
_GH_TIMEOUT_SEC = 15.0

_CI_FAIL_STATES: frozenset[str] = frozenset(
    {
        "FAILURE",
        "ERROR",
        "CANCELLED",
        "TIMED_OUT",
        "ACTION_REQUIRED",
        "STARTUP_FAILURE",
        "STALE",
    }
)
_CI_PENDING_STATES: frozenset[str] = frozenset(
    {
        "PENDING",
        "QUEUED",
        "IN_PROGRESS",
        "EXPECTED",
        "WAITING",
        "REQUESTED",
    }
)
_CI_PASS_STATES: frozenset[str] = frozenset({"SUCCESS", "NEUTRAL", "SKIPPED"})

_REPO_CLEANUP_EXACT: frozenset[str] = frozenset({".pytest_cache"})
_REPO_CLEANUP_PREFIXES: tuple[str, ...] = ("pytest-of-", "tmp_pytest", ".stewardkit-tmp")
_SCRATCH_CLEANUP_PATTERNS: tuple[str, ...] = (
    "pytest*",
    "handoff_*.md",
    "sk_*",
    "xdg_*",
    "pr*_body.md",
)


class DeliveryError(RuntimeError):
    """Raised when `check_delivery` or `cleanup_artifacts` cannot safely execute."""


@dataclass
class DeliveryCheckReport:
    """Structured preflight report returned by `check_delivery`."""

    ok: bool
    mode: str
    repo_root: Path
    git_toplevel: Path
    branch: str
    base_ref: str
    delivery_mode: str
    merge_strategy: str
    dirty: bool
    dirty_files: list[str]
    checks: list[CheckResult]
    pr_number: int | None = None
    pr_state: str | None = None
    pr_base_ref: str | None = None
    pr_merge_state: str | None = None


@dataclass(frozen=True)
class CleanupItem:
    """One ephemeral artifact evaluated, removed, or safely skipped by `cleanup_artifacts`."""

    path: Path
    scope: str  # "repo" or "scratch"
    kind: str  # "dir" | "file" | "symlink" | "other"
    action: str  # "removed" | "would_remove" | "skipped"
    detail: str = ""


@dataclass
class CleanupReport:
    """Structured report returned by `cleanup_artifacts`."""

    ok: bool
    repo_root: Path
    scratch_dir: Path | None
    dry_run: bool
    items: list[CleanupItem]
    removed_count: int
    skipped_count: int


def _compact_error_text(raw: str, *, max_len: int = 160) -> str:
    collapsed = " ".join(raw.split())
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 3].rstrip() + "..."


def _default_gh_runner(cmd: Sequence[str], cwd: Path) -> subprocess.CompletedProcess[str] | None:
    if shutil.which("gh") is None:
        return None
    return subprocess.run(
        list(cmd),
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=_GH_TIMEOUT_SEC,
        shell=False,
        check=False,
    )


def _classify_status_rollup(
    rollup: Sequence[Any],
) -> tuple[list[str], list[str], list[str]]:
    """Partition GitHub `statusCheckRollup` entries into `(passed, pending, failing)` names."""
    passed: list[str] = []
    pending: list[str] = []
    failing: list[str] = []

    for item in rollup:
        if not isinstance(item, dict):
            continue
        typename = str(item.get("__typename") or "").strip()
        is_status_context = typename == "StatusContext" or (
            "state" in item and "status" not in item and "conclusion" not in item
        )
        if is_status_context:
            name = str(item.get("context") or item.get("name") or "(unnamed status)").strip()
            state_val = str(item.get("state") or "").strip().upper()
            if state_val in _CI_FAIL_STATES:
                failing.append(name)
            elif state_val in _CI_PENDING_STATES or not state_val:
                pending.append(name)
            elif state_val in _CI_PASS_STATES:
                passed.append(name)
            else:
                failing.append(f"{name} ({state_val})")
        else:
            name = str(
                item.get("name") or item.get("workflowName") or "(unnamed check)"
            ).strip()
            status_val = str(item.get("status") or "").strip().upper()
            conclusion_val = str(item.get("conclusion") or "").strip().upper()
            if conclusion_val in _CI_FAIL_STATES:
                failing.append(name)
            elif status_val != "COMPLETED":
                pending.append(name)
            elif conclusion_val in _CI_PASS_STATES:
                passed.append(name)
            elif conclusion_val in _CI_PENDING_STATES or not conclusion_val:
                pending.append(name)
            else:
                failing.append(f"{name} ({conclusion_val})")

    return passed, pending, failing


def _check_pr_ci_checks(
    root: Path,
    *,
    branch: str,
    effective_base: str,
    delivery_mode: str,
    skip_ci: bool,
    gh_runner: GhRunner | None,
) -> tuple[CheckResult, int | None, str | None, str | None, str | None]:
    if skip_ci:
        return CheckResult("ci_checks", "PASS", "skipped via --skip-ci"), None, None, None, None
    if delivery_mode != "pull-request":
        return (
            CheckResult(
                "ci_checks",
                "PASS",
                f"not applicable (delivery_mode = {delivery_mode})",
            ),
            None,
            None,
            None,
            None,
        )

    runner = gh_runner if gh_runner is not None else _default_gh_runner
    try:
        proc = runner(_GH_PR_VIEW_CMD, root)
    except subprocess.TimeoutExpired:
        return (
            CheckResult(
                "ci_checks",
                "WARN",
                f"gh pr view timed out after {int(_GH_TIMEOUT_SEC)}s — verify PR CI/status checks manually",
            ),
            None,
            None,
            None,
            None,
        )
    except FileNotFoundError:
        return (
            CheckResult(
                "ci_checks",
                "WARN",
                "gh CLI not installed — verify PR CI/status checks manually",
            ),
            None,
            None,
            None,
            None,
        )
    except OSError as exc:
        return (
            CheckResult(
                "ci_checks",
                "WARN",
                f"unable to run gh pr view: {_compact_error_text(str(exc))}",
            ),
            None,
            None,
            None,
            None,
        )

    if proc is None:
        return (
            CheckResult(
                "ci_checks",
                "WARN",
                "gh CLI not installed — verify PR CI/status checks manually",
            ),
            None,
            None,
            None,
            None,
        )

    stdout_text = proc.stdout or ""
    stderr_text = proc.stderr or ""
    normalized_base = effective_base.removeprefix("refs/heads/")

    if proc.returncode != 0:
        combined = f"{stderr_text}\n{stdout_text}".strip()
        if not combined or "no pull requests found" in combined.lower():
            return (
                CheckResult(
                    "ci_checks",
                    "WARN",
                    f"no open PR found for branch '{branch}' — open PR targeting '{normalized_base}' before merging",
                ),
                None,
                None,
                None,
                None,
            )
        return (
            CheckResult(
                "ci_checks",
                "WARN",
                f"gh pr view failed (exit {proc.returncode}): {_compact_error_text(combined)}",
            ),
            None,
            None,
            None,
            None,
        )

    if not stdout_text.strip():
        return (
            CheckResult(
                "ci_checks",
                "WARN",
                f"no open PR found for branch '{branch}' — open PR targeting '{normalized_base}' before merging",
            ),
            None,
            None,
            None,
            None,
        )

    try:
        payload = json.loads(stdout_text)
    except json.JSONDecodeError as exc:
        return (
            CheckResult(
                "ci_checks",
                "WARN",
                f"gh pr view returned invalid JSON ({_compact_error_text(str(exc))}) — verify CI checks manually",
            ),
            None,
            None,
            None,
            None,
        )

    if not isinstance(payload, dict):
        return (
            CheckResult(
                "ci_checks",
                "WARN",
                "gh pr view returned unexpected JSON payload — verify CI checks manually",
            ),
            None,
            None,
            None,
            None,
        )

    raw_number = payload.get("number")
    pr_number = (
        raw_number
        if isinstance(raw_number, int) and not isinstance(raw_number, bool)
        else None
    )
    raw_state = payload.get("state")
    pr_state = str(raw_state).strip() if isinstance(raw_state, str) and raw_state.strip() else None
    raw_base = payload.get("baseRefName")
    pr_base_ref = str(raw_base).strip() if isinstance(raw_base, str) and raw_base.strip() else None
    raw_merge = payload.get("mergeStateStatus")
    pr_merge_state = (
        str(raw_merge).strip() if isinstance(raw_merge, str) and raw_merge.strip() else None
    )

    raw_rollup = payload.get("statusCheckRollup")
    rollup_list = raw_rollup if isinstance(raw_rollup, list) else []
    passed, pending, failing = _classify_status_rollup(rollup_list)

    pr_label = f"PR #{pr_number}" if pr_number is not None else "PR"
    if failing:
        return (
            CheckResult(
                "ci_checks",
                "FAIL",
                f"{pr_label} has {len(failing)} failing check(s): {', '.join(failing)}",
            ),
            pr_number,
            pr_state,
            pr_base_ref,
            pr_merge_state,
        )
    if pending:
        return (
            CheckResult(
                "ci_checks",
                "FAIL",
                f"{pr_label} has {len(pending)} pending check(s): {', '.join(pending)} "
                "— wait for required checks to pass before merging",
            ),
            pr_number,
            pr_state,
            pr_base_ref,
            pr_merge_state,
        )
    if pr_base_ref and pr_base_ref != normalized_base:
        return (
            CheckResult(
                "ci_checks",
                "WARN",
                f"{pr_label} targets base branch '{pr_base_ref}' instead of '{normalized_base}' "
                f"({len(passed)} check(s) passed)",
            ),
            pr_number,
            pr_state,
            pr_base_ref,
            pr_merge_state,
        )
    return (
        CheckResult(
            "ci_checks",
            "PASS",
            f"{pr_label} checks green ({len(passed)} passed)",
        ),
        pr_number,
        pr_state,
        pr_base_ref,
        pr_merge_state,
    )


def check_delivery(
    repo_root: Path,
    *,
    base_ref: str | None = None,
    skip_ci: bool = False,
    allow_protected: bool = False,
    home_dir: Path | None = None,
    disk_usage_fn: Callable[[Path], Any] | None = None,
    gh_runner: GhRunner | None = None,
) -> DeliveryCheckReport:
    """Run deterministic Step 6 pre-delivery gates for `repo_root`."""
    raw_repo = Path(repo_root).expanduser()
    try:
        root = resolve_path_strict_cycles(raw_repo)
    except (OSError, RuntimeError) as exc:
        raise DeliveryError(f"unable to resolve repository directory {repo_root}: {exc}") from exc
    if not root.exists():
        raise DeliveryError(f"repository directory does not exist: {repo_root}")
    if not root.is_dir():
        raise DeliveryError(f"repository path is not a directory: {root}")

    resolved_home: Path | None = None
    if home_dir is not None:
        try:
            resolved_home = resolve_path_strict_cycles(Path(home_dir).expanduser())
        except (OSError, RuntimeError) as exc:
            raise DeliveryError(f"unable to resolve home directory {home_dir}: {exc}") from exc

    cfg, _sources = resolve_config_with_sources(root, home_dir=resolved_home)
    if cfg.mode == "excluded":
        raise DeliveryError(
            "directory is excluded by user config (projectless.exclude_paths)"
        )

    toplevel_proc = _run_git(root, "rev-parse", "--show-toplevel")
    if toplevel_proc is None or toplevel_proc.returncode != 0:
        raise DeliveryError("not a git repository")
    toplevel_str = _decode_utf8(toplevel_proc.stdout).strip()
    if not toplevel_str:
        raise DeliveryError("not a git repository")
    try:
        git_toplevel = resolve_path_strict_cycles(Path(toplevel_str))
    except (OSError, RuntimeError) as exc:
        raise DeliveryError(f"unable to resolve git toplevel {toplevel_str}: {exc}") from exc

    try:
        rel_sub = root.relative_to(git_toplevel)
    except ValueError as exc:
        raise DeliveryError(
            f"repository path {root} is outside git worktree {git_toplevel}"
        ) from exc
    repo_subpath = "" if rel_sub == Path(".") else rel_sub.as_posix()
    scope = f":(literal){repo_subpath}" if repo_subpath else "."

    effective_base = _validate_git_ref(
        base_ref if base_ref is not None else cfg.git.default_branch,
        label="base ref",
        error_cls=DeliveryError,
    )

    branch_proc = _run_git(git_toplevel, "rev-parse", "--abbrev-ref", "HEAD")
    branch = (
        _decode_utf8(branch_proc.stdout).strip()
        if branch_proc is not None and branch_proc.returncode == 0
        else "HEAD"
    ) or "HEAD"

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
        err_msg = (
            _decode_utf8(status_proc.stderr).strip()
            if status_proc is not None
            else "git unavailable"
        )
        raise DeliveryError(f"unable to inspect git working tree status: {err_msg}")
    dirty_files = _parse_porcelain_z(_decode_utf8(status_proc.stdout), repo_subpath)
    dirty = bool(dirty_files)

    checks: list[CheckResult] = []

    # 1. working_tree (FAIL if dirty)
    if not dirty:
        checks.append(CheckResult("working_tree", "PASS", "working tree is clean"))
    else:
        checks.append(
            CheckResult(
                "working_tree",
                "FAIL",
                f"{len(dirty_files)} uncommitted/untracked path(s) — commit or clean before delivery",
            )
        )

    # 2. branch_target (FAIL if on base/default branch or detached HEAD)
    normalized_base = effective_base.removeprefix("refs/heads/")
    if branch == "HEAD":
        checks.append(
            CheckResult(
                "branch_target",
                "FAIL",
                "detached HEAD — checkout a feature branch before delivery",
            )
        )
    elif branch == normalized_base or branch == cfg.git.default_branch:
        checks.append(
            CheckResult(
                "branch_target",
                "FAIL",
                f"currently on base/default branch '{branch}' — deliver from a feature branch",
            )
        )
    else:
        checks.append(
            CheckResult(
                "branch_target",
                "PASS",
                f"feature branch '{branch}' targeting '{effective_base}'",
            )
        )

    # 3. git_hygiene
    checks.append(_check_git_hygiene(root, cfg))

    # 4. repo_sync, tests_parity / doc_readers, protected_files, no_test_figures_in_docs
    if cfg.mode == "project":
        shared_cfg = load_config(root, include_local=False, include_user=False)
        checks.append(
            _check_repo_sync(
                root,
                loaded_cfg=shared_cfg,
                config_error=None,
                mode=cfg.mode,
            )
        )
        if cfg.bar.require_tests_doc_parity:
            checks.append(_check_tests_parity(root, cfg))
        else:
            checks.append(_check_doc_readers(root, cfg))
    else:
        checks.append(
            CheckResult(
                "repo_sync",
                "PASS",
                f"skipped (global mode — no {CONFIG_FILENAME})",
            )
        )
        checks.append(_check_doc_readers(root, cfg))

    try:
        prot_check, _prot_violations = _check_protected_files(
            root,
            cfg,
            explicit_base_ref=effective_base if base_ref is not None else None,
            allow_protected=allow_protected,
        )
    except CheckBarError as exc:
        raise DeliveryError(str(exc)) from exc
    checks.append(prot_check)

    fig_check, _fig_violations = _check_no_test_figures_gate(root, cfg, [])
    checks.append(fig_check)

    # 5. disk_space
    checks.append(_check_disk_space(root, cfg, disk_usage_fn=disk_usage_fn))

    # 6. ci_checks
    ci_check, pr_number, pr_state, pr_base_ref, pr_merge_state = _check_pr_ci_checks(
        root,
        branch=branch,
        effective_base=effective_base,
        delivery_mode=cfg.git.delivery_mode,
        skip_ci=skip_ci,
        gh_runner=gh_runner,
    )
    checks.append(ci_check)

    ok = not has_failures(checks)
    return DeliveryCheckReport(
        ok=ok,
        mode=cfg.mode,
        repo_root=root,
        git_toplevel=git_toplevel,
        branch=branch,
        base_ref=effective_base,
        delivery_mode=cfg.git.delivery_mode,
        merge_strategy=cfg.git.merge_strategy,
        dirty=dirty,
        dirty_files=dirty_files,
        checks=checks,
        pr_number=pr_number,
        pr_state=pr_state,
        pr_base_ref=pr_base_ref,
        pr_merge_state=pr_merge_state,
    )


def _matches_repo_cleanup_name(name: str) -> bool:
    return name in _REPO_CLEANUP_EXACT or name.startswith(_REPO_CLEANUP_PREFIXES)


def _matches_scratch_cleanup_name(name: str) -> bool:
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in _SCRATCH_CLEANUP_PATTERNS)


def _unlink_symlink_or_junction(path: Path) -> None:
    """Remove a symlink or Windows directory junction itself without touching its target."""
    try:
        os.unlink(path)
    except OSError:
        if os.name == "nt":
            os.rmdir(path)
        else:
            raise


def _safe_rmtree_no_symlinks(target: Path) -> None:
    """Iteratively remove `target` bottom-up without ever descending into symlinks or junctions."""
    if _is_symlink_or_junction(target):
        raise DeliveryError(f"refusing to delete symlink or junction root: {target}")
    st = os.lstat(target)
    if not stat.S_ISDIR(st.st_mode):
        raise DeliveryError(f"expected directory for recursive deletion: {target}")

    stack: list[tuple[Path, bool]] = [(target, False)]
    while stack:
        cur, visited = stack.pop()
        if visited:
            os.rmdir(cur)
            continue
        if _is_symlink_or_junction(cur):
            _unlink_symlink_or_junction(cur)
            continue
        stack.append((cur, True))
        with os.scandir(cur) as it:
            entries = sorted((Path(e.path) for e in it), key=lambda p: p.name)
        for child in entries:
            if _is_symlink_or_junction(child):
                # Never descend into symlinked directories or NTFS junctions; unlink the link only.
                _unlink_symlink_or_junction(child)
                continue
            child_st = os.lstat(child)
            if stat.S_ISDIR(child_st.st_mode):
                stack.append((child, False))
            else:
                os.unlink(child)


def _evaluate_and_clean_entry(
    entry: Path,
    *,
    container: Path,
    scope: str,
    dry_run: bool,
) -> CleanupItem:
    try:
        is_link = _is_symlink_or_junction(entry)
    except OSError as exc:
        return CleanupItem(
            path=entry,
            scope=scope,
            kind="other",
            action="skipped",
            detail=f"unable to inspect entry: {exc}",
        )
    if is_link:
        return CleanupItem(
            path=entry,
            scope=scope,
            kind="symlink",
            action="skipped",
            detail="symlink/junction refused",
        )

    try:
        contained = assert_contained_path(entry, container, allow_symlinks=False)
    except ConfigError as exc:
        return CleanupItem(
            path=entry,
            scope=scope,
            kind="other",
            action="skipped",
            detail=f"containment check failed: {exc}",
        )

    try:
        st = os.lstat(contained)
    except OSError as exc:
        return CleanupItem(
            path=contained,
            scope=scope,
            kind="other",
            action="skipped",
            detail=f"unable to stat entry: {exc}",
        )

    if stat.S_ISLNK(st.st_mode) or _is_symlink_or_junction(contained):
        return CleanupItem(
            path=contained,
            scope=scope,
            kind="symlink",
            action="skipped",
            detail="symlink/junction refused",
        )

    if stat.S_ISDIR(st.st_mode):
        kind = "dir"
    elif stat.S_ISREG(st.st_mode):
        kind = "file"
    else:
        return CleanupItem(
            path=contained,
            scope=scope,
            kind="other",
            action="skipped",
            detail="non-regular entry refused",
        )

    if dry_run:
        return CleanupItem(
            path=contained,
            scope=scope,
            kind=kind,
            action="would_remove",
            detail="matched allowlist (dry-run)",
        )

    if kind == "dir":
        _safe_rmtree_no_symlinks(contained)
    else:
        os.unlink(contained)
    return CleanupItem(
        path=contained,
        scope=scope,
        kind=kind,
        action="removed",
        detail="removed ephemeral artifact",
    )


def cleanup_artifacts(
    repo_root: Path,
    *,
    scratch_dir: Path | str | None = None,
    dry_run: bool = False,
    home_dir: Path | None = None,
) -> CleanupReport:
    """Safely remove allowlisted ephemeral pytest/stewardkit artifacts without following symlinks."""
    raw_repo = Path(repo_root).expanduser()
    try:
        root = resolve_path_strict_cycles(raw_repo)
    except (OSError, RuntimeError) as exc:
        raise DeliveryError(f"unable to resolve repository directory {repo_root}: {exc}") from exc
    if not root.exists():
        raise DeliveryError(f"repository directory does not exist: {repo_root}")
    if not root.is_dir():
        raise DeliveryError(f"repository path is not a directory: {root}")

    try:
        home = resolve_path_strict_cycles(
            Path(home_dir).expanduser() if home_dir is not None else Path.home()
        )
    except (OSError, RuntimeError) as exc:
        raise DeliveryError(f"unable to resolve home directory: {exc}") from exc

    resolved_scratch: Path | None = None
    if scratch_dir is not None:
        if isinstance(scratch_dir, str) and not scratch_dir.strip():
            raise DeliveryError("scratch directory path must be non-empty")
        raw_scratch = Path(scratch_dir).expanduser()
        try:
            if _is_symlink_or_junction(raw_scratch):
                raise DeliveryError(
                    f"refusing to clean symlink or junction scratch directory: {raw_scratch}"
                )
        except OSError as exc:
            raise DeliveryError(
                f"unable to inspect scratch directory {raw_scratch}: {exc}"
            ) from exc
        try:
            resolved_scratch = resolve_path_strict_cycles(raw_scratch)
        except (OSError, RuntimeError) as exc:
            raise DeliveryError(
                f"unable to resolve scratch directory {raw_scratch}: {exc}"
            ) from exc
        if not resolved_scratch.exists():
            raise DeliveryError(f"scratch directory does not exist: {raw_scratch}")
        if not resolved_scratch.is_dir():
            raise DeliveryError(f"scratch path is not a directory: {resolved_scratch}")

        is_fs_root = resolved_scratch == Path(resolved_scratch.anchor)
        if (
            is_fs_root
            or resolved_scratch == home
            or resolved_scratch == root
            or root.is_relative_to(resolved_scratch)
        ):
            raise DeliveryError(
                f"refusing to clean unsafe scratch root: {resolved_scratch}"
            )

    items: list[CleanupItem] = []

    try:
        repo_entries = sorted(root.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        raise DeliveryError(f"unable to list repository directory {root}: {exc}") from exc

    for entry in repo_entries:
        if not _matches_repo_cleanup_name(entry.name):
            continue
        items.append(
            _evaluate_and_clean_entry(
                entry,
                container=root,
                scope="repo",
                dry_run=dry_run,
            )
        )

    if resolved_scratch is not None:
        try:
            scratch_entries = sorted(resolved_scratch.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            raise DeliveryError(
                f"unable to list scratch directory {resolved_scratch}: {exc}"
            ) from exc
        for entry in scratch_entries:
            if not _matches_scratch_cleanup_name(entry.name):
                continue
            items.append(
                _evaluate_and_clean_entry(
                    entry,
                    container=resolved_scratch,
                    scope="scratch",
                    dry_run=dry_run,
                )
            )

    removed_count = sum(1 for item in items if item.action == "removed")
    skipped_count = sum(1 for item in items if item.action == "skipped")
    return CleanupReport(
        ok=True,
        repo_root=root,
        scratch_dir=resolved_scratch,
        dry_run=dry_run,
        items=items,
        removed_count=removed_count,
        skipped_count=skipped_count,
    )
