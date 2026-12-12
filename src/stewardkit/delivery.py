"""Delivery preflight gate verification (`check-delivery`) and safe ephemeral cleanup (`cleanup`)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
import fnmatch
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
from typing import Any

from stewardkit._git_utils import (
    _OID_HEX_RE,
    _decode_utf8,
    _normalize_exempt_patterns,
    _parse_porcelain_z,
    _run_git,
    _validate_git_ref,
)
from stewardkit.check_bar import (
    CheckBarError,
    _check_no_test_figures_gate,
    _check_protected_files,
    _partition_diff_paths_z,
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
from stewardkit.prescreens import PrescreenFinding, run_static_prescreens
from stewardkit.sweep_prep import _check_doc_readers

GhRunner = Callable[[Sequence[str], Path], subprocess.CompletedProcess[str] | None]

_GH_PR_VIEW_CMD: tuple[str, ...] = (
    "gh",
    "pr",
    "view",
    "--json",
    "number,state,isDraft,baseRefName,mergeStateStatus,statusCheckRollup",
)
_GH_TIMEOUT_SEC = 15.0

_SUPPORTS_DIR_FD: bool = (
    os.name != "nt"
    and hasattr(os, "O_NOFOLLOW")
    and os.open in os.supports_dir_fd
    and os.lstat in os.supports_dir_fd
    and os.unlink in os.supports_dir_fd
    and os.rmdir in os.supports_dir_fd
    and os.scandir in os.supports_fd
)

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
    prescreen_findings: list[PrescreenFinding] = field(default_factory=list)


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


def _resolve_gh_executable(
    cwd: Path,
    *,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str | None:
    """Resolve `gh` from PATH safely, skipping CWD/empty entries and repo-local binaries."""
    effective_platform = os.name if platform_name is None else platform_name
    effective_env: Mapping[str, str] = os.environ if env is None else env

    raw_path: str | None = effective_env.get("PATH")
    if raw_path is None and effective_platform == "nt":
        for k, v in effective_env.items():
            if k.upper() == "PATH":
                raw_path = v
                break

    if not raw_path:
        return None

    blocked_dirs: list[Path] = []
    for candidate_dir in (cwd, Path.cwd()):
        try:
            blocked_dirs.append(resolve_path_strict_cycles(candidate_dir))
        except (OSError, RuntimeError):
            blocked_dirs.append(candidate_dir.absolute())

    if os.name == "nt":
        sep = ";"
    elif effective_platform == "nt" and ";" in raw_path and os.pathsep not in raw_path:
        sep = ";"
    else:
        sep = os.pathsep

    candidate_names: list[str]
    if effective_platform == "nt":
        raw_pathext: str | None = effective_env.get("PATHEXT")
        if raw_pathext is None:
            for k, v in effective_env.items():
                if k.upper() == "PATHEXT":
                    raw_pathext = v
                    break
        pathext_str = raw_pathext if raw_pathext is not None else ".COM;.EXE;.BAT;.CMD"
        exts: list[str] = []
        for raw_ext in pathext_str.split(";"):
            ext = raw_ext.strip()
            if not ext:
                continue
            if not ext.startswith("."):
                ext = f".{ext}"
            exts.append(ext)
        if not exts:
            exts = [".COM", ".EXE", ".BAT", ".CMD"]
        seen_names: set[str] = set()
        candidate_names = []
        for ext in exts:
            for variant in (f"gh{ext.lower()}", f"gh{ext}"):
                if variant not in seen_names:
                    seen_names.add(variant)
                    candidate_names.append(variant)
    else:
        candidate_names = ["gh"]

    for raw_entry in raw_path.split(sep):
        cleaned = raw_entry.strip().strip('"').strip()
        if cleaned in {"", ".", "./", ".\\"}:
            continue

        dir_path = Path(cleaned)
        try:
            resolved_dir = resolve_path_strict_cycles(dir_path)
            resolved_dir_parent = resolve_path_strict_cycles(dir_path.parent)
        except (OSError, RuntimeError):
            continue
        if any(
            resolved_dir.is_relative_to(b) or resolved_dir_parent.is_relative_to(b)
            for b in blocked_dirs
        ):
            continue
        if not resolved_dir.is_dir():
            continue

        for name in candidate_names:
            cand = dir_path / name
            try:
                st = cand.stat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if effective_platform != "nt" and not os.access(cand, os.F_OK | os.X_OK):
                continue
            try:
                resolved_cand = resolve_path_strict_cycles(cand)
                resolved_parent = resolve_path_strict_cycles(cand.parent)
            except (OSError, RuntimeError):
                continue
            if any(
                resolved_cand.is_relative_to(b) or resolved_parent.is_relative_to(b)
                for b in blocked_dirs
            ):
                continue
            return str(resolved_cand)

    return None


def _default_gh_runner(cmd: Sequence[str], cwd: Path) -> subprocess.CompletedProcess[str] | None:
    gh_exe = _resolve_gh_executable(cwd)
    if gh_exe is None:
        return None
    return subprocess.run(
        [gh_exe, *cmd[1:]],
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
            failing.append("(malformed status entry)")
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


def _normalize_base_branch_name(repo_root: Path, base_ref: str) -> str:
    """Resolve `base_ref` to its bare branch name across local and remote-tracking refs."""
    proc = _run_git(repo_root, "rev-parse", "--symbolic-full-name", base_ref)
    if proc is not None and proc.returncode == 0:
        full_name = _decode_utf8(proc.stdout).strip()
        if full_name.startswith("refs/heads/"):
            return full_name.removeprefix("refs/heads/")
        if full_name.startswith("refs/remotes/"):
            remainder = full_name.removeprefix("refs/remotes/")
            if "/" in remainder:
                _remote, branch_name = remainder.split("/", 1)
                if branch_name:
                    return branch_name
    return base_ref.removeprefix("refs/heads/")


def _check_pr_ci_checks(
    root: Path,
    *,
    branch: str,
    effective_base: str,
    normalized_base: str | None = None,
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
    resolved_base = (
        normalized_base
        if normalized_base is not None
        else _normalize_base_branch_name(root, effective_base)
    )

    if proc.returncode != 0:
        combined = f"{stderr_text}\n{stdout_text}".strip()
        if not combined or "no pull requests found" in combined.lower():
            return (
                CheckResult(
                    "ci_checks",
                    "WARN",
                    f"no open PR found for branch '{branch}' — open PR targeting '{resolved_base}' before merging",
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
                f"no open PR found for branch '{branch}' — open PR targeting '{resolved_base}' before merging",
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

    pr_label = f"PR #{pr_number}" if pr_number is not None else "PR"
    if pr_state is not None and pr_state.upper() != "OPEN":
        return (
            CheckResult(
                "ci_checks",
                "FAIL",
                f"{pr_label} is {pr_state} (not OPEN) — open a fresh PR targeting '{resolved_base}' before merging",
            ),
            pr_number,
            pr_state,
            pr_base_ref,
            pr_merge_state,
        )

    merge_state_upper = (pr_merge_state or "").upper()
    if payload.get("isDraft") is True or merge_state_upper == "DRAFT":
        return (
            CheckResult(
                "ci_checks",
                "FAIL",
                f"{pr_label} is a draft — mark ready for review before merging",
            ),
            pr_number,
            pr_state,
            pr_base_ref,
            pr_merge_state,
        )

    raw_rollup = payload.get("statusCheckRollup")
    if "statusCheckRollup" in payload and raw_rollup is not None and not isinstance(raw_rollup, list):
        return (
            CheckResult(
                "ci_checks",
                "FAIL",
                f"{pr_label} returned malformed statusCheckRollup payload",
            ),
            pr_number,
            pr_state,
            pr_base_ref,
            pr_merge_state,
        )
    rollup_list = raw_rollup if isinstance(raw_rollup, list) else []
    passed, pending, failing = _classify_status_rollup(rollup_list)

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
    if merge_state_upper in {"DIRTY", "UNSTABLE", "BLOCKED"}:
        return (
            CheckResult(
                "ci_checks",
                "FAIL",
                f"{pr_label} mergeStateStatus is {pr_merge_state}",
            ),
            pr_number,
            pr_state,
            pr_base_ref,
            pr_merge_state,
        )
    if len(passed) == 0:
        if merge_state_upper in {"UNKNOWN", "BEHIND"}:
            return (
                CheckResult(
                    "ci_checks",
                    "FAIL",
                    f"{pr_label} has no CI/status checks reported and mergeStateStatus is {pr_merge_state}",
                ),
                pr_number,
                pr_state,
                pr_base_ref,
                pr_merge_state,
            )
        return (
            CheckResult(
                "ci_checks",
                "WARN",
                f"{pr_label} has no CI/status checks reported yet — wait for checks or verify manually",
            ),
            pr_number,
            pr_state,
            pr_base_ref,
            pr_merge_state,
        )
    if pr_base_ref and pr_base_ref != resolved_base:
        return (
            CheckResult(
                "ci_checks",
                "WARN",
                f"{pr_label} targets base branch '{pr_base_ref}' instead of '{resolved_base}' "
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


def _run_delivery_prescreens(
    root: Path,
    git_toplevel: Path,
    *,
    scope: str,
    repo_subpath: str,
    base_sha: str,
    head_sha: str,
    exempt_patterns: tuple[str, ...],
    include_perf_prescreen: bool = True,
) -> tuple[list[CheckResult], list[PrescreenFinding]]:
    """Run static pre-screens on the committed non-exempt `merge-base..HEAD` diff."""
    mb_proc = _run_git(git_toplevel, "merge-base", base_sha, head_sha)
    mb_sha = (
        _decode_utf8(mb_proc.stdout).strip()
        if mb_proc is not None and mb_proc.returncode == 0
        else ""
    )
    diff_base = mb_sha if _OID_HEX_RE.fullmatch(mb_sha) else base_sha
    diff_range = f"{diff_base}..{head_sha}"

    ns_proc = _run_git(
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
    if ns_proc is None or ns_proc.returncode != 0:
        err_msg = (
            _decode_utf8(ns_proc.stderr).strip()
            if ns_proc is not None
            else "git unavailable"
        )
        raise DeliveryError(f"unable to list git diff paths for prescreens: {err_msg}")
    reviewable_rel, exempt_git = _partition_diff_paths_z(
        _decode_utf8(ns_proc.stdout),
        repo_subpath,
        exempt_patterns,
    )

    diff_text = ""
    if reviewable_rel:
        pathspecs = ["--", scope, *(f":(exclude,literal){p}" for p in exempt_git)]
        diff_proc = _run_git(
            git_toplevel,
            "-c",
            "core.quotepath=false",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            diff_range,
            *pathspecs,
        )
        if diff_proc is None or diff_proc.returncode != 0:
            err_msg = (
                _decode_utf8(diff_proc.stderr).strip()
                if diff_proc is not None
                else "git unavailable"
            )
            raise DeliveryError(f"unable to generate git diff for prescreens: {err_msg}")
        diff_text = _decode_utf8(diff_proc.stdout)

    ps_report = run_static_prescreens(
        root,
        diff_text=diff_text,
        changed_paths=reviewable_rel,
        repo_subpath=repo_subpath,
        exempt_patterns=exempt_patterns,
        include_perf_prescreen=include_perf_prescreen,
    )
    return ps_report.checks, ps_report.findings


def check_delivery(
    repo_root: Path,
    *,
    base_ref: str | None = None,
    skip_ci: bool = False,
    allow_protected: bool = False,
    include_prescreens: bool = True,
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

    head_proc = _run_git(git_toplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
    if (
        head_proc is None
        or head_proc.returncode != 0
        or not _decode_utf8(head_proc.stdout).strip()
    ):
        raise DeliveryError("repository has no commits yet (unborn HEAD)")
    head_sha = _decode_utf8(head_proc.stdout).strip()
    if not _OID_HEX_RE.fullmatch(head_sha):
        raise DeliveryError(f"unexpected HEAD commit OID: {head_sha!r}")

    base_proc = _run_git(
        git_toplevel,
        "rev-parse",
        "--verify",
        "--quiet",
        f"{effective_base}^{{commit}}",
    )
    if (
        base_proc is None
        or base_proc.returncode != 0
        or not _decode_utf8(base_proc.stdout).strip()
    ):
        raise DeliveryError(
            f"base ref {effective_base!r} could not be resolved; pass --base <ref>"
        )
    base_sha = _decode_utf8(base_proc.stdout).strip()
    if not _OID_HEX_RE.fullmatch(base_sha):
        raise DeliveryError(
            f"unexpected base commit OID for {effective_base!r}: {base_sha!r}"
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
    normalized_base = _normalize_base_branch_name(git_toplevel, effective_base)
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

    prescreen_findings: list[PrescreenFinding] = []
    if include_prescreens:
        exempt_patterns = _normalize_exempt_patterns(cfg.bar.exempt_review_files)
        ps_checks, prescreen_findings = _run_delivery_prescreens(
            root,
            git_toplevel,
            scope=scope,
            repo_subpath=repo_subpath,
            base_sha=base_sha,
            head_sha=head_sha,
            exempt_patterns=exempt_patterns,
            include_perf_prescreen=cfg.bar.performance_audit,
        )
        checks.extend(ps_checks)

    # 5. disk_space
    checks.append(_check_disk_space(root, cfg, disk_usage_fn=disk_usage_fn))

    # 6. ci_checks
    ci_check, pr_number, pr_state, pr_base_ref, pr_merge_state = _check_pr_ci_checks(
        root,
        branch=branch,
        effective_base=effective_base,
        normalized_base=normalized_base,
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
        prescreen_findings=prescreen_findings,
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


def _safe_rmtree_dir_fd(parent_fd: int, name: str) -> None:
    """TOCTOU-safe POSIX recursive delete anchored via `dir_fd` + `O_NOFOLLOW`."""
    open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW
    root_fd = os.open(name, open_flags, dir_fd=parent_fd)
    open_fds: set[int] = {root_fd}
    try:
        if not stat.S_ISDIR(os.fstat(root_fd).st_mode):
            raise DeliveryError(f"expected directory for recursive deletion: {name}")

        # Each frame: [p_fd, dir_name, dir_fd, pending_subdirs_or_none]
        stack: list[list[Any]] = [[parent_fd, name, root_fd, None]]
        while stack:
            frame = stack[-1]
            p_fd: int = frame[0]
            cur_name: str = frame[1]
            cur_fd: int = frame[2]
            pending_subdirs: list[str] | None = frame[3]

            if pending_subdirs is None:
                subdirs: list[str] = []
                with os.scandir(cur_fd) as it:
                    child_names = sorted(e.name for e in it)
                for child_name in child_names:
                    child_st = os.lstat(child_name, dir_fd=cur_fd)
                    if stat.S_ISDIR(child_st.st_mode):
                        subdirs.append(child_name)
                    else:
                        # Regular files, symlinks (including symlinks to dirs), etc.: unlink link only.
                        os.unlink(child_name, dir_fd=cur_fd)
                subdirs.reverse()
                frame[3] = subdirs
                pending_subdirs = subdirs

            if pending_subdirs:
                next_name = pending_subdirs.pop()
                sub_fd = os.open(next_name, open_flags, dir_fd=cur_fd)
                open_fds.add(sub_fd)
                if not stat.S_ISDIR(os.fstat(sub_fd).st_mode):
                    raise DeliveryError(f"expected directory for recursive deletion: {next_name}")
                stack.append([cur_fd, next_name, sub_fd, None])
                continue

            stack.pop()
            open_fds.discard(cur_fd)
            os.close(cur_fd)
            os.rmdir(cur_name, dir_fd=p_fd)
    finally:
        for fd in list(open_fds):
            try:
                os.close(fd)
            except OSError:
                pass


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

    if _SUPPORTS_DIR_FD:
        open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW
        try:
            container_fd = os.open(os.fspath(container), open_flags)
        except OSError as exc:
            raise DeliveryError(f"unable to open cleanup directory {container}: {exc}") from exc
        try:
            if not stat.S_ISDIR(os.fstat(container_fd).st_mode):
                raise DeliveryError(f"cleanup container is not a directory: {container}")
            name = contained.name
            try:
                st = os.lstat(name, dir_fd=container_fd)
            except OSError as exc:
                return CleanupItem(
                    path=contained,
                    scope=scope,
                    kind="other",
                    action="skipped",
                    detail=f"unable to stat entry: {exc}",
                )
            if stat.S_ISLNK(st.st_mode):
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
                _safe_rmtree_dir_fd(container_fd, name)
            else:
                os.unlink(name, dir_fd=container_fd)
            return CleanupItem(
                path=contained,
                scope=scope,
                kind=kind,
                action="removed",
                detail="removed ephemeral artifact",
            )
        finally:
            os.close(container_fd)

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


def _unsafe_exact_scratch_roots() -> set[Path]:
    """Return resolved shared temp and OS system roots that must never be cleaned directly."""
    candidates: list[Path] = []
    try:
        candidates.append(Path(tempfile.gettempdir()))
    except OSError:
        pass

    if os.name == "nt":
        for env_var in ("WINDIR", "SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
            val = os.environ.get(env_var)
            if val:
                candidates.append(Path(val))
    else:
        for raw_dir in (
            "/tmp",
            "/private/tmp",
            "/var/tmp",
            "/private/var/tmp",
            "/etc",
            "/usr",
            "/var",
            "/private",
            "/bin",
            "/sbin",
            "/opt",
            "/System",
            "/Library",
            "/Applications",
        ):
            candidates.append(Path(raw_dir))

    resolved: set[Path] = set()
    for cand in candidates:
        resolved.add(cand)
        try:
            resolved.add(resolve_path_strict_cycles(cand))
        except (OSError, RuntimeError):
            pass
    return resolved


def _is_unsafe_scratch_root(resolved_scratch: Path, *, home: Path, root: Path) -> bool:
    if resolved_scratch.parent == resolved_scratch:
        return True
    if home.is_relative_to(resolved_scratch) or root.is_relative_to(resolved_scratch):
        return True
    norm_scratch = os.path.normcase(str(resolved_scratch))
    for unsafe_root in _unsafe_exact_scratch_roots():
        if norm_scratch == os.path.normcase(str(unsafe_root)):
            return True
    return False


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

    try:
        home = (
            resolved_home
            if resolved_home is not None
            else resolve_path_strict_cycles(Path.home())
        )
    except (OSError, RuntimeError) as exc:
        raise DeliveryError(f"unable to resolve home directory: {exc}") from exc

    resolved_scratch: Path | None = None
    if scratch_dir is not None:
        if isinstance(scratch_dir, str) and not scratch_dir.strip():
            raise DeliveryError("scratch directory path must be non-empty")
        raw_scratch = Path(scratch_dir).expanduser()
        if ".." in raw_scratch.parts:
            raise DeliveryError(
                f"refusing to clean scratch directory with parent traversal '..': {raw_scratch}"
            )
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

        if _is_unsafe_scratch_root(resolved_scratch, home=home, root=root):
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
