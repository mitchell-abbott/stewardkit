"""Pre-sweep verification and frozen review handoff bundle generator."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import signal
import stat
import subprocess
import threading
import time
from typing import Any

from stewardkit._git_utils import (
    _NON_EXEMPT_POLICY_FILENAMES,
    _OID_HEX_RE,
    _decode_utf8,
    _is_path_exempt,
    _normalize_exempt_patterns,
    _parse_porcelain_z,
    _run_git,
    _to_repo_rel,
    _validate_git_ref,
    PerformanceTrigger,
    SecurityTrigger,
    detect_audit_surfaces,
    detect_performance_surfaces,
    detect_security_surfaces,
)
from stewardkit._perf_specs import resolve_perf_focus_domains
from stewardkit.check_bar import (
    CheckBarError,
    _check_no_test_figures_gate,
    _check_protected_files,
)
from stewardkit.config import (
    CONFIG_FILENAME,
    ConfigError,
    WorkflowConfig,
    _atomic_write_text,
    _is_symlink_loop_error,
    _is_symlink_or_junction,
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
from stewardkit.prescreens import (
    PrescreenFinding,
    redact_secrets_in_text,
    run_static_prescreens,
)
from stewardkit.skills import (
    DiffSkillRouting,
    SkillMatch,
    discover_skills,
    match_skills_from_paths,
)
from stewardkit.test_parity import _is_ignored, find_doc_reader_tests

_BACKTICK_RUN_RE = re.compile(r"`+")
_PIPE_ESCAPE_RE = re.compile(r"(?<!\\)(\\*+)(\|)")
_MAX_SYMLINK_HOPS = 40
_MAX_AUTO_SYMBOLS = 20
_MAX_GREP_LINES_PER_QUERY = 25
_MAX_GREP_LINE_CHARS = 512
_MAX_GREP_RAW_LINE_BYTES = 4096
_GREP_QUERY_TIMEOUT_SEC = 15.0
_MAX_INTERACTION_REF_BYTES = 32_768
_MAX_TEST_OUTPUT_BYTES = 16_384
_MAX_SYMBOL_LINE_LEN = 512

# Strictly linear-time regexes (possessive quantifiers, no nested repetition).
_HUNK_HEADER_RE = re.compile(r"^@@\s++-[0-9,]++\s++\+[0-9,]++\s++@@\s*+(.*)$")
_SYMBOL_DECL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*+(?:async\s++)?def\s++([A-Za-z_][A-Za-z0-9_]*+)\s*+\("),
    re.compile(
        r"^\s*+(?:export\s++)?(?:default\s++)?(?:abstract\s++)?"
        r"(?:class|interface|struct|enum|trait)\s++([A-Za-z_][A-Za-z0-9_]*+)\b"
    ),
    re.compile(
        r"^\s*+(?:export\s++)?(?:default\s++)?(?:async\s++)?function\s++([A-Za-z_][A-Za-z0-9_]*+)\s*+\("
    ),
    re.compile(
        r"^\s*+(?:pub(?:\([^)]{0,64}\))?\s++)?(?:async\s++)?(?:fn|func)\s++"
        r"(?:\([^)]{0,64}\)\s++)?([A-Za-z_][A-Za-z0-9_]*+)\s*+[\(\[<]"
    ),
    re.compile(r"^\s*+(?:export\s++)?(?:const|type)\s++([A-Za-z_][A-Za-z0-9_]*+)\s*+[=:]"),
)

_TRIVIAL_SYMBOLS: frozenset[str] = frozenset(
    {
        "main",
        "init",
        "setup",
        "teardown",
        "data",
        "item",
        "items",
        "value",
        "values",
        "result",
        "results",
        "config",
        "error",
        "errors",
        "index",
        "args",
        "kwargs",
        "self",
        "true",
        "false",
        "none",
        "null",
        "test",
        "tests",
        "mock",
        "path",
        "paths",
        "file",
        "files",
        "line",
        "lines",
        "text",
        "name",
        "names",
        "type",
        "kind",
        "mode",
        "opts",
        "info",
        "list",
        "dict",
        "temp",
        "util",
        "utils",
        "helper",
        "helpers",
        "default",
        "defaults",
    }
)


class SweepPrepError(RuntimeError):
    """Raised when `prepare_sweep` cannot validate git/config state or write the bundle."""


@dataclass(frozen=True)
class ChangedFile:
    """Single file changed between `base_sha` and `head_sha`."""

    status: str
    path: str
    old_path: str | None = None
    exempt: bool = False


@dataclass(frozen=True)
class InteractionRef:
    """Repo-wide reference lookup bundled for read-only reviewers."""

    query: str
    source: str
    matches: tuple[str, ...]
    truncated: bool = False
    timed_out: bool = False


@dataclass(frozen=True)
class TestRunResult:
    """Captured result of an opt-in `--run-tests` execution."""

    __test__ = False

    command: tuple[str, ...]
    exit_code: int | None
    passed: bool
    timed_out: bool
    duration_sec: float
    output_excerpt: str
    truncated: bool = False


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
    prev_sha: str | None = None
    incremental_diff_stat: str = ""
    incremental_diff_text: str = ""
    incremental_diff_bytes: int = 0
    security_audit_enabled: bool = True
    security_audit_required: bool = False
    security_triggers: list[SecurityTrigger] = field(default_factory=list)
    performance_audit_enabled: bool = True
    performance_audit_required: bool = False
    performance_triggers: list[PerformanceTrigger] = field(default_factory=list)
    performance_domains: list[str] = field(default_factory=list)
    interaction_refs: list[InteractionRef] = field(default_factory=list)
    specialist_routing: DiffSkillRouting | None = None
    test_result: TestRunResult | None = None
    prescreen_findings: list[PrescreenFinding] = field(default_factory=list)


@dataclass(frozen=True)
class BaselineChunk:
    """One deterministic subsystem-grouped chunk for a baseline whole-repo sweep."""

    index: int
    subsystem: str
    files: tuple[str, ...]
    total_bytes: int
    oversized: bool
    security_audit_required: bool
    security_triggers: tuple[SecurityTrigger, ...]
    specialist_routing: DiffSkillRouting | None = None
    performance_audit_required: bool = False
    performance_triggers: tuple[PerformanceTrigger, ...] = ()


@dataclass
class BaselineSweepReport:
    """Structured result from `prepare_baseline_sweep`."""

    ok: bool
    mode: str
    repo_root: Path
    git_toplevel: Path
    branch: str
    head_sha: str
    dirty: bool
    dirty_files: list[str]
    checks: list[CheckResult]
    total_tracked_files: int
    excluded_files_count: int
    total_bytes: int
    max_bytes: int
    chunks: list[BaselineChunk]
    security_audit_required: bool
    bundle_markdown: str
    bundle_path: Path | None = None
    test_run: TestRunResult | None = None
    security_audit_enabled: bool = True
    performance_audit_enabled: bool = True
    performance_audit_required: bool = False
    performance_domains: list[str] = field(default_factory=list)


def _validate_base_ref(ref: str, *, label: str = "base ref") -> str:
    """Reject empty, option-like, whitespace, or control-char git refs."""
    return _validate_git_ref(ref, label=label, error_cls=SweepPrepError)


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
    allow_protected: bool = False,
    disk_usage_fn: Callable[[Path], Any] | None = None,
    baseline_mode: bool = False,
    explicit_base_ref: str | None = None,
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

    prot_base_ref = explicit_base_ref if baseline_mode else effective_base
    try:
        prot_check, _prot_violations = _check_protected_files(
            repo_root,
            cfg,
            explicit_base_ref=prot_base_ref,
            allow_protected=allow_protected,
        )
    except CheckBarError as exc:
        raise SweepPrepError(str(exc)) from exc
    checks.append(prot_check)

    fig_check, _fig_violations = _check_no_test_figures_gate(repo_root, cfg, [])
    checks.append(fig_check)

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

    if baseline_mode:
        baseline_branch_label = (
            "detached HEAD" if branch == "HEAD" else f"branch '{branch}'"
        )
        checks.append(
            CheckResult(
                "branch_target",
                "PASS",
                f"baseline sweep valid on {baseline_branch_label}",
            )
        )
    else:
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


def _is_nontrivial_symbol(name: str) -> bool:
    if len(name) < 4:
        return False
    if name.startswith("__") and name.endswith("__"):
        return False
    lower = name.lower()
    if lower.startswith("test_") or name.startswith("Test"):
        return False
    stripped = name.lstrip("_")
    if len(stripped) < 4:
        return False
    if stripped.lower() in _TRIVIAL_SYMBOLS:
        return False
    return True


def _extract_symbol_from_code_line(line: str) -> str | None:
    snippet = line[:_MAX_SYMBOL_LINE_LEN]
    for pat in _SYMBOL_DECL_PATTERNS:
        m = pat.match(snippet)
        if m is not None:
            return m.group(1)
    return None


def _extract_changed_symbols(
    diff_text: str,
    *,
    max_symbols: int = _MAX_AUTO_SYMBOLS,
) -> list[str]:
    """Extract up to `max_symbols` non-trivial changed symbol names in linear time."""
    if not diff_text or max_symbols <= 0:
        return []
    symbols: list[str] = []
    seen: set[str] = set()

    def _record(candidate: str | None) -> bool:
        if candidate is None or candidate in seen or not _is_nontrivial_symbol(candidate):
            return False
        seen.add(candidate)
        symbols.append(candidate)
        return len(symbols) >= max_symbols

    in_hunk = False
    for raw_line in diff_text.split("\n"):
        if raw_line.endswith("\r"):
            raw_line = raw_line[:-1]
        if raw_line.startswith("diff --git "):
            in_hunk = False
            continue
        if raw_line.startswith("@@ "):
            in_hunk = True
            hm = _HUNK_HEADER_RE.match(raw_line[:_MAX_SYMBOL_LINE_LEN])
            if hm is not None:
                ctx = hm.group(1).strip()
                if ctx and _record(_extract_symbol_from_code_line(ctx)):
                    return symbols
            continue
        if not in_hunk:
            continue
        if raw_line.startswith("+") or raw_line.startswith("-"):
            if _record(_extract_symbol_from_code_line(raw_line[1:])):
                return symbols
    return symbols


def _read_bounded_line(stream: Any, max_bytes: int) -> tuple[bytes | None, bool]:
    """Read one line up to `max_bytes`, discarding any remainder until LF or EOF."""
    chunk = stream.readline(max_bytes)
    if not chunk:
        return None, False
    if chunk.endswith(b"\n"):
        return chunk, False
    exceeded = False
    while True:
        extra = stream.readline(max_bytes)
        if not extra:
            break
        exceeded = True
        if extra.endswith(b"\n"):
            break
    return chunk, exceeded


def _collect_interaction_refs(
    git_toplevel: Path,
    *,
    head_sha: str,
    scope: str,
    repo_subpath: str,
    exempt_patterns: tuple[str, ...],
    diff_text: str,
    grep_patterns: Sequence[str],
    auto_refs: bool,
) -> list[InteractionRef]:
    """Run fixed-string `git grep` queries for explicit `--grep` patterns and changed symbols."""
    queries: list[tuple[str, str]] = []
    seen_queries: set[str] = set()

    for raw_pat in grep_patterns:
        if not isinstance(raw_pat, str) or not raw_pat.strip():
            raise SweepPrepError("--grep pattern must be a non-empty string")
        if "\x00" in raw_pat:
            raise SweepPrepError("--grep pattern must not contain NUL bytes")
        if "\n" in raw_pat or "\r" in raw_pat:
            raise SweepPrepError("--grep pattern must not contain newline characters")
        if raw_pat not in seen_queries:
            seen_queries.add(raw_pat)
            queries.append((raw_pat, "grep"))

    if auto_refs and diff_text:
        for sym in _extract_changed_symbols(diff_text, max_symbols=_MAX_AUTO_SYMBOLS):
            if sym not in seen_queries:
                seen_queries.add(sym)
                queries.append((sym, "auto-symbol"))

    if not queries:
        return []

    refs: list[InteractionRef] = []
    remaining_bytes = _MAX_INTERACTION_REF_BYTES
    head_prefix = f"{head_sha}:"
    per_file_cap = str(_MAX_GREP_LINES_PER_QUERY + 1)

    for pattern, source in queries:
        if remaining_bytes <= 0:
            if source == "auto-symbol":
                break
            refs.append(
                InteractionRef(
                    query=pattern,
                    source=source,
                    matches=(),
                    truncated=True,
                )
            )
            continue

        cmd = [
            "git",
            "-C",
            str(git_toplevel),
            "-c",
            "core.quotepath=false",
            "grep",
            "--no-textconv",
            "-n",
            "-I",
            "-F",
            "--no-color",
            "-m",
            per_file_cap,
            "-e",
            pattern,
            head_sha,
            "--",
            scope,
        ]
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                shell=False,
            )
        except OSError:
            if source == "grep":
                refs.append(InteractionRef(query=pattern, source=source, matches=(), truncated=False))
            continue

        matched_lines: list[str] = []
        truncated = False
        stopped_early = False
        timed_out_event = threading.Event()
        proc_lock = threading.Lock()
        reaped = False

        def _kill_grep(p: subprocess.Popen[bytes] = proc) -> None:
            with proc_lock:
                if reaped:
                    return
                timed_out_event.set()
                try:
                    p.kill()
                except OSError:
                    pass

        timer = threading.Timer(_GREP_QUERY_TIMEOUT_SEC, _kill_grep)
        timer.daemon = True
        timer.start()

        try:
            stdout = proc.stdout
            if stdout is not None:
                while True:
                    raw_line_bytes, line_exceeded = _read_bounded_line(
                        stdout, _MAX_GREP_RAW_LINE_BYTES
                    )
                    if raw_line_bytes is None:
                        break
                    raw_line = _decode_utf8(raw_line_bytes.rstrip(b"\r\n"))
                    cleaned = (
                        raw_line[len(head_prefix) :]
                        if raw_line.startswith(head_prefix)
                        else raw_line
                    )
                    if ":" in cleaned:
                        git_path, rest = cleaned.split(":", 1)
                        rel, inside = _to_repo_rel(git_path, repo_subpath)
                        if not inside:
                            continue
                        if source == "auto-symbol" and _is_path_exempt(rel, exempt_patterns):
                            continue
                        display_line = f"{rel}:{rest}"
                    else:
                        display_line = cleaned

                    display_line = redact_secrets_in_text(display_line)
                    if line_exceeded or len(display_line) > _MAX_GREP_LINE_CHARS:
                        display_line = display_line[:_MAX_GREP_LINE_CHARS] + "..."

                    if len(matched_lines) >= _MAX_GREP_LINES_PER_QUERY:
                        truncated = True
                        stopped_early = True
                        break

                    line_bytes = len(display_line.encode("utf-8")) + 1
                    if line_bytes > remaining_bytes:
                        remaining_bytes = 0
                        truncated = True
                        stopped_early = True
                        break

                    matched_lines.append(display_line)
                    remaining_bytes -= line_bytes
        finally:
            timer.cancel()
            with proc_lock:
                reaped = True
            timer.join(timeout=1.0)
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
            if proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass
            else:
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass

        timed_out = timed_out_event.is_set()
        if timed_out:
            truncated = True
        elif not stopped_early and proc.returncode not in {0, 1}:
            if source == "grep":
                refs.append(
                    InteractionRef(
                        query=pattern,
                        source=source,
                        matches=(),
                        truncated=False,
                        timed_out=False,
                    )
                )
            continue

        if source == "grep" or matched_lines or timed_out:
            refs.append(
                InteractionRef(
                    query=pattern,
                    source=source,
                    matches=tuple(matched_lines),
                    truncated=truncated,
                    timed_out=timed_out,
                )
            )

    return refs


def _truncate_tail_utf8(
    data: bytes,
    max_bytes: int,
    *,
    already_truncated: bool = False,
) -> tuple[str, bool]:
    if len(data) > max_bytes:
        tail = data[-max_bytes:]
        was_truncated = True
    else:
        tail = data
        was_truncated = already_truncated
    if was_truncated and tail:
        skip = 0
        while skip < 3 and skip < len(tail) and (tail[skip] & 0xC0) == 0x80:
            skip += 1
        if skip:
            tail = tail[skip:]
    return _decode_utf8(tail), was_truncated


def _split_test_cmd(cmd: str, *, posix: bool | None = None) -> list[str]:
    """Split a `--test-cmd` string into argv while preserving Windows backslash paths."""
    if not isinstance(cmd, str) or not cmd.strip():
        raise SweepPrepError("--test-cmd must be a non-empty command string")
    if "\x00" in cmd:
        raise SweepPrepError("--test-cmd must not contain NUL bytes")
    use_posix = (os.name != "nt") if posix is None else posix
    try:
        raw_tokens = shlex.split(cmd, posix=use_posix)
    except ValueError as exc:
        raise SweepPrepError(f"invalid --test-cmd syntax: {exc}") from exc
    if not use_posix:
        argv: list[str] = []
        for tok in raw_tokens:
            if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in {'"', "'"}:
                tok = tok[1:-1]
            argv.append(tok)
    else:
        argv = raw_tokens
    if not argv or any(not part.strip() or "\x00" in part for part in argv):
        raise SweepPrepError("--test-cmd must parse into non-empty arguments")
    return argv


def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    """Terminate a spawned test process and its process group (best-effort)."""
    if os.name != "nt":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _run_opt_in_tests(
    root: Path,
    cfg: WorkflowConfig,
    *,
    test_cmd: str | None,
    test_timeout: int,
) -> tuple[TestRunResult, CheckResult]:
    """Execute opt-in test suite command (`shell=False`) and capture bounded tail output."""
    if test_cmd is not None:
        argv = _split_test_cmd(test_cmd)
    else:
        argv = list(cfg.tests.command)
        if not argv:
            raise SweepPrepError(
                "no test command configured; pass --test-cmd <cmd> or set "
                "[stewardkit.tests].command in .stewardkit.toml"
            )

    t0 = time.monotonic()
    timed_out = False
    exit_code: int | None = None
    popen_kwargs: dict[str, Any] = {
        "cwd": root,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "shell": False,
    }
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True
    else:
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

    try:
        proc = subprocess.Popen(argv, **popen_kwargs)
    except OSError as exc:
        raise SweepPrepError(f"unable to execute test command {argv[0]!r}: {exc}") from exc

    buf_lock = threading.Lock()
    chunks: deque[bytes] = deque()
    buffered_bytes = 0
    total_bytes = 0
    stream_truncated = False
    max_keep = _MAX_TEST_OUTPUT_BYTES + 4096

    def _drain_stdout() -> None:
        nonlocal buffered_bytes, total_bytes, stream_truncated
        stdout = proc.stdout
        if stdout is None:
            return
        try:
            while True:
                chunk = stdout.read(4096)
                if not chunk:
                    break
                with buf_lock:
                    total_bytes += len(chunk)
                    if total_bytes > _MAX_TEST_OUTPUT_BYTES:
                        stream_truncated = True
                    chunks.append(chunk)
                    buffered_bytes += len(chunk)
                    while buffered_bytes > max_keep and len(chunks) > 1:
                        dropped = chunks.popleft()
                        buffered_bytes -= len(dropped)
                    if buffered_bytes > max_keep and len(chunks) == 1:
                        chunks[0] = chunks[0][-max_keep:]
                        buffered_bytes = len(chunks[0])
        except OSError:
            pass
        finally:
            try:
                stdout.close()
            except OSError:
                pass

    reader = threading.Thread(target=_drain_stdout, daemon=True)
    reader.start()

    try:
        exit_code = proc.wait(timeout=test_timeout)
        passed = exit_code == 0
    except subprocess.TimeoutExpired:
        timed_out = True
        passed = False
        _kill_process_tree(proc)
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
    finally:
        if proc.poll() is None:
            _kill_process_tree(proc)
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
        reader.join(timeout=2.0)
        if proc.stdout is not None and not reader.is_alive():
            try:
                proc.stdout.close()
            except OSError:
                pass

    with buf_lock:
        combined = b"".join(chunks)
        was_stream_truncated = stream_truncated

    duration_sec = round(time.monotonic() - t0, 3)
    excerpt, truncated = _truncate_tail_utf8(
        combined,
        _MAX_TEST_OUTPUT_BYTES,
        already_truncated=was_stream_truncated,
    )
    excerpt = redact_secrets_in_text(excerpt)
    result = TestRunResult(
        command=tuple(argv),
        exit_code=exit_code,
        passed=passed,
        timed_out=timed_out,
        duration_sec=duration_sec,
        output_excerpt=excerpt,
        truncated=truncated,
    )
    cmd_label = redact_secrets_in_text(" ".join(argv))
    if timed_out:
        detail = f"timed out after {test_timeout}s ({cmd_label})"
    elif passed:
        detail = f"passed in {duration_sec:.2f}s ({cmd_label})"
    else:
        detail = f"failed with exit code {exit_code} in {duration_sec:.2f}s ({cmd_label})"
    check = CheckResult("test_suite", "PASS" if passed else "FAIL", detail)
    return result, check


_INLINE_UNICODE_CONTROLS: frozenset[int] = frozenset(
    {
        0x061C,  # ARABIC LETTER MARK
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x2028,  # LINE SEPARATOR
        0x2029,  # PARAGRAPH SEPARATOR
        0x202A,  # LEFT-TO-RIGHT EMBEDDING
        0x202B,  # RIGHT-TO-LEFT EMBEDDING
        0x202C,  # POP DIRECTIONAL FORMATTING
        0x202D,  # LEFT-TO-RIGHT OVERRIDE
        0x202E,  # RIGHT-TO-LEFT OVERRIDE
        0x2066,  # LEFT-TO-RIGHT ISOLATE
        0x2067,  # RIGHT-TO-LEFT ISOLATE
        0x2068,  # FIRST STRONG ISOLATE
        0x2069,  # POP DIRECTIONAL ISOLATE
    }
)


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
        elif code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
            out.append(f"\\x{code:02x}")
        elif code in _INLINE_UNICODE_CONTROLS:
            out.append(f"\\u{code:04x}")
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
    prev_sha: str | None = None,
    incremental_diff_stat: str = "",
    incremental_diff_text: str = "",
    security_audit_enabled: bool = True,
    security_audit_required: bool = False,
    security_triggers: Sequence[SecurityTrigger] = (),
    performance_audit_enabled: bool = True,
    performance_audit_required: bool = False,
    performance_triggers: Sequence[PerformanceTrigger] = (),
    interaction_refs: Sequence[InteractionRef] = (),
    specialist_routing: DiffSkillRouting | None = None,
    test_result: TestRunResult | None = None,
    prescreen_findings: Sequence[PrescreenFinding] = (),
) -> str:
    """Render the self-contained Frozen Review Handoff Bundle Markdown document."""
    safe_diff_text = redact_secrets_in_text(diff_text)
    safe_incremental_diff_text = redact_secrets_in_text(incremental_diff_text)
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
    ]
    if prev_sha is not None:
        lines.append(f"- **Previous Checkpoint:** {_render_inline_code(prev_sha)}")
    lines.extend(
        [
            f"- **Working Tree:** {wt_label}",
            f"- **Zero-Change Exit:** {'yes' if zero_change_exit else 'no'}",
            "",
            "## Pre-Sweep Verification",
            "",
        ]
    )

    if skip_checks and not checks:
        lines.append("_Checks skipped via `--skip-checks`._")
    else:
        if skip_checks:
            lines.append("_Standard pre-sweep checks skipped via `--skip-checks`._")
            lines.append("")
        lines.append("| Status | Check | Detail |")
        lines.append("| --- | --- | --- |")
        for chk in checks:
            lines.append(
                f"| {_escape_md_cell(chk.status)} | {_escape_md_cell(_render_inline_code(chk.name))} "
                f"| {_escape_md_cell(chk.detail)} |"
            )

    lines.extend(["", "## Security Audit Trigger", ""])
    if not security_audit_enabled:
        lines.append("**Security Audit Required:** disabled (`bar.security_audit = false`)")
    elif security_audit_required and security_triggers:
        lines.append(
            f"**Security Audit Required:** yes ({len(security_triggers)} trigger(s) detected)"
        )
        lines.append("")
        lines.append("| Category | Path | Reasons |")
        lines.append("| --- | --- | --- |")
        for trig in security_triggers:
            reasons_text = "; ".join(trig.reasons)
            lines.append(
                f"| {_escape_md_cell(_render_inline_code(trig.category))} "
                f"| {_escape_md_cell(_render_inline_code(trig.path))} "
                f"| {_escape_md_cell(reasons_text)} |"
            )
    else:
        lines.append("**Security Audit Required:** no (no security-sensitive surfaces detected)")

    lines.extend(["", "## Performance Audit Trigger", ""])
    if not performance_audit_enabled:
        lines.append("**Performance Audit Required:** disabled (`bar.performance_audit = false`)")
    elif performance_audit_required and performance_triggers:
        lines.append(
            f"**Performance Audit Required:** yes ({len(performance_triggers)} trigger(s) detected)"
        )
        focus_domains = resolve_perf_focus_domains(performance_triggers)
        if focus_domains:
            lines.extend(["", "**Audit Focus Areas:**", ""])
            for _dom_key, label, guidance in focus_domains:
                lines.append(f"- **{label}:** {guidance}")
        lines.append("")
        lines.append("| Category | Path | Reasons |")
        lines.append("| --- | --- | --- |")
        for trig in performance_triggers:
            reasons_text = "; ".join(trig.reasons)
            lines.append(
                f"| {_escape_md_cell(_render_inline_code(trig.category))} "
                f"| {_escape_md_cell(_render_inline_code(trig.path))} "
                f"| {_escape_md_cell(reasons_text)} |"
            )
    else:
        lines.append(
            "**Performance Audit Required:** no (no performance-sensitive surfaces detected)"
        )

    prescreens_ran = bool(prescreen_findings) or any(
        c.name in {"secret_scan", "python_compat", "perf_prescreen"} for c in checks
    )
    if prescreens_ran:
        lines.extend(["", "## Static Pre-Screens", ""])
        if prescreen_findings:
            lines.append("| Severity | Category | Rule | Location | Summary | Snippet |")
            lines.append("| --- | --- | --- | --- | --- | --- |")
            for pf in prescreen_findings:
                loc = f"{pf.path}:{pf.line}" if pf.line is not None else pf.path
                safe_snippet = redact_secrets_in_text(pf.snippet)
                lines.append(
                    f"| {_escape_md_cell(pf.severity)} "
                    f"| {_escape_md_cell(_render_inline_code(pf.category))} "
                    f"| {_escape_md_cell(_render_inline_code(pf.rule_id))} "
                    f"| {_escape_md_cell(_render_inline_code(loc))} "
                    f"| {_escape_md_cell(pf.summary)} "
                    f"| {_escape_md_cell(_render_inline_code(safe_snippet))} |"
                )
        else:
            lines.append("_No static pre-screen findings._")

    if specialist_routing is not None:
        lines.extend(["", "## Recommended Specialist Bindings", ""])
        if specialist_routing.domains:
            lines.append("| Domain | Matched Specialist | Path | Score |")
            lines.append("| --- | --- | --- | --- |")
            for dom in specialist_routing.domains:
                if dom.matched:
                    top = dom.matches[0]
                    spec_cell = _escape_md_cell(_render_inline_code(top.skill.name))
                    path_cell = _escape_md_cell(_render_inline_code(str(top.skill.path)))
                    score_cell = f"{top.score:.2f}"
                else:
                    spec_cell = "_unmatched_"
                    path_cell = "_none_"
                    score_cell = "-"
                lines.append(
                    f"| {_escape_md_cell(_render_inline_code(dom.domain))} "
                    f"| {spec_cell} | {path_cell} | {score_cell} |"
                )
            if specialist_routing.unmatched_domains:
                unmatched_csv = ", ".join(
                    _render_inline_code(d) for d in specialist_routing.unmatched_domains
                )
                lines.append("")
                if specialist_routing.pause_required:
                    pause_msg = (
                        f"- **Pause Required:** `require_specialist_skills = true` with "
                        f"unmatched domain(s): {unmatched_csv}."
                    )
                    if specialist_routing.recommended_specialist_catalog:
                        pause_msg += (
                            " Recommended catalog: "
                            + _render_inline_code(specialist_routing.recommended_specialist_catalog)
                        )
                    lines.append(pause_msg)
                else:
                    lines.append(f"- **Unmatched Domains:** {unmatched_csv}")
        else:
            lines.append("_No reviewable domains inferred._")

    if test_result is not None:
        lines.extend(["", "## Verification & Test Run", ""])
        if test_result.timed_out:
            status_label = "TIMED OUT"
            exit_label = "timeout"
        elif test_result.passed:
            status_label = "PASS"
            exit_label = str(test_result.exit_code)
        else:
            status_label = "FAIL"
            exit_label = str(test_result.exit_code)
        cmd_str = redact_secrets_in_text(" ".join(test_result.command))
        lines.extend(
            [
                f"- **Command:** {_render_inline_code(cmd_str)}",
                f"- **Status:** {_render_inline_code(status_label)} (exit `{exit_label}`, {test_result.duration_sec:.2f}s)",
            ]
        )
        if test_result.truncated:
            lines.append("- **Output:** _truncated to last 16 KiB_")
        lines.append("")
        if test_result.output_excerpt:
            safe_test_excerpt = redact_secrets_in_text(test_result.output_excerpt)
            lines.append(_render_fenced_block(safe_test_excerpt, "text"))
        else:
            lines.append("_No command output._")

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

    if prev_sha is not None:
        lines.extend(
            [
                "",
                "## Incremental Fix Diff",
                "",
                f"- **Range:** {_render_inline_code(prev_sha)}..{_render_inline_code(head_sha)}",
                "",
            ]
        )
        if incremental_diff_stat:
            lines.append(_render_fenced_block(incremental_diff_stat, "text"))
            lines.append("")
        if safe_incremental_diff_text:
            lines.append(_render_fenced_block(safe_incremental_diff_text, "diff"))
        else:
            lines.append("_No non-exempt changes since previous checkpoint._")

    if interaction_refs:
        lines.extend(["", "## Interaction Surface & Repo-Wide References", ""])
        for ref in interaction_refs:
            if ref.timed_out:
                trunc_note = " _(timed out)_"
            elif ref.truncated:
                trunc_note = " _(truncated)_"
            else:
                trunc_note = ""
            lines.append(
                f"### {_render_inline_code(ref.query)} ({_sanitize_inline_control_chars(ref.source)}){trunc_note}"
            )
            lines.append("")
            if ref.matches:
                ref_body = redact_secrets_in_text("\n".join(ref.matches))
                lines.append(_render_fenced_block(ref_body, "text"))
            elif ref.timed_out:
                lines.append("_Matches omitted due to grep query timeout._")
            elif ref.truncated:
                lines.append("_Matches omitted due to 32 KiB reference cap._")
            else:
                lines.append("_No matches._")
            lines.append("")

    lines.extend(["", "## Full Frozen Diff", ""])
    if zero_change_exit or not safe_diff_text:
        lines.append("_No non-exempt changes (zero-change exit)._")
    else:
        lines.append(_render_fenced_block(safe_diff_text, "diff"))

    lines.append("")
    return "\n".join(lines)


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
    prev_sha: str | None = None,
    allow_protected: bool = False,
    grep_patterns: Sequence[str] = (),
    auto_refs: bool = True,
    include_skills: bool = True,
    include_prescreens: bool = True,
    run_tests: bool = False,
    test_cmd: str | None = None,
    test_timeout: int = 300,
) -> SweepPrepReport:
    """Run pre-sweep checks and build a frozen diff handoff bundle for `repo_root`."""
    if test_cmd is not None and not run_tests:
        raise SweepPrepError("--test-cmd requires --run-tests")
    if isinstance(test_timeout, bool) or not isinstance(test_timeout, int) or test_timeout <= 0:
        raise SweepPrepError("test_timeout must be a positive integer")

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

    resolved_prev_sha: str | None = None
    if prev_sha is not None:
        validated_prev = _validate_base_ref(prev_sha, label="prev sha")
        prev_proc = _run_git(
            git_toplevel, "rev-parse", "--verify", "--quiet", f"{validated_prev}^{{commit}}"
        )
        if (
            prev_proc is None
            or prev_proc.returncode != 0
            or not _decode_utf8(prev_proc.stdout).strip()
        ):
            raise SweepPrepError(
                f"prev ref {validated_prev!r} could not be resolved to a commit"
            )
        prev_oid = _decode_utf8(prev_proc.stdout).strip()
        if not _OID_HEX_RE.fullmatch(prev_oid):
            raise SweepPrepError(
                f"unexpected prev commit OID for {validated_prev!r}: {prev_oid!r}"
            )
        resolved_prev_sha = prev_oid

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
    else:
        checks = _run_pre_sweep_checks(
            root,
            cfg,
            branch=branch,
            effective_base=effective_base,
            dirty=dirty,
            dirty_files=dirty_files,
            allow_protected=allow_protected,
            disk_usage_fn=disk_usage_fn,
        )

    test_result: TestRunResult | None = None
    if run_tests:
        test_result, test_check = _run_opt_in_tests(
            root,
            cfg,
            test_cmd=test_cmd,
            test_timeout=test_timeout,
        )
        checks.append(test_check)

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
            raise SweepPrepError(f"unable to generate frozen diff: {err_msg}")
        diff_text = _decode_utf8(diff_proc.stdout)
        diff_bytes = len(diff_text.encode("utf-8"))

    incremental_diff_stat = ""
    incremental_diff_text = ""
    incremental_diff_bytes = 0
    if resolved_prev_sha is not None:
        inc_range = f"{resolved_prev_sha}..{head_sha}"
        inc_ns_proc = _run_git(
            git_toplevel,
            "-c",
            "core.quotepath=false",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--name-status",
            "-z",
            inc_range,
            "--",
            scope,
        )
        if inc_ns_proc is None or inc_ns_proc.returncode != 0:
            err_msg = (
                _decode_utf8(inc_ns_proc.stderr).strip()
                if inc_ns_proc is not None
                else "git unavailable"
            )
            raise SweepPrepError(f"unable to list incremental changed files: {err_msg}")
        inc_reviewable, _inc_exempt, inc_exempt_git_paths = _parse_diff_name_status_z(
            _decode_utf8(inc_ns_proc.stdout),
            repo_subpath,
            exempt_patterns,
        )
        if inc_reviewable:
            inc_pathspecs = [
                "--",
                scope,
                *(f":(exclude,literal){p}" for p in inc_exempt_git_paths),
            ]
            inc_stat_proc = _run_git(
                git_toplevel,
                "-c",
                "core.quotepath=false",
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--stat",
                inc_range,
                *inc_pathspecs,
            )
            if inc_stat_proc is None or inc_stat_proc.returncode != 0:
                err_msg = (
                    _decode_utf8(inc_stat_proc.stderr).strip()
                    if inc_stat_proc is not None
                    else "git unavailable"
                )
                raise SweepPrepError(f"unable to generate incremental diff stat: {err_msg}")
            incremental_diff_stat = _decode_utf8(inc_stat_proc.stdout).rstrip("\r\n")

            inc_diff_proc = _run_git(
                git_toplevel,
                "-c",
                "core.quotepath=false",
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                inc_range,
                *inc_pathspecs,
            )
            if inc_diff_proc is None or inc_diff_proc.returncode != 0:
                err_msg = (
                    _decode_utf8(inc_diff_proc.stderr).strip()
                    if inc_diff_proc is not None
                    else "git unavailable"
                )
                raise SweepPrepError(f"unable to generate incremental diff: {err_msg}")
            incremental_diff_text = _decode_utf8(inc_diff_proc.stdout)
            incremental_diff_bytes = len(incremental_diff_text.encode("utf-8"))

    reviewable_paths: list[str] = []
    seen_reviewable_paths: set[str] = set()
    for cf in reviewable_files:
        if cf.path and cf.path not in seen_reviewable_paths:
            seen_reviewable_paths.add(cf.path)
            reviewable_paths.append(cf.path)
        if (
            cf.old_path
            and not _is_path_exempt(cf.old_path, exempt_patterns)
            and cf.old_path not in seen_reviewable_paths
        ):
            seen_reviewable_paths.add(cf.old_path)
            reviewable_paths.append(cf.old_path)
    security_audit_enabled = cfg.bar.security_audit
    performance_audit_enabled = cfg.bar.performance_audit

    if reviewable_files and (security_audit_enabled or performance_audit_enabled):
        security_triggers, surface_perf_triggers = detect_audit_surfaces(
            reviewable_paths,
            diff_text,
            repo_subpath=repo_subpath,
            include_security=security_audit_enabled,
            include_performance=performance_audit_enabled,
        )
    else:
        security_triggers, surface_perf_triggers = [], []
    security_audit_required = bool(security_triggers)

    prescreen_findings: list[PrescreenFinding] = []
    perf_prescreen_findings: list[PrescreenFinding] = []
    if not skip_checks and include_prescreens and not zero_change_exit:
        prescreen_report = run_static_prescreens(
            root,
            diff_text=diff_text,
            changed_paths=[cf.path for cf in reviewable_files if cf.path],
            repo_subpath=repo_subpath,
            exempt_patterns=exempt_patterns,
            include_perf_prescreen=performance_audit_enabled,
        )
        prescreen_findings = prescreen_report.findings
        perf_prescreen_findings = prescreen_report.perf_findings
        checks.extend(prescreen_report.checks)
        ok = not has_failures(checks)

    if performance_audit_enabled and reviewable_files:
        prescreen_perf_triggers: list[PerformanceTrigger] = []
        if perf_prescreen_findings:
            perf_by_path: dict[str, list[str]] = {}
            for pf in perf_prescreen_findings:
                loc = f"{pf.path}:{pf.line}" if pf.line is not None else pf.path
                reason = f"perf_prescreen [{pf.rule_id}] at {loc}: {pf.summary}"
                bucket = perf_by_path.setdefault(pf.path, [])
                if reason not in bucket:
                    bucket.append(reason)
            for p_path, p_reasons in sorted(perf_by_path.items()):
                prescreen_perf_triggers.append(
                    PerformanceTrigger(
                        category="perf_prescreen",
                        path=p_path,
                        reasons=tuple(p_reasons),
                    )
                )
        performance_triggers = list(
            _merge_performance_triggers(surface_perf_triggers, prescreen_perf_triggers)
        )
    else:
        performance_triggers = []
    performance_audit_required = bool(performance_triggers)
    performance_domains = (
        [dom_key for dom_key, _label, _guidance in resolve_perf_focus_domains(performance_triggers)]
        if performance_audit_required
        else []
    )

    interaction_refs = _collect_interaction_refs(
        git_toplevel,
        head_sha=head_sha,
        scope=scope,
        repo_subpath=repo_subpath,
        exempt_patterns=exempt_patterns,
        diff_text=diff_text,
        grep_patterns=grep_patterns,
        auto_refs=auto_refs,
    )

    specialist_routing: DiffSkillRouting | None = None
    if include_skills and not zero_change_exit:
        inventory = discover_skills(
            repo_root=root,
            home_dir=resolved_home,
            include_managed=False,
        )
        sec_files = tuple(dict.fromkeys(t.path for t in security_triggers))
        perf_files = tuple(sorted({t.path for t in performance_triggers}))
        specialist_routing = match_skills_from_paths(
            reviewable_paths,
            inventory,
            security_sensitive=security_audit_required,
            security_files=sec_files,
            performance_sensitive=performance_audit_required,
            performance_files=perf_files,
            include_code_review=True,
            limit=3,
            base_ref=effective_base,
        )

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
        prev_sha=resolved_prev_sha,
        incremental_diff_stat=incremental_diff_stat,
        incremental_diff_text=incremental_diff_text,
        security_audit_enabled=security_audit_enabled,
        security_audit_required=security_audit_required,
        security_triggers=security_triggers,
        performance_audit_enabled=performance_audit_enabled,
        performance_audit_required=performance_audit_required,
        performance_triggers=performance_triggers,
        interaction_refs=interaction_refs,
        specialist_routing=specialist_routing,
        test_result=test_result,
        prescreen_findings=prescreen_findings,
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
        prev_sha=resolved_prev_sha,
        incremental_diff_stat=incremental_diff_stat,
        incremental_diff_text=incremental_diff_text,
        incremental_diff_bytes=incremental_diff_bytes,
        security_audit_enabled=security_audit_enabled,
        security_audit_required=security_audit_required,
        security_triggers=security_triggers,
        performance_audit_enabled=performance_audit_enabled,
        performance_audit_required=performance_audit_required,
        performance_triggers=performance_triggers,
        performance_domains=performance_domains,
        interaction_refs=interaction_refs,
        specialist_routing=specialist_routing,
        test_result=test_result,
        prescreen_findings=prescreen_findings,
    )


def _baseline_subsystem_key(rel_path: str) -> str:
    """Compute deterministic subsystem grouping key for a repo-relative POSIX path."""
    parts = PurePosixPath(rel_path).parts
    if len(parts) <= 1:
        return "(root)"
    if parts[0] in {"src", "packages", "apps"} and len(parts) >= 3:
        return f"{parts[0]}/{parts[1]}"
    return parts[0]


def _parse_ls_files_stage_z(
    raw: str,
    repo_subpath: str,
) -> list[tuple[str, str]]:
    """Parse `git ls-files --stage -z` into deduplicated `(rel_path, git_mode)` pairs."""
    by_path: dict[str, str] = {}
    order: list[str] = []
    for entry in raw.split("\0"):
        if not entry or "\t" not in entry:
            continue
        header, git_path = entry.split("\t", 1)
        mode = header.split(" ", 1)[0].strip()
        if not mode or not git_path:
            continue
        rel, inside = _to_repo_rel(git_path, repo_subpath)
        if not inside or not rel or rel == ".":
            continue
        existing_mode = by_path.get(rel)
        if existing_mode is None:
            by_path[rel] = mode
            order.append(rel)
        elif mode == "120000" and existing_mode != "120000":
            # Prefer symlink mode if any unmerged stage is a symlink.
            by_path[rel] = mode
    return [(rel, by_path[rel]) for rel in order]


def _merge_security_triggers(
    base_triggers: Sequence[SecurityTrigger],
    extra_triggers: Sequence[SecurityTrigger],
) -> tuple[SecurityTrigger, ...]:
    """Merge and deterministically sort SecurityTriggers by `(category, path)`."""
    grouped: dict[tuple[str, str], list[str]] = {}
    for trig in (*base_triggers, *extra_triggers):
        bucket = grouped.setdefault((trig.category, trig.path), [])
        for reason in trig.reasons:
            if reason not in bucket:
                bucket.append(reason)
    return tuple(
        SecurityTrigger(category=cat, path=path, reasons=tuple(reasons))
        for (cat, path), reasons in sorted(grouped.items(), key=lambda kv: (kv[0][0], kv[0][1]))
    )


def _merge_performance_triggers(
    base_triggers: Sequence[PerformanceTrigger],
    extra_triggers: Sequence[PerformanceTrigger],
) -> tuple[PerformanceTrigger, ...]:
    """Merge and deterministically sort PerformanceTriggers by `(category, path)`."""
    grouped: dict[tuple[str, str], list[str]] = {}
    for trig in (*base_triggers, *extra_triggers):
        bucket = grouped.setdefault((trig.category, trig.path), [])
        for reason in trig.reasons:
            if reason not in bucket:
                bucket.append(reason)
    return tuple(
        PerformanceTrigger(category=cat, path=path, reasons=tuple(reasons))
        for (cat, path), reasons in sorted(grouped.items(), key=lambda kv: (kv[0][0], kv[0][1]))
    )


def _format_chunk_specialists_summary(routing: DiffSkillRouting | None) -> str:
    if routing is None:
        return "_skipped_"
    matched_names: list[str] = []
    seen: set[str] = set()
    for dom in routing.domains:
        if dom.matched:
            name = dom.matches[0].skill.name
            if name not in seen:
                seen.add(name)
                matched_names.append(_render_inline_code(name))
    if matched_names:
        return ", ".join(matched_names)
    if routing.unmatched_domains:
        return "_unmatched_"
    return "_none_"


def render_baseline_bundle(
    *,
    mode: str,
    branch: str,
    head_sha: str,
    dirty: bool,
    dirty_files: Sequence[str],
    checks: Sequence[CheckResult],
    skip_checks: bool,
    total_tracked_files: int,
    excluded_files_count: int,
    total_bytes: int,
    max_bytes: int,
    chunks: Sequence[BaselineChunk],
    security_audit_required: bool,
    test_run: TestRunResult | None = None,
    security_audit_enabled: bool = True,
    performance_audit_enabled: bool = True,
    performance_audit_required: bool = False,
) -> str:
    """Render the self-contained Baseline Whole-Repo Sweep Bundle Markdown document."""
    wt_label = "clean" if not dirty else f"dirty ({len(dirty_files)} paths)"
    sec_label = (
        "disabled (`bar.security_audit = false`)"
        if not security_audit_enabled
        else ("yes" if security_audit_required else "no")
    )
    perf_label = (
        "disabled (`bar.performance_audit = false`)"
        if not performance_audit_enabled
        else ("yes" if performance_audit_required else "no")
    )
    lines: list[str] = [
        "# Baseline Whole-Repo Sweep Bundle",
        "",
        "> Do not attempt to read .git/; review only the assigned chunk files listed below.",
        "",
        f"- **Mode:** {_render_inline_code(mode)}",
        f"- **Branch:** {_render_inline_code(branch)}",
        f"- **HEAD:** {_render_inline_code(head_sha)}",
        f"- **Working Tree:** {wt_label}",
        f"- **Tracked Files:** {total_tracked_files}",
        f"- **Excluded Files:** {excluded_files_count}",
        f"- **Total Included Bytes:** {total_bytes}",
        f"- **Max Bytes Per Chunk:** {max_bytes}",
        f"- **Chunks:** {len(chunks)}",
        f"- **Security Audit Required:** {sec_label}",
        f"- **Performance Audit Required:** {perf_label}",
        "",
        "## Pre-Sweep Verification",
        "",
    ]

    if skip_checks and not checks:
        lines.append("_Checks skipped via `--skip-checks`._")
    else:
        if skip_checks:
            lines.append("_Standard pre-sweep checks skipped via `--skip-checks`._")
            lines.append("")
        lines.append("| Status | Check | Detail |")
        lines.append("| --- | --- | --- |")
        for chk in checks:
            lines.append(
                f"| {_escape_md_cell(chk.status)} | {_escape_md_cell(_render_inline_code(chk.name))} "
                f"| {_escape_md_cell(chk.detail)} |"
            )

    lines.extend(["", "## Security Audit Trigger", ""])
    if not security_audit_enabled:
        lines.append("**Security Audit Required:** disabled (`bar.security_audit = false`)")
    elif security_audit_required:
        sec_chunks = [str(ch.index) for ch in chunks if ch.security_audit_required]
        sec_trigger_count = sum(len(ch.security_triggers) for ch in chunks)
        lines.append(
            f"**Security Audit Required:** yes ({sec_trigger_count} trigger(s) across "
            f"chunk(s): {', '.join(sec_chunks)})"
        )
    else:
        lines.append(
            "**Security Audit Required:** no (no security-sensitive surfaces detected)"
        )

    lines.extend(["", "## Performance Audit Trigger", ""])
    if not performance_audit_enabled:
        lines.append("**Performance Audit Required:** disabled (`bar.performance_audit = false`)")
    elif performance_audit_required:
        perf_chunks = [str(ch.index) for ch in chunks if ch.performance_audit_required]
        perf_trigger_count = sum(len(ch.performance_triggers) for ch in chunks)
        lines.append(
            f"**Performance Audit Required:** yes ({perf_trigger_count} trigger(s) across "
            f"chunk(s): {', '.join(perf_chunks)})"
        )
        all_perf_triggers = [trig for ch in chunks for trig in ch.performance_triggers]
        focus_domains = resolve_perf_focus_domains(all_perf_triggers)
        if focus_domains:
            lines.extend(["", "**Audit Focus Areas:**", ""])
            for _dom_key, label, guidance in focus_domains:
                lines.append(f"- **{label}:** {guidance}")
    else:
        lines.append(
            "**Performance Audit Required:** no (no performance-sensitive surfaces detected)"
        )

    if test_run is not None:
        lines.extend(["", "## Verification & Test Run", ""])
        if test_run.timed_out:
            status_label = "TIMED OUT"
            exit_label = "timeout"
        elif test_run.passed:
            status_label = "PASS"
            exit_label = str(test_run.exit_code)
        else:
            status_label = "FAIL"
            exit_label = str(test_run.exit_code)
        cmd_str = redact_secrets_in_text(" ".join(test_run.command))
        lines.extend(
            [
                f"- **Command:** {_render_inline_code(cmd_str)}",
                f"- **Status:** {_render_inline_code(status_label)} (exit `{exit_label}`, {test_run.duration_sec:.2f}s)",
            ]
        )
        if test_run.truncated:
            lines.append("- **Output:** _truncated to last 16 KiB_")
        lines.append("")
        if test_run.output_excerpt:
            lines.append(_render_fenced_block(redact_secrets_in_text(test_run.output_excerpt), "text"))
        else:
            lines.append("_No command output._")

    lines.extend(["", "## Chunk Dispatch Plan", ""])
    if not chunks:
        lines.append("_No non-exempt tracked files to review._")
    else:
        lines.append(
            "| Chunk | Subsystem | Files | Bytes | Oversized | Security Audit | Performance Audit | Specialists |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for chunk in chunks:
            spec_summary = _format_chunk_specialists_summary(chunk.specialist_routing)
            sec_cell = (
                "disabled"
                if not security_audit_enabled
                else ("yes" if chunk.security_audit_required else "no")
            )
            perf_cell = (
                "disabled"
                if not performance_audit_enabled
                else ("yes" if chunk.performance_audit_required else "no")
            )
            lines.append(
                f"| {chunk.index} "
                f"| {_escape_md_cell(_render_inline_code(chunk.subsystem))} "
                f"| {len(chunk.files)} "
                f"| {chunk.total_bytes} "
                f"| {'yes' if chunk.oversized else 'no'} "
                f"| {sec_cell} "
                f"| {perf_cell} "
                f"| {_escape_md_cell(spec_summary)} |"
            )

        for chunk in chunks:
            safe_sub = _sanitize_inline_control_chars(chunk.subsystem)
            ch_sec_label = (
                "disabled (`bar.security_audit = false`)"
                if not security_audit_enabled
                else ("yes" if chunk.security_audit_required else "no")
            )
            ch_perf_label = (
                "disabled (`bar.performance_audit = false`)"
                if not performance_audit_enabled
                else ("yes" if chunk.performance_audit_required else "no")
            )
            lines.extend(
                [
                    "",
                    f"### Chunk {chunk.index}: {_render_inline_code(safe_sub)}",
                    "",
                    f"- **Subsystem:** {_render_inline_code(chunk.subsystem)}",
                    f"- **Files:** {len(chunk.files)}",
                    f"- **Total Bytes:** {chunk.total_bytes}",
                    f"- **Oversized:** {'yes' if chunk.oversized else 'no'}",
                    f"- **Security Audit Required:** {ch_sec_label}",
                    f"- **Performance Audit Required:** {ch_perf_label}",
                ]
            )
            if chunk.security_triggers:
                lines.extend(["", "#### Security Triggers", ""])
                lines.append("| Category | Path | Reasons |")
                lines.append("| --- | --- | --- |")
                for trig in chunk.security_triggers:
                    reasons_text = "; ".join(trig.reasons)
                    lines.append(
                        f"| {_escape_md_cell(_render_inline_code(trig.category))} "
                        f"| {_escape_md_cell(_render_inline_code(trig.path))} "
                        f"| {_escape_md_cell(reasons_text)} |"
                    )
            if chunk.performance_triggers:
                lines.extend(["", "#### Performance Triggers", ""])
                lines.append("| Category | Path | Reasons |")
                lines.append("| --- | --- | --- |")
                for trig in chunk.performance_triggers:
                    reasons_text = "; ".join(trig.reasons)
                    lines.append(
                        f"| {_escape_md_cell(_render_inline_code(trig.category))} "
                        f"| {_escape_md_cell(_render_inline_code(trig.path))} "
                        f"| {_escape_md_cell(reasons_text)} |"
                    )
            if chunk.specialist_routing is not None:
                lines.extend(["", "#### Recommended Specialist Bindings", ""])
                if chunk.specialist_routing.domains:
                    lines.append("| Domain | Matched Specialist | Path | Score |")
                    lines.append("| --- | --- | --- | --- |")
                    for dom in chunk.specialist_routing.domains:
                        if dom.matched:
                            top = dom.matches[0]
                            spec_cell = _escape_md_cell(_render_inline_code(top.skill.name))
                            path_cell = _escape_md_cell(_render_inline_code(str(top.skill.path)))
                            score_cell = f"{top.score:.2f}"
                        else:
                            spec_cell = "_unmatched_"
                            path_cell = "_none_"
                            score_cell = "-"
                        lines.append(
                            f"| {_escape_md_cell(_render_inline_code(dom.domain))} "
                            f"| {spec_cell} | {path_cell} | {score_cell} |"
                        )
                    if chunk.specialist_routing.unmatched_domains:
                        unmatched_csv = ", ".join(
                            _render_inline_code(d) for d in chunk.specialist_routing.unmatched_domains
                        )
                        lines.append("")
                        if chunk.specialist_routing.pause_required:
                            pause_msg = (
                                f"- **Pause Required:** `require_specialist_skills = true` with "
                                f"unmatched domain(s): {unmatched_csv}."
                            )
                            if chunk.specialist_routing.recommended_specialist_catalog:
                                pause_msg += (
                                    " Recommended catalog: "
                                    + _render_inline_code(
                                        chunk.specialist_routing.recommended_specialist_catalog
                                    )
                                )
                            lines.append(pause_msg)
                        else:
                            lines.append(f"- **Unmatched Domains:** {unmatched_csv}")
                else:
                    lines.append("_No reviewable domains inferred._")

            lines.extend(["", "#### Assigned Files", ""])
            for rel_path in chunk.files:
                lines.append(f"- {_render_inline_code(rel_path)}")

    lines.append("")
    return "\n".join(lines)


def prepare_baseline_sweep(
    repo_root: Path,
    *,
    base_ref: str | None = None,
    max_bytes: int = 100_000,
    out_path: Path | str | None = None,
    skip_checks: bool = False,
    allow_protected: bool = False,
    include_skills: bool = True,
    run_tests: bool = False,
    test_cmd: str | None = None,
    test_timeout: int = 300,
    home_dir: Path | None = None,
    disk_usage_fn: Callable[[Path], Any] | None = None,
) -> BaselineSweepReport:
    """Deterministically partition tracked non-exempt files into subsystem baseline sweep chunks."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise SweepPrepError("max_bytes must be a positive integer")
    if test_cmd is not None and not run_tests:
        raise SweepPrepError("--test-cmd requires --run-tests")
    if isinstance(test_timeout, bool) or not isinstance(test_timeout, int) or test_timeout <= 0:
        raise SweepPrepError("test_timeout must be a positive integer")

    raw_repo = Path(repo_root).expanduser()
    try:
        root = resolve_path_strict_cycles(raw_repo)
    except (OSError, RuntimeError) as exc:
        raise SweepPrepError(f"unable to resolve repository directory {repo_root}: {exc}") from exc
    if not root.exists():
        raise SweepPrepError(f"repository directory does not exist: {repo_root}")
    if not root.is_dir():
        raise SweepPrepError(f"repository path is not a directory: {root}")

    resolved_home: Path | None = None
    if home_dir is not None:
        try:
            resolved_home = resolve_path_strict_cycles(Path(home_dir).expanduser())
        except (OSError, RuntimeError) as exc:
            raise SweepPrepError(f"unable to resolve home directory {home_dir}: {exc}") from exc
    cfg, _sources = resolve_config_with_sources(root, home_dir=resolved_home)
    if cfg.mode == "excluded":
        raise SweepPrepError(
            "directory is excluded by user config (projectless.exclude_paths)"
        )

    validated_base_ref: str | None = None
    if base_ref is not None:
        validated_base_ref = _validate_base_ref(base_ref)
    effective_base = (
        validated_base_ref if validated_base_ref is not None else cfg.git.default_branch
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

    head_proc = _run_git(git_toplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
    if head_proc is None or head_proc.returncode != 0 or not _decode_utf8(head_proc.stdout).strip():
        raise SweepPrepError("HEAD has no commits yet")
    head_sha = _decode_utf8(head_proc.stdout).strip()
    if not _OID_HEX_RE.fullmatch(head_sha):
        raise SweepPrepError(f"unexpected HEAD commit OID: {head_sha!r}")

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
        raise SweepPrepError(f"unable to inspect git working tree status: {err_msg}")
    dirty_files = _parse_porcelain_z(_decode_utf8(status_proc.stdout), repo_subpath)
    dirty = bool(dirty_files)

    if skip_checks:
        checks: list[CheckResult] = []
    else:
        checks = _run_pre_sweep_checks(
            root,
            cfg,
            branch=branch,
            effective_base=effective_base,
            dirty=dirty,
            dirty_files=dirty_files,
            allow_protected=allow_protected,
            disk_usage_fn=disk_usage_fn,
            baseline_mode=True,
            explicit_base_ref=validated_base_ref,
        )

    test_run: TestRunResult | None = None
    if run_tests:
        test_run, test_check = _run_opt_in_tests(
            root,
            cfg,
            test_cmd=test_cmd,
            test_timeout=test_timeout,
        )
        checks.append(test_check)

    ok = not has_failures(checks)

    ls_proc = _run_git(
        git_toplevel,
        "-c",
        "core.quotepath=false",
        "ls-files",
        "--stage",
        "-z",
        "--",
        scope,
    )
    if ls_proc is None or ls_proc.returncode != 0:
        err_msg = (
            _decode_utf8(ls_proc.stderr).strip() if ls_proc is not None else "git unavailable"
        )
        raise SweepPrepError(f"unable to list tracked files: {err_msg}")

    tracked = _parse_ls_files_stage_z(_decode_utf8(ls_proc.stdout), repo_subpath)
    total_tracked_files = len(tracked)
    exempt_patterns = _normalize_exempt_patterns(cfg.bar.exempt_review_files)

    excluded_files_count = 0
    by_subsystem: dict[str, list[tuple[str, int]]] = {}
    symlink_triggers_by_path: dict[str, list[str]] = {}
    total_bytes = 0

    for rel_path, git_mode in tracked:
        posix_name = PurePosixPath(rel_path).name
        is_policy_file = posix_name.lower() in _NON_EXEMPT_POLICY_FILENAMES
        if _is_path_exempt(rel_path, exempt_patterns) or (
            not is_policy_file and _is_ignored(rel_path, posix_name, cfg.tests.ignore_globs)
        ):
            excluded_files_count += 1
            continue

        if git_mode == "160000":
            # Git submodule gitlink — skip non-regular entry safely.
            continue

        full_path = root / Path(rel_path)
        if git_mode == "120000":
            symlink_triggers_by_path.setdefault(rel_path, []).append(
                "tracked git symlink (mode 120000)"
            )
            size = 0
        else:
            try:
                contained = assert_contained_path(full_path, root, allow_symlinks=False)
            except ConfigError:
                symlink_triggers_by_path.setdefault(rel_path, []).append(
                    "working tree path traverses or is a symlink/junction"
                )
                size = 0
            else:
                try:
                    is_link = _is_symlink_or_junction(contained)
                except OSError:
                    continue
                if is_link:
                    symlink_triggers_by_path.setdefault(rel_path, []).append(
                        "working tree path is a symlink or junction"
                    )
                    size = 0
                else:
                    try:
                        st = os.lstat(contained)
                    except OSError:
                        continue
                    if stat.S_ISLNK(st.st_mode):
                        symlink_triggers_by_path.setdefault(rel_path, []).append(
                            "working tree path is a symlink or junction"
                        )
                        size = 0
                    elif not stat.S_ISREG(st.st_mode):
                        continue
                    else:
                        size = int(st.st_size)

        subsystem = _baseline_subsystem_key(rel_path)
        by_subsystem.setdefault(subsystem, []).append((rel_path, size))
        total_bytes += size

    inventory = (
        discover_skills(
            repo_root=root,
            home_dir=resolved_home,
            include_managed=False,
        )
        if include_skills
        else None
    )

    raw_chunks: list[tuple[str, tuple[str, ...], int, bool]] = []
    for subsystem in sorted(by_subsystem):
        entries = sorted(by_subsystem[subsystem], key=lambda item: item[0])
        cur_files: list[str] = []
        cur_bytes = 0
        for rel_path, size in entries:
            if size > max_bytes:
                if cur_files:
                    raw_chunks.append((subsystem, tuple(cur_files), cur_bytes, False))
                    cur_files = []
                    cur_bytes = 0
                raw_chunks.append((subsystem, (rel_path,), size, True))
                continue
            if cur_files and cur_bytes + size > max_bytes:
                raw_chunks.append((subsystem, tuple(cur_files), cur_bytes, False))
                cur_files = [rel_path]
                cur_bytes = size
            else:
                cur_files.append(rel_path)
                cur_bytes += size
        if cur_files:
            raw_chunks.append((subsystem, tuple(cur_files), cur_bytes, False))

    security_audit_enabled = cfg.bar.security_audit
    performance_audit_enabled = cfg.bar.performance_audit

    chunks: list[BaselineChunk] = []
    query_cache: dict[tuple[str, int], tuple[SkillMatch, ...]] = {}
    for idx, (subsystem, file_tuple, chunk_bytes, oversized) in enumerate(raw_chunks, start=1):
        if security_audit_enabled or performance_audit_enabled:
            path_triggers, perf_triggers_list = detect_audit_surfaces(
                file_tuple,
                include_security=security_audit_enabled,
                include_performance=performance_audit_enabled,
            )
        else:
            path_triggers, perf_triggers_list = [], []

        if security_audit_enabled:
            extra_symlink_triggers = [
                SecurityTrigger(
                    category="filesystem_symlink",
                    path=p,
                    reasons=tuple(symlink_triggers_by_path[p]),
                )
                for p in file_tuple
                if p in symlink_triggers_by_path
            ]
            merged_triggers = _merge_security_triggers(path_triggers, extra_symlink_triggers)
        else:
            merged_triggers = ()
        chunk_sec_required = bool(merged_triggers)

        perf_triggers = tuple(perf_triggers_list) if performance_audit_enabled else ()
        chunk_perf_required = bool(perf_triggers)

        chunk_routing: DiffSkillRouting | None = None
        if inventory is not None:
            sec_files = tuple(dict.fromkeys(t.path for t in merged_triggers))
            perf_files = tuple(sorted({t.path for t in perf_triggers}))
            chunk_routing = match_skills_from_paths(
                file_tuple,
                inventory,
                security_sensitive=chunk_sec_required,
                security_files=sec_files,
                performance_sensitive=chunk_perf_required,
                performance_files=perf_files,
                include_code_review=True,
                limit=3,
                _query_cache=query_cache,
            )

        chunks.append(
            BaselineChunk(
                index=idx,
                subsystem=subsystem,
                files=file_tuple,
                total_bytes=chunk_bytes,
                oversized=oversized,
                security_audit_required=chunk_sec_required,
                security_triggers=merged_triggers,
                specialist_routing=chunk_routing,
                performance_audit_required=chunk_perf_required,
                performance_triggers=perf_triggers,
            )
        )

    overall_security_required = any(c.security_audit_required for c in chunks)
    overall_performance_required = any(c.performance_audit_required for c in chunks)
    all_baseline_perf_triggers = [
        trig for c in chunks for trig in c.performance_triggers
    ]
    baseline_performance_domains = (
        [
            dom_key
            for dom_key, _label, _guidance in resolve_perf_focus_domains(
                all_baseline_perf_triggers
            )
        ]
        if overall_performance_required
        else []
    )

    bundle_markdown = render_baseline_bundle(
        mode=cfg.mode,
        branch=branch,
        head_sha=head_sha,
        dirty=dirty,
        dirty_files=dirty_files,
        checks=checks,
        skip_checks=skip_checks,
        total_tracked_files=total_tracked_files,
        excluded_files_count=excluded_files_count,
        total_bytes=total_bytes,
        max_bytes=max_bytes,
        chunks=chunks,
        security_audit_required=overall_security_required,
        test_run=test_run,
        security_audit_enabled=security_audit_enabled,
        performance_audit_enabled=performance_audit_enabled,
        performance_audit_required=overall_performance_required,
    )

    bundle_path: Path | None = None
    if out_path is not None:
        bundle_path = _write_bundle_safely(out_path, root, bundle_markdown)

    return BaselineSweepReport(
        ok=ok,
        mode=cfg.mode,
        repo_root=root,
        git_toplevel=git_toplevel,
        branch=branch,
        head_sha=head_sha,
        dirty=dirty,
        dirty_files=dirty_files,
        checks=checks,
        total_tracked_files=total_tracked_files,
        excluded_files_count=excluded_files_count,
        total_bytes=total_bytes,
        max_bytes=max_bytes,
        chunks=chunks,
        security_audit_required=overall_security_required,
        bundle_markdown=bundle_markdown,
        bundle_path=bundle_path,
        test_run=test_run,
        security_audit_enabled=security_audit_enabled,
        performance_audit_enabled=performance_audit_enabled,
        performance_audit_required=overall_performance_required,
        performance_domains=baseline_performance_domains,
    )
