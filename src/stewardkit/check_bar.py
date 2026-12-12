"""Automated Bar gate checker (`stewardkit check-bar`).

Verifies three deterministic Bar invariants:
1. `protected_files`: no unapproved modifications to `bar.protected_files`
   across committed branch diffs (`merge-base..HEAD`), staged changes, and working tree.
2. `doc_readers`: zero test files across all 27 supported languages reading
   repository Markdown docs instead of testing application behavior.
3. `no_test_figures_in_docs`: zero concrete test figures leaked into `docs.tests`
   prose when `bar.no_test_figures_in_docs = true`.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field
import os
from pathlib import Path
import re

from stewardkit.config import (
    ConfigError,
    WorkflowConfig,
    _is_anchored_path,
    _is_symlink_or_junction,
    assert_contained_path,
    resolve_config_with_sources,
    resolve_path_strict_cycles,
)
from stewardkit.doctor import CheckResult, has_failures
from stewardkit._git_utils import (
    _OID_HEX_RE,
    _decode_utf8,
    _is_path_exempt,
    _normalize_exempt_patterns,
    _run_git,
    _to_repo_rel,
    _validate_git_ref,
)
from stewardkit.prescreens import PrescreenFinding, run_static_prescreens
from stewardkit.test_parity import (
    DocReaderFinding,
    _collect_tests_doc_files,
    find_doc_reader_tests,
)
from stewardkit.test_parsers import ALL_LANGUAGE_ADAPTERS, read_regular_utf8_bounded


class CheckBarError(RuntimeError):
    """Raised when `run_check_bar` cannot validate inputs, mode, or git state."""


@dataclass(frozen=True)
class FigureViolation:
    """A concrete numeric/date/currency test figure detected in `docs.tests` prose."""

    file: str
    line: int
    match: str
    reason: str
    excerpt: str


@dataclass
class CheckBarReport:
    """Structured result from `run_check_bar`."""

    ok: bool
    mode: str
    repo_root: Path
    base_ref: str | None
    allow_protected: bool
    checks: list[CheckResult]
    protected_violations: list[str]
    doc_readers: list[DocReaderFinding]
    figure_violations: list[FigureViolation]
    parse_errors: list[str]
    prescreen_findings: list[PrescreenFinding] = field(default_factory=list)


_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_HEADING_RE = re.compile(r"^\s*#{1,6}(?:\s|$)")

# Safe technical non-figure tokens stripped from prose before figure matching (linear-time only).
_SAFE_TECH_TOKEN_RE = re.compile(
    r"(?:"
    r"\b\d++:\d++\b"  # ratios such as 1:1
    r"|\b(?:UTF|ISO|SHA|MD|AES|RSA|ECDSA|BASE|PKCS|IEEE|ECMA|HCL|TLS|SSL|HTTP|HTTPS|HTML|CSS|ES|IPv|OAuth|POSIX|ASCII|ANSI)[/\s#-]?\d++(?:[.-]\d++)*+\b"
    r"|\b(?:RFC|PEP|CVE|CWE|WCAG)\s++\d++(?:\.\d++)*+\b"
    r"|\b(?:Python|Windows|macOS|Linux|Node|Node\.js|Go|Rust|Java|Kotlin|Swift|PHP|Ruby|Perl|Lua|Dart|Scala|Elixir|Gleam|Zig|VB|C#|C\+\+)\s++\d++(?:\.\d++)*+\+?"
    r"|\bv\d++(?:\.\d++)*+\b"
    r"|§\d++(?:\.\d++)*+"
    r"|\b\d++(?:-level|-column|-item|-based|-bit|-way|-to-\d++|-byte|-part|-line|-step|-stage|-tier|-pass)\b"
    r"|\b8\.3\b"
    r")",
    re.IGNORECASE,
)

# Concrete test-figure patterns in priority order (strictly linear-time, possessive quantifiers).
_FIGURE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "currency",
        re.compile(r"[$€£¥]\s*+\d[\d,]*+(?:\.\d++)?+"),
    ),
    (
        "percentage",
        re.compile(r"(?<!\d)\b\d++(?:\.\d++)?+%"),
    ),
    (
        "iso_date",
        re.compile(r"\b(?:19|20)\d{2}-\d{2}-\d{2}\b"),
    ),
    (
        "quantity_with_unit",
        re.compile(
            r"(?<![\d,])\b\d++(?:,\d{3})*+(?:\.\d++)?+\s*+"
            r"(?:ms|sec|secs|seconds?|minutes?|mins?|hours?|hrs?|days?"
            r"|bytes?|kb|kib|mb|mib|gb|gib"
            r"|items?|rows?|entries|files?|lines?|tests?|cases?"
            r"|errors?|warnings?|retries|attempts?|chars?|characters?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "assertion_figure",
        re.compile(
            r"\b(?:returns?|expects?|asserts?|yields?|equals?|produces?|computes?|totals?"
            r"|exits?(?:\s++with)?+(?:\s++code)?+|status(?:\s++code)?+|exit\s++code"
            r"|count\s++of|score\s++of|limit\s++of|threshold\s++of)\s++"
            r"-?\d++(?:,\d{3})*+(?:\.\d++)?+\b",
            re.IGNORECASE,
        ),
    ),
    (
        "decimal_number",
        re.compile(r"(?<!\d)\b\d++\.\d++\b"),
    ),
)


def _validate_bar_base_ref(ref: str) -> str:
    """Reject empty, option-like, whitespace, or control-char git refs."""
    return _validate_git_ref(ref, label="base ref", error_cls=CheckBarError)


def _strip_inline_code_spans(line: str) -> str:
    """Replace CommonMark inline backtick code spans with spaces in O(len(line)) time."""
    if "`" not in line:
        return line
    runs: list[tuple[int, int, int]] = []
    by_len: dict[int, deque[int]] = {}
    i = 0
    n = len(line)
    while i < n:
        if line[i] != "`":
            i += 1
            continue
        j = i + 1
        while j < n and line[j] == "`":
            j += 1
        tick_len = j - i
        run_idx = len(runs)
        runs.append((i, j, tick_len))
        by_len.setdefault(tick_len, deque()).append(run_idx)
        i = j

    out: list[str] = []
    pos = 0
    r = 0
    total_runs = len(runs)
    while r < total_runs:
        start, end, tick_len = runs[r]
        if start < pos:
            r += 1
            continue
        q = by_len[tick_len]
        while q and q[0] <= r:
            q.popleft()
        if q:
            close_r = q.popleft()
            close_end = runs[close_r][1]
            out.append(line[pos:start])
            out.append(" ")
            pos = close_end
            r = close_r + 1
        else:
            out.append(line[pos:end])
            pos = end
            r += 1
    if pos < n:
        out.append(line[pos:])
    return "".join(out)


def _is_path_protected(
    rel_path: str,
    protected_patterns: tuple[str, ...],
    *,
    case_insensitive: bool = False,
) -> bool:
    """Match a git-reported POSIX relative path (preserving literal backslashes) against protected patterns."""
    norm = rel_path
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.strip("/")
    if not norm:
        return False
    if case_insensitive:
        norm_cmp = norm.casefold()
        for prot in protected_patterns:
            prot_cmp = prot.casefold()
            if norm_cmp == prot_cmp or norm_cmp.startswith(prot_cmp + "/"):
                return True
        return False
    for prot in protected_patterns:
        if norm == prot or norm.startswith(prot + "/"):
            return True
    return False


def _is_git_ignorecase(git_toplevel: Path) -> bool:
    """Return True iff git `core.ignorecase` is enabled (defaults to `os.name == 'nt'` when unset)."""
    proc = _run_git(git_toplevel, "config", "--bool", "--get", "core.ignorecase")
    if proc is None or proc.returncode != 0:
        return os.name == "nt"
    val = _decode_utf8(proc.stdout).strip().lower()
    if val == "true":
        return True
    if val == "false":
        return False
    return os.name == "nt"


def _parse_diff_changed_paths_z(raw: str, repo_subpath: str) -> list[str]:
    """Parse `git diff --name-status -z` into repo-relative paths (both sides of renames/copies)."""
    tokens = raw.split("\0")
    out: list[str] = []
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
            for candidate in (old_git, new_git):
                rel, inside = _to_repo_rel(candidate, repo_subpath)
                if inside and rel and rel != ".":
                    out.append(rel)
        else:
            if idx >= total:
                break
            git_path = tokens[idx]
            idx += 1
            rel, inside = _to_repo_rel(git_path, repo_subpath)
            if inside and rel and rel != ".":
                out.append(rel)
    return out


def _parse_porcelain_changed_paths_z(raw: str, repo_subpath: str) -> list[str]:
    """Parse `git status --porcelain -z` into repo-relative paths (including rename/copy source paths)."""
    tokens = raw.split("\0")
    out: list[str] = []
    idx = 0
    total = len(tokens)
    while idx < total:
        entry = tokens[idx]
        idx += 1
        if not entry or len(entry) < 4:
            continue
        xy = entry[:2]
        if xy == "!!":
            continue
        dest_git = entry[3:]
        dest_rel, dest_inside = _to_repo_rel(dest_git, repo_subpath)
        if dest_inside and dest_rel and dest_rel != ".":
            out.append(dest_rel)
        if "R" in xy or "C" in xy:
            if idx < total:
                src_git = tokens[idx]
                idx += 1
                src_rel, src_inside = _to_repo_rel(src_git, repo_subpath)
                if src_inside and src_rel and src_rel != ".":
                    out.append(src_rel)
    return out


def _check_protected_files(
    root: Path,
    cfg: WorkflowConfig,
    *,
    explicit_base_ref: str | None,
    allow_protected: bool,
) -> tuple[CheckResult, list[str]]:
    if cfg.mode != "project":
        return (
            CheckResult(
                "protected_files",
                "PASS",
                "skipped (global mode — no bar.protected_files)",
            ),
            [],
        )
    if not cfg.bar.protected_files:
        return CheckResult("protected_files", "PASS", "no protected files configured"), []

    protected_patterns = _normalize_exempt_patterns(cfg.bar.protected_files)
    if not protected_patterns:
        return CheckResult("protected_files", "PASS", "no protected files configured"), []

    toplevel_proc = _run_git(root, "rev-parse", "--show-toplevel")
    if toplevel_proc is None:
        return (
            CheckResult(
                "protected_files",
                "WARN",
                "git executable not available; cannot verify protected_files",
            ),
            [],
        )
    if toplevel_proc.returncode != 0:
        return (
            CheckResult(
                "protected_files",
                "WARN",
                "not a git repository; cannot verify protected_files",
            ),
            [],
        )
    toplevel_str = _decode_utf8(toplevel_proc.stdout).strip()
    if not toplevel_str:
        return (
            CheckResult(
                "protected_files",
                "WARN",
                "not a git repository; cannot verify protected_files",
            ),
            [],
        )
    try:
        git_toplevel = resolve_path_strict_cycles(Path(toplevel_str))
        rel_sub = root.relative_to(git_toplevel)
    except (OSError, RuntimeError, ValueError) as exc:
        raise CheckBarError(f"unable to resolve git worktree for {root}: {exc}") from exc

    repo_subpath = "" if rel_sub == Path(".") else rel_sub.as_posix()
    scope = f":(literal){repo_subpath}" if repo_subpath else "."

    effective_base = _validate_bar_base_ref(
        explicit_base_ref if explicit_base_ref is not None else cfg.git.default_branch
    )

    changed_paths: set[str] = set()
    advisory_note: str | None = None

    # 1. Committed diff merge-base..HEAD
    head_proc = _run_git(git_toplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
    head_sha = (
        _decode_utf8(head_proc.stdout).strip()
        if head_proc is not None and head_proc.returncode == 0
        else ""
    )
    if not head_sha or not _OID_HEX_RE.fullmatch(head_sha):
        if explicit_base_ref is not None:
            # Verify explicit base ref even if HEAD is unborn? Better: report unborn HEAD advisory unless base invalid
            base_probe = _run_git(
                git_toplevel, "rev-parse", "--verify", "--quiet", f"{effective_base}^{{commit}}"
            )
            if (
                base_probe is None
                or base_probe.returncode != 0
                or not _OID_HEX_RE.fullmatch(_decode_utf8(base_probe.stdout).strip())
            ):
                raise CheckBarError(
                    f"base ref {effective_base!r} could not be resolved; pass --base <ref>"
                )
        advisory_note = "HEAD has no commits yet; inspected working tree only"
    else:
        base_proc = _run_git(
            git_toplevel, "rev-parse", "--verify", "--quiet", f"{effective_base}^{{commit}}"
        )
        base_sha = (
            _decode_utf8(base_proc.stdout).strip()
            if base_proc is not None and base_proc.returncode == 0
            else ""
        )
        if not base_sha or not _OID_HEX_RE.fullmatch(base_sha):
            if explicit_base_ref is not None:
                raise CheckBarError(
                    f"base ref {effective_base!r} could not be resolved; pass --base <ref>"
                )
            advisory_note = f"base ref {effective_base!r} not found; inspected working tree only"
        else:
            mb_proc = _run_git(git_toplevel, "merge-base", base_sha, head_sha)
            mb_sha = (
                _decode_utf8(mb_proc.stdout).strip()
                if mb_proc is not None and mb_proc.returncode == 0
                else ""
            )
            diff_base = mb_sha if _OID_HEX_RE.fullmatch(mb_sha) else base_sha
            diff_proc = _run_git(
                git_toplevel,
                "-c",
                "core.quotepath=false",
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--name-status",
                "-z",
                f"{diff_base}..{head_sha}",
                "--",
                scope,
            )
            if diff_proc is None or diff_proc.returncode != 0:
                err_msg = (
                    _decode_utf8(diff_proc.stderr).strip()
                    if diff_proc is not None
                    else "git unavailable"
                )
                raise CheckBarError(f"unable to inspect git diff against {effective_base!r}: {err_msg}")
            changed_paths.update(
                _parse_diff_changed_paths_z(_decode_utf8(diff_proc.stdout), repo_subpath)
            )

    # 2. Working tree and staged index changes
    status_proc = _run_git(
        git_toplevel,
        "-c",
        "core.quotepath=false",
        "status",
        "--porcelain",
        "-z",
        "--untracked-files=all",
        "--",
        scope,
    )
    if status_proc is None or status_proc.returncode != 0:
        err_msg = (
            _decode_utf8(status_proc.stderr).strip()
            if status_proc is not None
            else "git unavailable"
        )
        raise CheckBarError(f"unable to inspect git working tree status: {err_msg}")
    changed_paths.update(
        _parse_porcelain_changed_paths_z(_decode_utf8(status_proc.stdout), repo_subpath)
    )

    case_insensitive = _is_git_ignorecase(git_toplevel)
    violations = sorted(
        rel
        for rel in changed_paths
        if _is_path_protected(rel, protected_patterns, case_insensitive=case_insensitive)
    )
    if violations:
        sample = ", ".join(violations)
        if allow_protected:
            return (
                CheckResult(
                    "protected_files",
                    "WARN",
                    f"protected file(s) modified (allowed via --allow-protected): {sample}",
                ),
                violations,
            )
        return (
            CheckResult(
                "protected_files",
                "FAIL",
                f"protected file(s) modified without approval: {sample} "
                "— obtain owner approval or pass --allow-protected",
            ),
            violations,
        )

    if advisory_note is not None:
        return (
            CheckResult(
                "protected_files",
                "WARN",
                f"no protected files modified ({advisory_note})",
            ),
            [],
        )
    return CheckResult("protected_files", "PASS", "no protected files modified"), []


def _scan_contained_tests_doc_for_figures(
    root: Path,
    contained: Path,
    *,
    allow_iso_dates: bool = False,
) -> tuple[list[FigureViolation], list[str]]:
    """Scan an already containment-verified `docs.tests` path for concrete test figures."""
    if not (contained.is_file() or contained.is_dir()):
        return [], []

    violations: list[FigureViolation] = []
    parse_errors: list[str] = []

    for df in _collect_tests_doc_files(contained, root):
        rel_file = df.relative_to(root).as_posix()
        try:
            content = read_regular_utf8_bounded(df, nofollow=True)
        except UnicodeDecodeError as exc:
            parse_errors.append(f"{rel_file}: unable to decode UTF-8: {exc}")
            continue
        except OSError as exc:
            parse_errors.append(f"{rel_file}: unable to read file: {exc}")
            continue

        in_fence_prefix = ""

        for line_no, raw_line in enumerate(content.splitlines(), start=1):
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
            if fm:
                fence_seq = fm.group(1)
                info = fm.group(2)
                if not (fence_seq[0] == "`" and "`" in info):
                    in_fence_prefix = fence_seq
                    continue

            if _HEADING_RE.match(raw_line):
                continue

            prose = _strip_inline_code_spans(raw_line)
            prose = _SAFE_TECH_TOKEN_RE.sub(" ", prose)

            occupied_mask = bytearray(len(prose))
            excerpt = raw_line.strip()[:120]

            for reason, pattern in _FIGURE_PATTERNS:
                if allow_iso_dates and reason == "iso_date":
                    continue
                for m in pattern.finditer(prose):
                    start, end = m.span()
                    if any(occupied_mask[start:end]):
                        continue
                    occupied_mask[start:end] = b"\x01" * (end - start)
                    violations.append(
                        FigureViolation(
                            file=rel_file,
                            line=line_no,
                            match=m.group(0),
                            reason=reason,
                            excerpt=excerpt,
                        )
                    )

    return violations, parse_errors


def scan_tests_doc_for_figures(
    repo_root: Path,
    docs_tests_path: str | Path,
    *,
    allow_iso_dates: bool = False,
) -> tuple[list[FigureViolation], list[str]]:
    """Scan `docs.tests` (file or directory) for concrete test figures leaked into prose."""
    root = resolve_path_strict_cycles(Path(repo_root).expanduser())
    doc_raw = str(docs_tests_path)
    doc_path = Path(docs_tests_path).expanduser()
    if not _is_anchored_path(doc_raw) and not _is_anchored_path(doc_path):
        doc_path = root / doc_path

    try:
        contained = assert_contained_path(doc_path, root, allow_symlinks=False)
    except ConfigError as exc:
        return [], [str(exc)]

    return _scan_contained_tests_doc_for_figures(
        root,
        contained,
        allow_iso_dates=allow_iso_dates,
    )


def _check_doc_readers_gate(
    root: Path,
    cfg: WorkflowConfig,
    parse_errors: list[str],
) -> tuple[CheckResult, list[DocReaderFinding]]:
    if not cfg.tests.check_doc_readers:
        return (
            CheckResult(
                "doc_readers",
                "PASS",
                "disabled by config (tests.check_doc_readers = false)",
            ),
            [],
        )

    doc_parse_errors: list[str] = []
    findings = find_doc_reader_tests(
        root,
        test_roots=cfg.tests.roots,
        ignore_globs=cfg.tests.ignore_globs,
        parse_errors=doc_parse_errors,
    )
    parse_errors.extend(doc_parse_errors)

    if findings or doc_parse_errors:
        parts: list[str] = []
        if findings:
            first = findings[0]
            parts.append(
                f"{len(findings)} doc-reader violation(s) "
                f"(e.g., {first.file}:{first.line} [{first.language}] reads {first.doc_ref})"
            )
        if doc_parse_errors:
            parts.append(f"{len(doc_parse_errors)} parse error(s)")
        return CheckResult("doc_readers", "FAIL", "; ".join(parts)), findings

    return (
        CheckResult(
            "doc_readers",
            "PASS",
            f"0 doc-reader violations across {len(ALL_LANGUAGE_ADAPTERS)} supported languages",
        ),
        [],
    )


def _check_no_test_figures_gate(
    root: Path,
    cfg: WorkflowConfig,
    parse_errors: list[str],
) -> tuple[CheckResult, list[FigureViolation]]:
    if cfg.mode != "project":
        return (
            CheckResult(
                "no_test_figures_in_docs",
                "PASS",
                "skipped (global mode — no docs.tests)",
            ),
            [],
        )
    if not cfg.bar.no_test_figures_in_docs:
        return (
            CheckResult(
                "no_test_figures_in_docs",
                "PASS",
                "disabled by config (bar.no_test_figures_in_docs = false)",
            ),
            [],
        )

    docs_tests = cfg.docs.tests
    doc_raw = str(docs_tests)
    doc_path = Path(docs_tests).expanduser()
    if not _is_anchored_path(doc_raw) and not _is_anchored_path(doc_path):
        doc_path = root / doc_path

    try:
        contained = assert_contained_path(doc_path, root, allow_symlinks=False)
    except ConfigError as exc:
        parse_errors.append(str(exc))
        return CheckResult("no_test_figures_in_docs", "FAIL", str(exc)), []

    if not (contained.is_file() or contained.is_dir()):
        if not cfg.bar.require_tests_doc_parity:
            return (
                CheckResult(
                    "no_test_figures_in_docs",
                    "PASS",
                    f"skipped ({docs_tests} not present; bar.require_tests_doc_parity = false)",
                ),
                [],
            )
        return (
            CheckResult("no_test_figures_in_docs", "WARN", f"{docs_tests} not found"),
            [],
        )

    violations, fig_parse_errors = _scan_contained_tests_doc_for_figures(
        root,
        contained,
        allow_iso_dates=cfg.bar.real_cases_only,
    )
    parse_errors.extend(fig_parse_errors)

    if violations or fig_parse_errors:
        parts: list[str] = []
        if violations:
            first = violations[0]
            parts.append(
                f"{len(violations)} concrete test figure(s) in {docs_tests} "
                f"(e.g., {first.file}:{first.line} {first.reason}: {first.match!r})"
            )
        if fig_parse_errors:
            parts.append(f"{len(fig_parse_errors)} parse error(s)")
        return CheckResult("no_test_figures_in_docs", "FAIL", "; ".join(parts)), violations

    return (
        CheckResult(
            "no_test_figures_in_docs",
            "PASS",
            f"0 concrete test figures in {docs_tests}",
        ),
        [],
    )


_MAX_UNTRACKED_DIFF_FILES = 100
_MAX_UNTRACKED_FILE_BYTES = 256 * 1024
_MAX_UNTRACKED_TOTAL_BYTES = 1024 * 1024


def _partition_diff_paths_z(
    raw: str,
    repo_subpath: str,
    exempt_patterns: tuple[str, ...],
) -> tuple[list[str], list[str]]:
    """Partition `git diff --name-status -z` into `(reviewable_rel_paths, exempt_git_paths)`."""
    tokens = raw.split("\0")
    reviewable_rel: list[str] = []
    seen_rel: set[str] = set()
    reviewable_git: set[str] = set()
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
            if is_exempt:
                exempt_git_candidates.extend((old_git, new_git))
            else:
                reviewable_git.add(old_git)
                reviewable_git.add(new_git)
                if new_inside and new_rel and new_rel != "." and new_rel not in seen_rel:
                    seen_rel.add(new_rel)
                    reviewable_rel.append(new_rel)
        else:
            if idx >= total:
                break
            git_path = tokens[idx]
            idx += 1
            rel, inside = _to_repo_rel(git_path, repo_subpath)
            is_exempt = inside and _is_path_exempt(rel, exempt_patterns)
            if is_exempt:
                exempt_git_candidates.append(git_path)
            else:
                reviewable_git.add(git_path)
                if inside and rel and rel != "." and rel not in seen_rel:
                    seen_rel.add(rel)
                    reviewable_rel.append(rel)

    exempt_git: list[str] = []
    seen_ex: set[str] = set()
    for p in exempt_git_candidates:
        if p not in reviewable_git and p not in seen_ex:
            seen_ex.add(p)
            exempt_git.append(p)
    return reviewable_rel, exempt_git


def _parse_porcelain_untracked_z(raw: str, repo_subpath: str) -> list[tuple[str, str]]:
    """Return `(rel_path, git_path)` pairs for untracked (`??`) files in `git status -z`."""
    tokens = raw.split("\0")
    untracked: list[tuple[str, str]] = []
    idx = 0
    total = len(tokens)
    while idx < total:
        entry = tokens[idx]
        idx += 1
        if not entry or len(entry) < 4:
            continue
        xy = entry[:2]
        git_path = entry[3:]
        if "R" in xy or "C" in xy:
            if idx < total:
                idx += 1
            continue
        if xy == "??":
            rel, inside = _to_repo_rel(git_path, repo_subpath)
            if inside and rel and rel != ".":
                untracked.append((rel, git_path))
    return untracked


def _escape_synthetic_diff_path(path: str) -> str:
    """Escape control characters in synthetic diff headers so filenames cannot inject diff syntax."""
    return (
        path.replace("\\", "\\\\")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )


def _synthesize_untracked_diff(
    root: Path,
    untracked: Sequence[tuple[str, str]],
    exempt_patterns: tuple[str, ...],
) -> tuple[str, list[str]]:
    """Build bounded unified-diff hunks for small regular non-symlink untracked files."""
    chunks: list[str] = []
    added_rel_paths: list[str] = []
    total_bytes = 0

    for rel, git_path in untracked:
        if _is_path_exempt(rel, exempt_patterns):
            continue
        if len(added_rel_paths) >= _MAX_UNTRACKED_DIFF_FILES:
            break
        added_rel_paths.append(rel)
        if total_bytes >= _MAX_UNTRACKED_TOTAL_BYTES:
            continue
        candidate = root / Path(rel)
        try:
            contained = assert_contained_path(candidate, root, allow_symlinks=False)
            if _is_symlink_or_junction(contained):
                continue
            if not contained.is_file():
                continue
            remaining = _MAX_UNTRACKED_TOTAL_BYTES - total_bytes
            cap = min(_MAX_UNTRACKED_FILE_BYTES, remaining)
            text = read_regular_utf8_bounded(contained, max_bytes=cap, nofollow=True)
        except (ConfigError, OSError, UnicodeDecodeError):
            continue
        if "\x00" in text:
            continue
        total_bytes += len(text.encode("utf-8"))
        lines = text.split("\n")
        if lines and lines[-1] == "":
            lines = lines[:-1]
        if not lines:
            continue
        safe_git_path = _escape_synthetic_diff_path(git_path)
        safe_rel_path = _escape_synthetic_diff_path(rel)
        if exempt_patterns and _is_path_exempt(safe_rel_path, exempt_patterns):
            safe_git_path = f"{safe_git_path}#untracked"
        header = (
            f"diff --git a/{safe_git_path} b/{safe_git_path}\n"
            f"--- /dev/null\n"
            f"+++ b/{safe_git_path}\n"
            f"@@ -0,0 +1,{len(lines)} @@\n"
        )
        body = "".join(f"+{ln}\n" for ln in lines)
        chunks.append(header + body)

    return "".join(chunks), added_rel_paths


def _collect_git_prescreen_inputs(
    root: Path,
    cfg: WorkflowConfig,
    *,
    explicit_base_ref: str | None,
) -> tuple[str, list[str], str, tuple[str, ...]] | None:
    """Collect non-exempt branch + working-tree diff and changed paths for `check-bar` prescreens."""
    toplevel_proc = _run_git(root, "rev-parse", "--show-toplevel")
    if toplevel_proc is None or toplevel_proc.returncode != 0:
        return None
    toplevel_str = _decode_utf8(toplevel_proc.stdout).strip()
    if not toplevel_str:
        return None
    try:
        git_toplevel = resolve_path_strict_cycles(Path(toplevel_str))
        rel_sub = root.relative_to(git_toplevel)
    except (OSError, RuntimeError, ValueError):
        return None

    repo_subpath = "" if rel_sub == Path(".") else rel_sub.as_posix()
    scope = f":(literal){repo_subpath}" if repo_subpath else "."
    exempt_patterns = _normalize_exempt_patterns(cfg.bar.exempt_review_files)

    effective_base = _validate_bar_base_ref(
        explicit_base_ref if explicit_base_ref is not None else cfg.git.default_branch
    )

    head_proc = _run_git(git_toplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
    head_sha = (
        _decode_utf8(head_proc.stdout).strip()
        if head_proc is not None and head_proc.returncode == 0
        else ""
    )

    diff_target_args: list[str]
    if not head_sha or not _OID_HEX_RE.fullmatch(head_sha):
        if explicit_base_ref is not None:
            base_probe = _run_git(
                git_toplevel,
                "rev-parse",
                "--verify",
                "--quiet",
                f"{effective_base}^{{commit}}",
            )
            if (
                base_probe is None
                or base_probe.returncode != 0
                or not _OID_HEX_RE.fullmatch(_decode_utf8(base_probe.stdout).strip())
            ):
                raise CheckBarError(
                    f"base ref {effective_base!r} could not be resolved; pass --base <ref>"
                )
        diff_target_args = ["--cached"]
    else:
        base_proc = _run_git(
            git_toplevel,
            "rev-parse",
            "--verify",
            "--quiet",
            f"{effective_base}^{{commit}}",
        )
        base_sha = (
            _decode_utf8(base_proc.stdout).strip()
            if base_proc is not None and base_proc.returncode == 0
            else ""
        )
        if not base_sha or not _OID_HEX_RE.fullmatch(base_sha):
            if explicit_base_ref is not None:
                raise CheckBarError(
                    f"base ref {effective_base!r} could not be resolved; pass --base <ref>"
                )
            diff_target_args = [head_sha]
        else:
            mb_proc = _run_git(git_toplevel, "merge-base", base_sha, head_sha)
            mb_sha = (
                _decode_utf8(mb_proc.stdout).strip()
                if mb_proc is not None and mb_proc.returncode == 0
                else ""
            )
            diff_base = mb_sha if _OID_HEX_RE.fullmatch(mb_sha) else base_sha
            diff_target_args = [diff_base]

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
        *diff_target_args,
        "--",
        scope,
    )
    if ns_proc is None or ns_proc.returncode != 0:
        err_msg = (
            _decode_utf8(ns_proc.stderr).strip()
            if ns_proc is not None
            else "git unavailable"
        )
        raise CheckBarError(f"unable to list git diff paths for prescreens: {err_msg}")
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
            *diff_target_args,
            *pathspecs,
        )
        if diff_proc is None or diff_proc.returncode != 0:
            err_msg = (
                _decode_utf8(diff_proc.stderr).strip()
                if diff_proc is not None
                else "git unavailable"
            )
            raise CheckBarError(f"unable to generate git diff for prescreens: {err_msg}")
        diff_text = _decode_utf8(diff_proc.stdout)

    status_proc = _run_git(
        git_toplevel,
        "-c",
        "core.quotepath=false",
        "status",
        "--porcelain",
        "-z",
        "--untracked-files=all",
        "--",
        scope,
    )
    if status_proc is None or status_proc.returncode != 0:
        err_msg = (
            _decode_utf8(status_proc.stderr).strip()
            if status_proc is not None
            else "git unavailable"
        )
        raise CheckBarError(f"unable to inspect working tree status for prescreens: {err_msg}")
    untracked = _parse_porcelain_untracked_z(_decode_utf8(status_proc.stdout), repo_subpath)
    if untracked:
        untracked_diff, untracked_rel = _synthesize_untracked_diff(
            root, untracked, exempt_patterns
        )
        if untracked_diff:
            if diff_text and not diff_text.endswith("\n"):
                diff_text += "\n"
            diff_text += untracked_diff
        seen_rel = set(reviewable_rel)
        for rel in untracked_rel:
            if rel not in seen_rel:
                seen_rel.add(rel)
                reviewable_rel.append(rel)

    return diff_text, reviewable_rel, repo_subpath, exempt_patterns


def run_check_bar(
    repo_root: Path,
    *,
    base_ref: str | None = None,
    allow_protected: bool = False,
    include_prescreens: bool = True,
    home_dir: Path | None = None,
) -> CheckBarReport:
    """Run all automated Bar gates (`protected_files`, `doc_readers`, `no_test_figures_in_docs`, prescreens)."""
    raw_repo = Path(repo_root).expanduser()
    try:
        root = resolve_path_strict_cycles(raw_repo)
    except (OSError, RuntimeError) as exc:
        raise CheckBarError(f"unable to resolve repository directory {repo_root}: {exc}") from exc
    if not root.exists():
        raise CheckBarError(f"repository directory does not exist: {repo_root}")
    if not root.is_dir():
        raise CheckBarError(f"repository path is not a directory: {root}")

    resolved_home: Path | None = None
    if home_dir is not None:
        try:
            resolved_home = resolve_path_strict_cycles(Path(home_dir).expanduser())
        except (OSError, RuntimeError) as exc:
            raise CheckBarError(f"unable to resolve home directory {home_dir}: {exc}") from exc

    cfg, _sources = resolve_config_with_sources(root, home_dir=resolved_home)
    if cfg.mode == "excluded":
        raise CheckBarError(
            "directory is excluded by user config (projectless.exclude_paths)"
        )

    validated_base: str | None = None
    if base_ref is not None:
        validated_base = _validate_bar_base_ref(base_ref)

    parse_errors: list[str] = []

    prot_check, protected_violations = _check_protected_files(
        root,
        cfg,
        explicit_base_ref=validated_base,
        allow_protected=allow_protected,
    )
    doc_check, doc_readers = _check_doc_readers_gate(root, cfg, parse_errors)
    fig_check, figure_violations = _check_no_test_figures_gate(root, cfg, parse_errors)

    checks = [prot_check, doc_check, fig_check]
    prescreen_findings: list[PrescreenFinding] = []
    if include_prescreens:
        git_inputs = _collect_git_prescreen_inputs(
            root,
            cfg,
            explicit_base_ref=validated_base,
        )
        if git_inputs is not None:
            diff_text, changed_paths, repo_subpath, exempt_patterns = git_inputs
            ps_report = run_static_prescreens(
                root,
                diff_text=diff_text,
                changed_paths=changed_paths,
                repo_subpath=repo_subpath,
                exempt_patterns=exempt_patterns,
                include_perf_prescreen=cfg.bar.performance_audit,
            )
            checks.extend(ps_report.checks)
            prescreen_findings = ps_report.findings

    report_base = (
        validated_base
        if validated_base is not None
        else (cfg.git.default_branch if cfg.mode == "project" else None)
    )

    return CheckBarReport(
        ok=not has_failures(checks),
        mode=cfg.mode,
        repo_root=root,
        base_ref=report_base,
        allow_protected=allow_protected,
        checks=checks,
        protected_violations=protected_violations,
        doc_readers=doc_readers,
        figure_violations=figure_violations,
        parse_errors=parse_errors,
        prescreen_findings=prescreen_findings,
    )
