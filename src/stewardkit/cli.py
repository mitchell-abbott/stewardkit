"""Command-line interface for `stewardkit`."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
from pathlib import Path
import re
import sys
import tomllib
from typing import Any

from stewardkit import __version__
from stewardkit.check_bar import CheckBarError, run_check_bar
from stewardkit.config import (
    CONFIG_FILENAME,
    DEFAULT_SPECIALIST_CATALOG,
    LOCAL_CONFIG_FILENAME,
    VALID_CLOCK_FORMATS,
    VALID_DELIVERY_MODES,
    VALID_HARNESSES,
    VALID_MERGE_STRATEGIES,
    VALID_ORCHESTRATION_MODES,
    VALID_PROFILES,
    VALID_STATE_MODES,
    ConfigError,
    WorkflowConfig,
    config_to_dict,
    detect_git_context,
    external_state_dir,
    find_repo_root,
    is_legacy_default_harnesses,
    load_config,
    load_user_config_data,
    resolve_config_with_sources,
    resolve_path_strict_cycles,
    resolve_timezone,
    user_config_path,
    write_user_config,
)
from stewardkit.delivery import DeliveryError, check_delivery, cleanup_artifacts
from stewardkit.detect import DetectError, detect_repo_onboarding
from stewardkit.doctor import has_failures, run_doctor
from stewardkit.findings import (
    FindingsActionResult,
    FindingsError,
    archive_findings,
    complete_branch,
    drop_finding,
    record_finding,
)
from stewardkit.harnesses import HARNESS_SPECS, resolve_harness_paths
from stewardkit.installer import (
    find_kit_root,
    init_repo,
    install_global,
    sync_repo,
    uninstall_repo,
)
from stewardkit.markers import MarkerError
from stewardkit.nits import NitsError, add_nit, archive_nits, sync_nits_github
from stewardkit.prescreens import PrescreenFinding, redact_secrets_in_text
from stewardkit.scaffold_ci import ScaffoldCIError, scaffold_ci as run_scaffold_ci
from stewardkit.skills import (
    DiffSkillRouting,
    SkillsError,
    discover_skills,
    match_skills,
    match_skills_from_diff,
)
from stewardkit.sweep_prep import SweepPrepError, prepare_baseline_sweep, prepare_sweep
from stewardkit.test_parity import (
    SUPPORTED_LANGUAGE_SUMMARY,
    check_tests_parity,
    find_doc_reader_tests,
    group_missing_tests_by_file,
    render_missing_test_stubs,
)


def _flatten_csv(values: Sequence[str] | None) -> list[str] | None:
    if values is None:
        return None
    out: list[str] = []
    for item in values:
        for part in item.split(","):
            cleaned = part.strip()
            if cleaned:
                out.append(cleaned)
    return out


def _print_table(rows: Sequence[tuple[str, str, str]]) -> None:
    if not rows:
        return
    col1 = max(len(r[0]) for r in rows)
    col2 = max(len(r[1]) for r in rows)
    for status, label, detail in rows:
        print(f"{status:<{col1}}  {label:<{col2}}  {detail}")


_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_ANSI_ESCAPE_RE = re.compile(
    r"(?:"
    r"\x1b\[[0-?]*+[ -/]*+[@-~]"
    r"|\x9b[0-?]*+[ -/]*+[@-~]"
    r"|\x1b\][^\x07\x1b\x9c]*+(?:\x07|\x1b\\|\x9c|(?=\x1b)|\Z)"
    r"|\x9d[^\x07\x1b\x9c]*+(?:\x07|\x1b\\|\x9c|(?=\x1b)|\Z)"
    r"|(?:\x1b[PX^_]|\x90|\x98|\x9e|\x9f)[^\x1b\x9c]*+(?:\x1b\\|\x9c|(?=\x1b)|\Z)"
    r"|\x1b[@-Z\\-_]"
    r"|\x1b"
    r")"
)
_LINE_BREAK_CTRL_RE = re.compile(r"[\t\n\r\v\f\x85\u2028\u2029]")
_DISALLOWED_TERMINAL_CTRL_RE = re.compile(
    r"[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)


def _sanitize_surrogates(text: str) -> str:
    return _SURROGATE_RE.sub("\ufffd", text)


def _sanitize_terminal_text(text: str) -> str:
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    cleaned = _sanitize_surrogates(cleaned)
    cleaned = _LINE_BREAK_CTRL_RE.sub(" ", cleaned)
    cleaned = _DISALLOWED_TERMINAL_CTRL_RE.sub("", cleaned)
    return " ".join(cleaned.split())


def _sanitize_multiline_terminal_text(text: str) -> str:
    """Strip ANSI escapes, surrogates, and control chars while preserving LF newlines."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    cleaned_lines: list[str] = []
    for line in lines:
        c = _ANSI_ESCAPE_RE.sub("", line)
        c = _sanitize_surrogates(c)
        c = _LINE_BREAK_CTRL_RE.sub(" ", c)
        c = _DISALLOWED_TERMINAL_CTRL_RE.sub("", c)
        cleaned_lines.append(c)
    return "\n".join(cleaned_lines)


def _emit_json(payload: dict[str, Any]) -> None:
    print(_sanitize_surrogates(json.dumps(payload, indent=2, ensure_ascii=False)))


def _emit_error(command: str, exc: Exception, *, as_json: bool) -> int:
    if as_json:
        _emit_json({"ok": False, "error": str(exc)})
    else:
        print(f"FAIL  {command}  {_sanitize_terminal_text(str(exc))}", file=sys.stderr)
    return 1


def _cmd_install_global(args: argparse.Namespace) -> int:
    try:
        if args.all and args.harnesses:
            raise ValueError("cannot combine --all with --harnesses")
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser())
            if args.home
            else Path.home()
        )
        if args.kit_root:
            kit_root = resolve_path_strict_cycles(Path(args.kit_root).expanduser())
        else:
            try:
                kit_root = find_kit_root()
            except FileNotFoundError:
                if not args.uninstall:
                    raise
                installed_plugin = resolve_harness_paths(
                    HARNESS_SPECS["antigravity"], home=home_dir
                ).global_dir
                if installed_plugin.is_dir():
                    kit_root = resolve_path_strict_cycles(installed_plugin)
                else:
                    kit_root = home_dir / ".stewardkit-uninstall-noop"
        harnesses = _flatten_csv(args.harnesses)
        actions = install_global(
            kit_root=kit_root,
            home_dir=home_dir,
            harnesses=harnesses,
            mode=args.mode,
            with_global_rules=args.with_global_rules,
            uninstall=args.uninstall,
            dry_run=args.dry_run,
            install_all=args.all,
        )
    except (ConfigError, MarkerError, FileNotFoundError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("install-global", exc, as_json=args.json)

    if args.json:
        _emit_json(
            {
                "ok": True,
                "mode": args.mode,
                "dry_run": bool(args.dry_run),
                "uninstall": bool(args.uninstall),
                "actions": [
                    {
                        "harness": a.harness,
                        "action": a.action,
                        "path": str(a.target),
                        "detail": a.detail,
                    }
                    for a in actions
                ],
            }
        )
        return 0

    prefix = "[dry-run] " if args.dry_run else ""
    rows = [
        ("PASS", f"{a.harness}:{a.action}", f"{prefix}{a.target} ({a.detail})")
        for a in actions
    ]
    _print_table(rows)
    return 0


def _find_detect_conflicts(args: argparse.Namespace) -> list[str]:
    checks: tuple[tuple[str, bool], ...] = (
        ("--harnesses", args.harnesses is not None),
        ("--antigravity-file", args.antigravity_file is not None),
        ("--junie-legacy-guidelines", bool(args.junie_legacy_guidelines)),
        ("--copilot-apply-to", args.copilot_apply_to is not None),
        ("--profile", args.profile is not None),
        ("--team", bool(args.team)),
        ("--orchestration-mode", args.orchestration_mode is not None),
        ("--require-specialist-skills", args.require_specialist_skills is not None),
        ("--delivery-mode", args.delivery_mode is not None),
        ("--require-tests-doc-parity", args.require_tests_doc_parity is not None),
        ("--recommended-specialist-catalog", args.recommended_specialist_catalog is not None),
        ("--real-cases-only", args.real_cases_only is not None),
        ("--no-security-audit", bool(args.no_security_audit)),
        ("--no-performance-audit", bool(args.no_performance_audit)),
        ("--default-branch", args.default_branch is not None),
        ("--merge-strategy", args.merge_strategy is not None),
        ("--min-free-disk-gb", args.min_free_disk_gb is not None),
        ("--disk-check-path", args.disk_check_path is not None),
        ("--timezone", args.timezone is not None),
        ("--clock-format", args.clock_format is not None),
        ("--nits-dir", args.nits_dir is not None),
        ("--docs-intent", args.docs_intent is not None),
        ("--docs-how-it-works", args.docs_how_it_works is not None),
        ("--docs-tests", args.docs_tests is not None),
        ("--docs-findings", args.docs_findings is not None),
        ("--test-roots", args.test_roots is not None),
        ("--scaffold-docs", bool(args.scaffold_docs)),
        ("--scaffold-ci", bool(args.scaffold_ci)),
        ("--force", bool(args.force)),
        ("--full", bool(args.full)),
        ("--update-gitignore", bool(args.update_gitignore)),
        ("--update-gitattributes", bool(args.update_gitattributes)),
        ("--dry-run", bool(args.dry_run)),
    )
    return [flag for flag, present in checks if present]


def _cmd_init(args: argparse.Namespace) -> int:
    try:
        repo = resolve_path_strict_cycles(Path(args.repo).expanduser())
        if args.detect:
            conflicts = _find_detect_conflicts(args)
            if conflicts:
                raise ValueError(
                    f"cannot combine --detect with mutating flag(s): {', '.join(conflicts)}"
                )
            home_dir = (
                resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
            )
            det = detect_repo_onboarding(repo, home_dir=home_dir)
            if args.json:
                _emit_json(
                    {
                        "ok": True,
                        "detect": True,
                        "repo": str(det.repo_root),
                        "is_git_repo": det.is_git_repo,
                        "default_branch": det.default_branch,
                        "commit_count": det.commit_count,
                        "author_count": det.author_count,
                        "has_codeowners": det.has_codeowners,
                        "has_workflows": det.has_workflows,
                        "has_gitattributes": det.has_gitattributes,
                        "team_detected": det.team_detected,
                        "has_stewardkit_config": det.has_stewardkit_config,
                        "has_local_config": det.has_local_config,
                        "existing_rule_files": [
                            {
                                "path": rf.path,
                                "bytes": rf.bytes,
                                "has_managed_markers": rf.has_managed_markers,
                            }
                            for rf in det.existing_rule_files
                        ],
                        "has_readme": det.has_readme,
                        "existing_docs": dict(det.existing_docs),
                        "gitignore_has_local_config": det.gitignore_has_local_config,
                        "installed_harnesses": list(det.installed_harnesses),
                        "specialist_skill_count": det.specialist_skill_count,
                        "detected_test_roots": list(det.detected_test_roots),
                        "detected_languages": list(det.detected_languages),
                        "detected_companion_formats": list(det.detected_companion_formats),
                        "detected_test_files": det.detected_test_files,
                        "unsupported_test_files": list(det.unsupported_test_files),
                        "scan_truncated": det.scan_truncated,
                        "recommended_profile": det.recommended_profile,
                        "recommended_team": det.recommended_team,
                        "recommended_antigravity_file": det.recommended_antigravity_file,
                        "recommended_default_branch": det.recommended_default_branch,
                        "recommended_test_roots": list(det.recommended_test_roots),
                        "recommended_flags": list(det.recommended_flags),
                        "recommended_command": det.recommended_command,
                    }
                )
                return 0

            git_detail = (
                f"branch={det.default_branch}, commits={det.commit_count}, "
                f"authors={det.author_count}, team={'yes' if det.team_detected else 'no'}"
                if det.is_git_repo
                else "not a git repo"
            )
            rules_detail = (
                ", ".join(
                    f"{rf.path} ({rf.bytes}B{'*' if rf.has_managed_markers else ''})"
                    for rf in det.existing_rule_files
                )
                if det.existing_rule_files
                else "(none)"
            )
            present_docs = [k for k, v in det.existing_docs.items() if v]
            docs_detail = ", ".join(present_docs) if present_docs else "(none)"
            harnesses_detail = (
                ", ".join(det.installed_harnesses) if det.installed_harnesses else "(none)"
            )
            langs_detail = (
                ", ".join(det.detected_languages) if det.detected_languages else "(none)"
            )
            roots_detail = (
                ", ".join(det.detected_test_roots) if det.detected_test_roots else "(none)"
            )
            rows: list[tuple[str, str, str]] = [
                ("INFO", "repo", _sanitize_terminal_text(str(det.repo_root))),
                ("INFO", "git", _sanitize_terminal_text(git_detail)),
                (
                    "INFO",
                    "config",
                    f"stewardkit={'yes' if det.has_stewardkit_config else 'no'}, "
                    f"local={'yes' if det.has_local_config else 'no'}, "
                    f"gitignore_local={'yes' if det.gitignore_has_local_config else 'no'}",
                ),
                ("INFO", "rules", _sanitize_terminal_text(rules_detail)),
                (
                    "INFO",
                    "docs",
                    _sanitize_terminal_text(
                        f"readme={'yes' if det.has_readme else 'no'}, existing={docs_detail}"
                    ),
                ),
                (
                    "INFO",
                    "harnesses",
                    _sanitize_terminal_text(
                        f"{harnesses_detail} (specialist_skills={det.specialist_skill_count})"
                    ),
                ),
                (
                    "INFO",
                    "tests",
                    _sanitize_terminal_text(
                        f"files={det.detected_test_files}, roots={roots_detail}, languages={langs_detail}"
                    ),
                ),
            ]
            if det.detected_companion_formats:
                companions_detail = ", ".join(det.detected_companion_formats)
                rows.append(
                    (
                        "INFO",
                        "companion",
                        _sanitize_terminal_text(f"Companion formats: {companions_detail}"),
                    )
                )
            rows.append(
                (
                    "INFO",
                    "recommended",
                    _sanitize_terminal_text(det.recommended_command),
                )
            )
            if det.unsupported_test_files:
                rows.append(
                    (
                        "WARN",
                        "unsupported_tests",
                        _sanitize_terminal_text(
                            f"{len(det.unsupported_test_files)} unsupported test file(s)"
                        ),
                    )
                )
            if det.scan_truncated:
                rows.append(
                    (
                        "WARN",
                        "scan",
                        "test discovery scan reached walk cap (5000 files / 2000 dirs / 10000 entries)",
                    )
                )
            _print_table(rows)
            return 0

        if args.home is not None:
            raise ValueError("--home requires --detect")

        effective_profile = args.profile if args.profile is not None else "standard"
        effective_antigravity = (
            args.antigravity_file if args.antigravity_file is not None else "AGENTS.md"
        )
        effective_copilot = (
            args.copilot_apply_to if args.copilot_apply_to is not None else "**"
        )
        effective_catalog = (
            args.recommended_specialist_catalog
            if args.recommended_specialist_catalog is not None
            else DEFAULT_SPECIALIST_CATALOG
        )
        effective_branch = (
            args.default_branch if args.default_branch is not None else "main"
        )
        effective_merge = (
            args.merge_strategy if args.merge_strategy is not None else "no-ff"
        )
        effective_disk_gb = (
            args.min_free_disk_gb if args.min_free_disk_gb is not None else 5.0
        )
        effective_disk_path = (
            args.disk_check_path if args.disk_check_path is not None else ""
        )
        effective_tz = args.timezone if args.timezone is not None else "local"
        effective_clock = args.clock_format if args.clock_format is not None else "12h"

        report = init_repo(
            repo_root=repo,
            harnesses=_flatten_csv(args.harnesses),
            antigravity_file=effective_antigravity,
            junie_legacy_guidelines=args.junie_legacy_guidelines,
            copilot_apply_to=effective_copilot,
            recommended_specialist_catalog=effective_catalog,
            profile=effective_profile,
            orchestration_mode=args.orchestration_mode,
            require_specialist_skills=args.require_specialist_skills,
            delivery_mode=args.delivery_mode,
            require_tests_doc_parity=args.require_tests_doc_parity,
            real_cases_only=args.real_cases_only,
            security_audit=not args.no_security_audit,
            performance_audit=not args.no_performance_audit,
            default_branch=effective_branch,
            merge_strategy=effective_merge,
            min_free_disk_gb=effective_disk_gb,
            disk_check_path=effective_disk_path,
            timezone=effective_tz,
            clock_format=effective_clock,
            nits_dir=args.nits_dir,
            test_roots=_flatten_csv(args.test_roots),
            scaffold_docs=args.scaffold_docs,
            dry_run=args.dry_run,
            force=args.force,
            full=args.full,
            update_gitignore=args.update_gitignore,
            update_gitattributes=args.update_gitattributes,
            team=args.team,
            docs_intent=args.docs_intent,
            docs_how_it_works=args.docs_how_it_works,
            docs_tests=args.docs_tests,
            docs_findings=args.docs_findings,
            scaffold_ci=args.scaffold_ci,
        )
    except (
        DetectError,
        ScaffoldCIError,
        ConfigError,
        MarkerError,
        ValueError,
        OSError,
        RuntimeError,
    ) as exc:
        return _emit_error("init", exc, as_json=args.json)

    if args.json:
        _emit_json(
            {
                "ok": report.ok,
                "repo": str(repo),
                "profile": effective_profile,
                "config": str(repo / CONFIG_FILENAME),
                "dry_run": bool(args.dry_run),
                "scaffolded": list(report.scaffolded),
                "gitignore_status": report.gitignore_status,
                "gitattributes_status": report.gitattributes_status,
                "actions": [
                    {
                        "path": res.rel_path,
                        "action": res.status,
                        "byte_size": res.bytes_size,
                    }
                    for res in report.results
                ],
                "errors": list(report.errors),
            }
        )
        return 0 if report.ok else 1

    prefix = "[dry-run] " if args.dry_run else ""
    rows: list[tuple[str, str, str]] = [
        ("PASS", CONFIG_FILENAME, f"{prefix}configured"),
    ]
    for doc in report.scaffolded:
        rows.append(("PASS", doc, f"{prefix}scaffolded"))
    if report.gitignore_status is not None:
        rows.append(
            (
                "PASS",
                ".gitignore",
                f"{prefix}{report.gitignore_status} ({LOCAL_CONFIG_FILENAME})",
            )
        )
    if report.gitattributes_status is not None:
        if report.gitattributes_status == "skipped":
            ga_detail = "nits_dir disabled"
        elif report.gitattributes_status == "unchanged":
            ga_detail = "merge rule present"
        else:
            ga_detail = "merge=union"
        rows.append(
            (
                "PASS",
                ".gitattributes",
                f"{prefix}{report.gitattributes_status} ({ga_detail})",
            )
        )
    for res in report.results:
        status = "FAIL" if res.status == "error" else "PASS"
        rows.append((status, res.rel_path, f"{prefix}{res.status} ({res.bytes_size} bytes)"))
    for err in report.errors:
        rows.append(("FAIL", "error", err))
    _print_table(rows)
    return 0 if report.ok else 1


def _cmd_scaffold_ci(args: argparse.Namespace) -> int:
    try:
        repo = find_repo_root(Path(args.repo))
        report = run_scaffold_ci(
            repo_root=repo,
            with_check_bar=args.with_check_bar,
            with_sync_nits=args.with_sync_nits,
            base_branch=args.base_branch,
            force=args.force,
            dry_run=args.dry_run,
        )
    except (ScaffoldCIError, ConfigError, MarkerError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("scaffold-ci", exc, as_json=args.json)

    if args.json:
        _emit_json(
            {
                "ok": report.ok,
                "repo": str(report.repo_root),
                "base_branch": report.base_branch,
                "dry_run": report.dry_run,
                "force": report.force,
                "actions": [
                    {
                        "path": action.rel_path,
                        "action": action.status,
                        "byte_size": action.byte_size,
                        "detail": action.detail,
                    }
                    for action in report.actions
                ],
            }
        )
        return 0 if report.ok else 1

    prefix = "[dry-run] " if report.dry_run else ""
    rows: list[tuple[str, str, str]] = []
    for action in report.actions:
        row_status = "SKIP" if action.status == "skipped" else "PASS"
        path_text = _sanitize_terminal_text(action.rel_path)
        detail_text = _sanitize_terminal_text(action.detail)
        detail = f"{prefix}{action.status} ({action.byte_size} bytes"
        if detail_text:
            detail += f"; {detail_text}"
        detail += ")"
        rows.append((row_status, path_text, detail))
    _print_table(rows)
    return 0 if report.ok else 1


def _cmd_sync(args: argparse.Namespace) -> int:
    try:
        repo = find_repo_root(Path(args.repo))
        report = sync_repo(
            repo_root=repo,
            check=args.check,
            dry_run=args.dry_run,
            backfill_harnesses=args.backfill_harnesses,
        )
    except (ConfigError, MarkerError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("sync", exc, as_json=args.json)

    if args.json:
        payload: dict[str, Any] = {
            "ok": report.ok,
            "repo": str(repo),
            "check": bool(args.check),
            "dry_run": bool(args.dry_run),
            "actions": [
                {
                    "path": res.rel_path,
                    "action": res.status,
                    "byte_size": res.bytes_size,
                }
                for res in report.results
            ],
            "errors": list(report.errors),
        }
        if report.harnesses_backfill is not None:
            payload["harnesses_backfill"] = report.harnesses_backfill
            payload["harnesses_backfill_detail"] = report.harnesses_backfill_detail
        _emit_json(payload)
        return 0 if report.ok else 1

    prefix = "[dry-run] " if args.dry_run else ""
    rows: list[tuple[str, str, str]] = []
    if report.harnesses_backfill is not None:
        rows.append(
            (
                "PASS",
                CONFIG_FILENAME,
                f"{prefix}{report.harnesses_backfill} ({report.harnesses_backfill_detail})",
            )
        )
    for res in report.results:
        status = "FAIL" if res.status in {"drift", "error"} else "PASS"
        rows.append((status, res.rel_path, f"{prefix}{res.status} ({res.bytes_size} bytes)"))
    for err in report.errors:
        rows.append(("FAIL", "error", err))
    _print_table(rows)
    return 0 if report.ok else 1


def _cmd_uninstall_repo(args: argparse.Namespace) -> int:
    try:
        repo = find_repo_root(Path(args.repo))
        actions = uninstall_repo(
            repo_root=repo,
            remove_config=args.remove_config,
            dry_run=args.dry_run,
        )
    except (ConfigError, MarkerError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("uninstall-repo", exc, as_json=args.json)

    if args.json:
        _emit_json(
            {
                "ok": True,
                "repo": str(repo),
                "dry_run": bool(args.dry_run),
                "remove_config": bool(args.remove_config),
                "actions": [
                    {
                        "path": a.rel_path,
                        "action": a.action,
                        "byte_size": a.byte_size,
                    }
                    for a in actions
                ],
            }
        )
        return 0

    prefix = "[dry-run] " if args.dry_run else ""
    rows = [
        ("PASS", a.rel_path, f"{prefix}{a.action} ({a.byte_size} bytes)")
        for a in actions
    ]
    _print_table(rows)
    return 0


def _cmd_check_tests(args: argparse.Namespace) -> int:
    try:
        if args.doc_readers_only and args.no_doc_reader_check:
            raise ValueError("cannot combine --doc-readers-only with --no-doc-reader-check")
        if args.scaffold and args.doc_readers_only:
            raise ValueError("cannot combine --scaffold with --doc-readers-only")
        repo = find_repo_root(Path(args.repo))
        docs_tests = args.tests_doc
        test_roots = _flatten_csv(args.test_roots)
        ignore_globs = _flatten_csv(args.ignore_globs)
        check_doc_readers: bool | None = False if args.no_doc_reader_check else None

        cfg_file = repo / CONFIG_FILENAME
        if cfg_file.exists() or cfg_file.is_symlink():
            cfg = load_config(repo, include_local=False, include_user=False)
            if docs_tests is None:
                docs_tests = cfg.docs.tests
            if test_roots is None:
                test_roots = cfg.tests.roots
            if ignore_globs is None:
                ignore_globs = cfg.tests.ignore_globs
            if check_doc_readers is None:
                check_doc_readers = cfg.tests.check_doc_readers

        test_roots = test_roots or ["tests"]
        ignore_globs = ignore_globs or []

        if args.doc_readers_only:
            if not repo.exists() or not repo.is_dir():
                raise ConfigError(f"repository directory does not exist: {repo}")
            parse_errors: list[str] = []
            doc_readers = find_doc_reader_tests(
                repo,
                test_roots=test_roots,
                ignore_globs=ignore_globs,
                parse_errors=parse_errors,
            )
            ok = not doc_readers and not parse_errors
            if args.json:
                _emit_json(
                    {
                        "ok": ok,
                        "mode": "doc-readers-only",
                        "repo": str(repo),
                        "doc_readers": [
                            {
                                "file": dr.file,
                                "test_name": dr.test_name,
                                "line": dr.line,
                                "doc_ref": dr.doc_ref,
                                "language": dr.language,
                            }
                            for dr in doc_readers
                        ],
                        "parse_errors": parse_errors,
                    }
                )
                return 0 if ok else 1

            summary = f"doc_readers={len(doc_readers)} parse_errors={len(parse_errors)}"
            rows: list[tuple[str, str, str]] = [
                ("PASS" if ok else "FAIL", "doc_readers", summary)
            ]
            for err in parse_errors:
                rows.append(("FAIL", "parse_error", _sanitize_terminal_text(err)))
            for dr in doc_readers:
                rows.append(
                    (
                        "FAIL",
                        "doc_reader",
                        _sanitize_terminal_text(
                            f"{dr.file}::{dr.test_name} (line {dr.line}, {dr.language}) reads {dr.doc_ref}"
                        ),
                    )
                )
            _print_table(rows)
            return 0 if ok else 1

        docs_tests = docs_tests or "docs/tests.md"
        check_doc_readers = True if check_doc_readers is None else check_doc_readers

        report = check_tests_parity(
            repo_root=repo,
            docs_tests_path=docs_tests,
            test_roots=test_roots,
            check_doc_readers=check_doc_readers,
            ignore_globs=ignore_globs,
        )
    except (ConfigError, MarkerError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("check-tests", exc, as_json=args.json)

    if args.json:
        payload: dict[str, Any] = {
            "ok": report.ok,
            "repo": str(repo),
            "tests_doc": docs_tests,
            "discovered": report.discovered_count,
            "documented": report.documented_count,
            "missing": list(report.missing),
            "extra": list(report.extra),
            "wrong_section": [
                {
                    "name": ws.name,
                    "actual_file": ws.actual_file,
                    "documented_file": ws.documented_file,
                    "doc_line": ws.doc_line,
                }
                for ws in report.wrong_section
            ],
            "duplicates": list(report.duplicates),
            "doc_readers": [
                {
                    "file": dr.file,
                    "test_name": dr.test_name,
                    "line": dr.line,
                    "doc_ref": dr.doc_ref,
                    "language": dr.language,
                }
                for dr in report.doc_readers
            ],
            "parse_errors": list(report.parse_errors),
            "unsupported_test_files": list(report.unsupported_test_files),
        }
        if args.scaffold:
            stubs = render_missing_test_stubs(report)
            missing_by_file = group_missing_tests_by_file(report)
            payload["scaffold_markdown"] = stubs
            payload["missing_by_file"] = missing_by_file
            _emit_json(payload)
            if stubs:
                return 0 if (not report.parse_errors and not report.doc_readers) else 1
            return 0 if report.ok else 1
        _emit_json(payload)
        return 0 if report.ok else 1

    if args.scaffold:
        stubs = render_missing_test_stubs(report)
        if stubs:
            print(_sanitize_multiline_terminal_text(stubs), end="")
            if report.parse_errors or report.doc_readers:
                err_summary = _sanitize_terminal_text(
                    f"check-tests --scaffold completed with errors: "
                    f"parse_errors={len(report.parse_errors)} doc_readers={len(report.doc_readers)}"
                )
                print(err_summary, file=sys.stderr)
                return 1
            return 0
        _print_table([("INFO", "scaffold", "no missing tests to scaffold")])
        if not report.ok:
            err_summary = _sanitize_terminal_text(
                f"check-tests --scaffold found non-missing parity issues: "
                f"extra={len(report.extra)} wrong_section={len(report.wrong_section)} "
                f"duplicates={len(report.duplicates)} doc_readers={len(report.doc_readers)} "
                f"parse_errors={len(report.parse_errors)}"
            )
            print(err_summary, file=sys.stderr)
            return 1
        return 0

    summary = (
        f"discovered={report.discovered_count} documented={report.documented_count} "
        f"missing={len(report.missing)} extra={len(report.extra)} "
        f"wrong_section={len(report.wrong_section)} duplicates={len(report.duplicates)} "
        f"doc_readers={len(report.doc_readers)} parse_errors={len(report.parse_errors)}"
    )
    rows: list[tuple[str, str, str]] = [
        ("PASS" if report.ok else "FAIL", "tests_parity", summary)
    ]
    for err in report.parse_errors:
        rows.append(("FAIL", "parse_error", _sanitize_terminal_text(err)))
    for item in report.missing:
        rows.append(("FAIL", "missing", _sanitize_terminal_text(item)))
    for item in report.extra:
        rows.append(("FAIL", "extra", _sanitize_terminal_text(item)))
    for ws in report.wrong_section:
        rows.append(
            (
                "FAIL",
                "wrong_section",
                _sanitize_terminal_text(
                    f"{ws.name}: code={ws.actual_file}, doc={ws.documented_file} (line {ws.doc_line})"
                ),
            )
        )
    for dup in report.duplicates:
        rows.append(("FAIL", "duplicate", _sanitize_terminal_text(dup)))
    for dr in report.doc_readers:
        rows.append(
            (
                "FAIL",
                "doc_reader",
                _sanitize_terminal_text(
                    f"{dr.file}::{dr.test_name} (line {dr.line}, {dr.language}) reads {dr.doc_ref}"
                ),
            )
        )
    if report.discovered_count == 0 and report.unsupported_test_files:
        sample = ", ".join(report.unsupported_test_files[:3])
        rows.append(
            (
                "WARN",
                "unsupported_lang",
                _sanitize_terminal_text(
                    f"0 supported tests discovered, but {len(report.unsupported_test_files)} "
                    f"unsupported test file(s) found ({sample}); check-tests currently parses "
                    f"{SUPPORTED_LANGUAGE_SUMMARY} (disable parity checks via bar.require_tests_doc_parity = false)"
                ),
            )
        )
    _print_table(rows)
    return 0 if report.ok else 1


def _serialize_prescreen_finding(finding: PrescreenFinding) -> dict[str, Any]:
    return {
        "category": finding.category,
        "rule_id": finding.rule_id,
        "severity": finding.severity,
        "path": finding.path,
        "line": finding.line,
        "summary": finding.summary,
        "snippet": redact_secrets_in_text(finding.snippet),
    }


def _cmd_check_bar(args: argparse.Namespace) -> int:
    try:
        repo = find_repo_root(Path(args.repo))
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        report = run_check_bar(
            repo_root=repo,
            base_ref=args.base,
            allow_protected=args.allow_protected,
            include_prescreens=not args.no_prescreens,
            home_dir=home_dir,
        )
    except (CheckBarError, ConfigError, MarkerError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("check-bar", exc, as_json=args.json)

    if args.json:
        _emit_json(
            {
                "ok": report.ok,
                "mode": report.mode,
                "repo": str(report.repo_root),
                "base_ref": report.base_ref,
                "allow_protected": report.allow_protected,
                "checks": [
                    {"name": c.name, "status": c.status, "detail": c.detail}
                    for c in report.checks
                ],
                "protected_violations": list(report.protected_violations),
                "doc_readers": [
                    {
                        "file": dr.file,
                        "test_name": dr.test_name,
                        "line": dr.line,
                        "doc_ref": dr.doc_ref,
                        "language": dr.language,
                    }
                    for dr in report.doc_readers
                ],
                "figure_violations": [
                    {
                        "file": fv.file,
                        "line": fv.line,
                        "match": fv.match,
                        "reason": fv.reason,
                        "excerpt": fv.excerpt,
                    }
                    for fv in report.figure_violations
                ],
                "prescreen_findings": [
                    _serialize_prescreen_finding(pf) for pf in report.prescreen_findings
                ],
                "parse_errors": list(report.parse_errors),
            }
        )
        return 0 if report.ok else 1

    rows: list[tuple[str, str, str]] = [
        (c.status, c.name, _sanitize_terminal_text(c.detail)) for c in report.checks
    ]
    prot_row_status = "WARN" if report.allow_protected else "FAIL"
    for path in report.protected_violations:
        rows.append((prot_row_status, "protected_file", _sanitize_terminal_text(path)))
    for dr in report.doc_readers:
        rows.append(
            (
                "FAIL",
                "doc_reader",
                _sanitize_terminal_text(
                    f"{dr.file}::{dr.test_name} (line {dr.line}, {dr.language}) reads {dr.doc_ref}"
                ),
            )
        )
    for fv in report.figure_violations:
        rows.append(
            (
                "FAIL",
                "figure_violation",
                _sanitize_terminal_text(
                    f"{fv.file}:{fv.line} [{fv.reason}] {fv.match!r} — {fv.excerpt}"
                ),
            )
        )
    for pf in report.prescreen_findings:
        loc = f"{pf.path}:{pf.line}" if pf.line is not None else pf.path
        rows.append(
            (
                pf.severity,
                f"prescreen:{pf.category}",
                _sanitize_terminal_text(f"{loc} [{pf.rule_id}] {pf.summary} ({pf.snippet})"),
            )
        )
    for err in report.parse_errors:
        rows.append(("FAIL", "parse_error", _sanitize_terminal_text(err)))
    _print_table(rows)
    return 0 if report.ok else 1


def _cmd_nits_add(args: argparse.Namespace) -> int:
    try:
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        res = add_nit(
            Path(args.repo),
            category=args.category,
            location=args.location,
            note=args.note,
            status=args.status,
            issue=args.issue,
            branch=args.branch,
            nits_dir=args.nits_dir,
            no_new_nits=args.no_new_nits,
            dry_run=args.dry_run,
            home_dir=home_dir,
        )
    except (ConfigError, NitsError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("nits add", exc, as_json=args.json)

    if args.json:
        _emit_json(
            {
                "ok": True,
                "category": res.category,
                "file": res.file,
                "status": res.status,
                "issue": res.issue,
                "location": res.location,
                "note": res.note,
                "timestamp": res.timestamp,
                "rendered_row": res.rendered_row,
                "created_file": res.created_file,
                "written": res.written,
                "dry_run": res.dry_run,
                "mode": res.mode,
                "state_mode": res.state_mode,
            }
        )
        return 0

    if res.mode == "global" and res.state_mode == "chat":
        _print_table(
            [
                (
                    "INFO",
                    f"nits/{res.category}",
                    _sanitize_terminal_text(
                        f"global chat mode (not written) row={res.rendered_row}"
                    ),
                )
            ]
        )
        return 0

    prefix = "DRY-RUN" if res.dry_run else "PASS"
    verb = "created" if res.created_file else "appended"
    _print_table(
        [
            (
                prefix,
                _sanitize_terminal_text(res.file),
                _sanitize_terminal_text(
                    f"{verb} category={res.category} status={res.status} timestamp={res.timestamp}"
                ),
            )
        ]
    )
    return 0


def _emit_findings_result(command: str, res: FindingsActionResult, *, as_json: bool) -> int:
    if as_json:
        _emit_json(
            {
                "ok": True,
                "action": res.action,
                "mode": res.mode,
                "state_mode": res.state_mode,
                "storage_mode": res.storage_mode,
                "file": res.file,
                "archive_file": res.archive_file,
                "branch": res.branch,
                "finding_id": res.finding_id,
                "status": res.status,
                "timestamp": res.timestamp,
                "created_file": res.created_file,
                "updated_existing": res.updated_existing,
                "archived_count": res.archived_count,
                "deleted": res.deleted,
                "written": res.written,
                "dry_run": res.dry_run,
                "rendered_markdown": res.rendered_markdown,
                "detail": res.detail,
            }
        )
        return 0

    if res.storage_mode == "chat":
        rows: list[tuple[str, str, str]] = [
            ("INFO", command, _sanitize_terminal_text(res.detail or "global chat mode (not written)"))
        ]
        _print_table(rows)
        if res.rendered_markdown:
            print(_sanitize_multiline_terminal_text(res.rendered_markdown))
        return 0

    prefix = "DRY-RUN" if res.dry_run else "PASS"
    label = _sanitize_terminal_text(res.file or command)
    detail = _sanitize_terminal_text(res.detail)
    _print_table([(prefix, label, detail)])
    return 0


def _cmd_findings_record(args: argparse.Namespace) -> int:
    try:
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        res = record_finding(
            Path(args.repo),
            finding_id=args.finding_id,
            status=args.status,
            summary=args.summary,
            triage=args.triage,
            bar=args.bar,
            branch=args.branch,
            branch_status=args.branch_status,
            step=args.step,
            dry_run=args.dry_run,
            home_dir=home_dir,
        )
    except (ConfigError, FindingsError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("findings record", exc, as_json=args.json)
    return _emit_findings_result("findings_record", res, as_json=args.json)


def _cmd_findings_drop(args: argparse.Namespace) -> int:
    try:
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        res = drop_finding(
            Path(args.repo),
            finding_id=args.finding_id,
            reason=args.reason,
            summary=args.summary,
            branch=args.branch,
            dry_run=args.dry_run,
            home_dir=home_dir,
        )
    except (ConfigError, FindingsError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("findings drop", exc, as_json=args.json)
    return _emit_findings_result("findings_drop", res, as_json=args.json)


def _cmd_findings_complete(args: argparse.Namespace) -> int:
    try:
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        res = complete_branch(
            Path(args.repo),
            summary=args.summary,
            branch=args.branch,
            merge_commit=args.merge_commit,
            dry_run=args.dry_run,
            home_dir=home_dir,
        )
    except (ConfigError, FindingsError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("findings complete", exc, as_json=args.json)
    return _emit_findings_result("findings_complete", res, as_json=args.json)


def _cmd_findings_archive(args: argparse.Namespace) -> int:
    try:
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        res = archive_findings(
            Path(args.repo),
            branch=args.branch,
            delete=args.delete,
            keep_recent=args.keep_recent,
            dry_run=args.dry_run,
            home_dir=home_dir,
        )
    except (ConfigError, FindingsError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("findings archive", exc, as_json=args.json)
    return _emit_findings_result("findings_archive", res, as_json=args.json)


def _cmd_nits_archive(args: argparse.Namespace) -> int:
    try:
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        res = archive_nits(
            Path(args.repo),
            nits_dir=args.nits_dir,
            dry_run=args.dry_run,
            home_dir=home_dir,
        )
    except (ConfigError, NitsError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("nits archive", exc, as_json=args.json)

    if args.json:
        _emit_json(
            {
                "ok": True,
                "nits_dir": res.nits_dir,
                "dry_run": res.dry_run,
                "archived_count": res.archived_count,
                "deduplicated_count": res.deduplicated_count,
                "open_remaining": res.open_remaining,
                "files_updated": list(res.files_updated),
                "archive_files_updated": list(res.archive_files_updated),
                "by_category": dict(res.by_category),
            }
        )
        return 0

    prefix = "DRY-RUN" if res.dry_run else "PASS"
    rows: list[tuple[str, str, str]] = [
        (
            prefix,
            "nits_archive",
            _sanitize_terminal_text(
                f"archived={res.archived_count} deduplicated={res.deduplicated_count} "
                f"open_remaining={res.open_remaining} nits_dir={res.nits_dir}"
            ),
        )
    ]
    for cat, count in sorted(res.by_category.items()):
        rows.append(
            (
                prefix,
                _sanitize_terminal_text(f"archive/{cat}.md"),
                f"moved {count} resolved/closed row(s)",
            )
        )
    _print_table(rows)
    return 0


def _cmd_nits_sync_github(args: argparse.Namespace) -> int:
    try:
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        res = sync_nits_github(
            Path(args.repo),
            github_repo=args.github_repo,
            nits_dir=args.nits_dir,
            include_archive=args.include_archive,
            backfill_closed=args.backfill_closed,
            no_write=args.no_write,
            dry_run=args.dry_run,
            home_dir=home_dir,
        )
    except (ConfigError, NitsError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("nits sync-github", exc, as_json=args.json)

    if args.json:
        _emit_json(
            {
                "ok": True,
                "github_repo": res.github_repo,
                "nits_dir": res.nits_dir,
                "dry_run": res.dry_run,
                "no_write": res.no_write,
                "labels_ensured": list(res.labels_ensured),
                "created": list(res.created),
                "linked": list(res.linked),
                "closed": list(res.closed),
                "unchanged": res.unchanged,
                "skipped_unlinked_closed": res.skipped_unlinked_closed,
                "state_mismatches": list(res.state_mismatches),
                "files_updated": list(res.files_updated),
            }
        )
        return 0

    prefix = "DRY-RUN" if res.dry_run else "PASS"
    rows: list[tuple[str, str, str]] = [
        (
            prefix,
            "nits_sync_github",
            _sanitize_terminal_text(
                f"repo={res.github_repo} created={len(res.created)} linked={len(res.linked)} "
                f"closed={len(res.closed)} unchanged={res.unchanged} "
                f"skipped_unlinked_closed={res.skipped_unlinked_closed} "
                f"mismatches={len(res.state_mismatches)}"
            ),
        )
    ]
    for item in res.created:
        rows.append((prefix, "created", _sanitize_terminal_text(item)))
    for item in res.linked:
        rows.append((prefix, "linked", _sanitize_terminal_text(item)))
    for item in res.closed:
        rows.append((prefix, "closed", _sanitize_terminal_text(item)))
    for msg in res.state_mismatches:
        rows.append(("WARN", "state_mismatch", _sanitize_terminal_text(msg)))
    _print_table(rows)
    return 0


def _flatten_config_items(data: dict[str, Any], prefix: str = "") -> list[tuple[str, Any]]:
    items: list[tuple[str, Any]] = []
    for key, val in data.items():
        dotted = f"{prefix}.{key}" if prefix else key
        if isinstance(val, dict):
            items.extend(_flatten_config_items(val, dotted))
        else:
            items.append((dotted, val))
    return items


def _format_config_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return json.dumps(value, ensure_ascii=False)
    if value == "":
        return '""'
    return str(value)


def _collect_sync_drift_warnings(
    repo: Path,
    cfg: WorkflowConfig,
) -> tuple[list[str], list[str]]:
    if cfg.mode != "project":
        return [], []
    try:
        report = sync_repo(repo_root=repo, check=True, cfg=cfg)
    except (ConfigError, MarkerError, ValueError, OSError) as exc:
        return [], [
            f"unable to check managed instruction sync ({exc}) — run `stewardkit sync --check`"
        ]

    drifted = [res.rel_path for res in report.results if res.status == "drift"]
    sync_warnings: list[str] = []
    if drifted:
        sync_warnings.append(
            f"managed instruction file(s) out of sync ({', '.join(drifted)}) — run `stewardkit sync`"
        )
    for err in report.errors:
        sync_warnings.append(f"managed instruction sync error: {err}")
    return drifted, sync_warnings


def _collect_harnesses_backfill_warning(
    repo: Path,
    cfg: WorkflowConfig,
) -> list[str]:
    if cfg.mode != "project":
        return []
    cfg_path = repo / CONFIG_FILENAME
    try:
        if cfg_path.is_symlink() or not cfg_path.is_file():
            return []
        data = tomllib.loads(cfg_path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return []
    wk = data.get("stewardkit")
    if not isinstance(wk, dict):
        return []
    if is_legacy_default_harnesses(wk.get("harnesses")):
        return [
            "harnesses in .stewardkit.toml uses an explicit default list — run "
            '`stewardkit sync --backfill-harnesses` (or set `harnesses = "all"`) '
            "to pick up newly supported harnesses automatically"
        ]
    return []


def _cmd_config(args: argparse.Namespace) -> int:
    try:
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        repo = find_repo_root(Path(args.repo))
        cfg, sources = resolve_config_with_sources(repo, home_dir=home_dir)
        resolved_tz = resolve_timezone(cfg.docs.timezone)
        is_git_repo, inferred_default_branch = detect_git_context(repo)
        ext_state = (
            str(external_state_dir(repo, home=home_dir))
            if cfg.mode == "global" and cfg.projectless.state_mode == "external"
            else None
        )
    except (ConfigError, MarkerError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("config", exc, as_json=args.json)

    sync_drift, sync_warnings = _collect_sync_drift_warnings(repo, cfg)
    backfill_warnings = _collect_harnesses_backfill_warning(repo, cfg)
    warnings = [*cfg.config_warnings, *sync_warnings, *backfill_warnings]

    cfg_dict = config_to_dict(cfg)
    if args.json:
        payload = {
            "mode": cfg.mode,
            "git_repo": is_git_repo,
            "inferred_default_branch": inferred_default_branch,
            "user_config": cfg.user_config_path or None,
            "projectless": {
                "state_mode": cfg.projectless.state_mode,
                "exclude_paths": list(cfg.projectless.exclude_paths),
                "external_state_dir": ext_state,
            },
            "profile": cfg.profile,
            "resolved_timezone": resolved_tz,
            "user_overrides": list(cfg.user_overrides),
            "local_overrides": list(cfg.local_overrides),
            "sync_drift": sync_drift,
            "warnings": warnings,
            "config": cfg_dict,
            "sources": sources,
        }
        _emit_json(payload)
        return 0

    rows: list[tuple[str, str, str]] = [
        ("KEY", "VALUE", "SOURCE"),
        ("mode", cfg.mode, "detected"),
        ("git_repo", _format_config_value(is_git_repo), "detected"),
        ("inferred_default_branch", inferred_default_branch, "detected"),
        ("user_config", cfg.user_config_path or "(none)", "user" if cfg.user_config_path else "none"),
        (
            "projectless.state_mode",
            cfg.projectless.state_mode,
            sources.get("projectless.state_mode", "default"),
        ),
        (
            "projectless.exclude_paths",
            _format_config_value(cfg.projectless.exclude_paths),
            sources.get("projectless.exclude_paths", "default"),
        ),
    ]
    if ext_state is not None:
        rows.append(("projectless.external_state_dir", ext_state, "computed"))
    for dotted, val in _flatten_config_items(cfg_dict):
        rows.append((dotted, _format_config_value(val), sources.get(dotted, "default")))
    rows.append(("resolved_timezone", resolved_tz, "computed"))
    rows.append(
        (
            "user_overrides",
            ", ".join(cfg.user_overrides) if cfg.user_overrides else "(none)",
            "user" if cfg.user_overrides else "none",
        )
    )
    rows.append(
        (
            "local_overrides",
            ", ".join(cfg.local_overrides) if cfg.local_overrides else "(none)",
            "local" if cfg.local_overrides else "none",
        )
    )
    if warnings:
        rows.append(("warnings", "; ".join(warnings), "warning"))
    _print_table(rows)
    return 0


def _cmd_user_config_init(args: argparse.Namespace) -> int:
    try:
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        target = user_config_path(home=home_dir)
        existed = target.exists() and not target.is_symlink()
        written = write_user_config(
            target,
            profile=args.profile,
            orchestration_mode=args.orchestration_mode,
            require_specialist_skills=args.require_specialist_skills,
            delivery_mode=args.delivery_mode,
            timezone=args.timezone,
            clock_format=args.clock_format,
            min_free_disk_gb=args.min_free_disk_gb,
            state_mode=args.state_mode,
            exclude_paths=args.exclude_path,
            force=args.force,
        )
    except (ConfigError, MarkerError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("user-config", exc, as_json=args.json)

    action = "overwritten" if existed else "created"
    if args.json:
        _emit_json({"ok": True, "path": str(written), "action": action})
        return 0
    _print_table([("PASS", "user-config", f"{action} {written}")])
    return 0


def _cmd_user_config_path(args: argparse.Namespace) -> int:
    try:
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        target = user_config_path(home=home_dir)
        exists = target.exists() or target.is_symlink()
    except (ConfigError, MarkerError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("user-config", exc, as_json=args.json)

    if args.json:
        _emit_json({"ok": True, "path": str(target), "exists": exists})
        return 0
    print(target)
    return 0


def _cmd_user_config_show(args: argparse.Namespace) -> int:
    try:
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        target = user_config_path(home=home_dir)
        data = load_user_config_data(home_dir=home_dir)
    except (ConfigError, MarkerError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("user-config", exc, as_json=args.json)

    if data is None:
        if args.json:
            _emit_json(
                {
                    "ok": True,
                    "path": str(target),
                    "exists": False,
                    "config": None,
                    "warnings": [],
                }
            )
            return 0
        _print_table(
            [
                (
                    "PASS",
                    "user-config",
                    f"no user config at {target} (run `stewardkit user-config init`)",
                )
            ]
        )
        return 0

    cfg_dict = data.to_dict()
    if args.json:
        _emit_json(
            {
                "ok": True,
                "path": str(data.path),
                "exists": True,
                "config": cfg_dict,
                "warnings": list(data.warnings),
            }
        )
        return 0

    rows: list[tuple[str, str, str]] = [
        ("KEY", "VALUE", "SOURCE"),
        ("path", str(data.path), "user"),
    ]
    for dotted, val in _flatten_config_items(cfg_dict):
        rows.append((dotted, _format_config_value(val), "user"))
    if data.warnings:
        rows.append(("warnings", "; ".join(data.warnings), "warning"))
    _print_table(rows)
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    try:
        repo = find_repo_root(Path(args.repo))
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        kit_root = (
            resolve_path_strict_cycles(Path(args.kit_root).expanduser())
            if args.kit_root
            else None
        )
        results = run_doctor(
            repo_root=repo,
            home_dir=home_dir,
            kit_root=kit_root,
            min_free_gb=args.min_free_disk_gb,
            allow_missing_specialists=args.allow_missing_specialists,
        )
    except (ConfigError, MarkerError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("doctor", exc, as_json=args.json)

    ok = not has_failures(results)
    if args.json:
        _emit_json(
            {
                "ok": ok,
                "repo": str(repo),
                "checks": [
                    {"name": r.name, "status": r.status, "detail": r.detail}
                    for r in results
                ],
            }
        )
        return 0 if ok else 1

    _print_table([(r.status, r.name, r.detail) for r in results])
    return 0 if ok else 1


def _serialize_skill_routing(routing: DiffSkillRouting) -> dict[str, Any]:
    return {
        "domains": [
            {
                "domain": d.domain,
                "query": d.query,
                "files": list(d.files),
                "matched": d.matched,
                "matches": [
                    {
                        "rank": idx,
                        "score": m.score,
                        "matched_tokens": list(m.matched_tokens),
                        "name": m.skill.name,
                        "dir_name": m.skill.dir_name,
                        "category": m.skill.category,
                        "description": m.skill.description,
                        "path": str(m.skill.path),
                        "harnesses": list(m.skill.harnesses),
                    }
                    for idx, m in enumerate(d.matches, start=1)
                ],
            }
            for d in routing.domains
        ],
        "unmatched_domains": list(routing.unmatched_domains),
        "require_specialist_skills": routing.require_specialist_skills,
        "recommended_specialist_catalog": routing.recommended_specialist_catalog,
        "pause_required": routing.pause_required,
        "orchestration_mode": routing.orchestration_mode,
    }


def _cmd_sweep_prep(args: argparse.Namespace) -> int:
    try:
        if args.max_bytes is not None and not args.baseline:
            raise SweepPrepError("--max-bytes requires --baseline")
        if args.baseline and args.prev_sha is not None:
            raise SweepPrepError("cannot combine --baseline with --prev-sha")
        if args.baseline and args.grep_patterns:
            raise SweepPrepError("cannot combine --baseline with --grep")
        if args.baseline and args.no_auto_refs:
            raise SweepPrepError("cannot combine --baseline with --no-auto-refs")
        if args.baseline and args.no_prescreens:
            raise SweepPrepError("cannot combine --baseline with --no-prescreens")

        repo = find_repo_root(Path(args.repo))
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        out_path: Path | None = None
        if args.out is not None:
            if not args.out.strip():
                raise SweepPrepError("output path must be non-empty")
            out_path = Path(args.out)

        if args.baseline:
            effective_max_bytes = args.max_bytes if args.max_bytes is not None else 100_000
            b_report = prepare_baseline_sweep(
                repo_root=repo,
                base_ref=args.base,
                max_bytes=effective_max_bytes,
                out_path=out_path,
                skip_checks=args.skip_checks,
                allow_protected=args.allow_protected,
                include_skills=not args.no_skills,
                run_tests=args.run_tests,
                test_cmd=args.test_cmd,
                test_timeout=args.test_timeout,
                home_dir=home_dir,
            )
            if args.json:
                test_run_payload: dict[str, Any] | None = None
                if b_report.test_run is not None:
                    tr = b_report.test_run
                    test_run_payload = {
                        "command": [redact_secrets_in_text(arg) for arg in tr.command],
                        "exit_code": tr.exit_code,
                        "passed": tr.passed,
                        "timed_out": tr.timed_out,
                        "duration_sec": tr.duration_sec,
                        "output_excerpt": redact_secrets_in_text(tr.output_excerpt),
                        "truncated": tr.truncated,
                    }
                _emit_json(
                    {
                        "ok": b_report.ok,
                        "baseline": True,
                        "mode": b_report.mode,
                        "orchestration_mode": b_report.orchestration_mode,
                        "repo": str(b_report.repo_root),
                        "git_toplevel": str(b_report.git_toplevel),
                        "branch": b_report.branch,
                        "head_sha": b_report.head_sha,
                        "dirty": b_report.dirty,
                        "dirty_files": list(b_report.dirty_files),
                        "checks": [
                            {"name": c.name, "status": c.status, "detail": c.detail}
                            for c in b_report.checks
                        ],
                        "total_tracked_files": b_report.total_tracked_files,
                        "excluded_files_count": b_report.excluded_files_count,
                        "total_bytes": b_report.total_bytes,
                        "max_bytes": b_report.max_bytes,
                        "chunk_count": len(b_report.chunks),
                        "security_audit_enabled": b_report.security_audit_enabled,
                        "security_audit_required": b_report.security_audit_required,
                        "performance_audit_enabled": b_report.performance_audit_enabled,
                        "performance_audit_required": b_report.performance_audit_required,
                        "performance_domains": list(b_report.performance_domains),
                        "chunks": [
                            {
                                "index": ch.index,
                                "subsystem": ch.subsystem,
                                "files": list(ch.files),
                                "total_bytes": ch.total_bytes,
                                "oversized": ch.oversized,
                                "security_audit_required": ch.security_audit_required,
                                "security_triggers": [
                                    {
                                        "category": t.category,
                                        "path": t.path,
                                        "reasons": list(t.reasons),
                                    }
                                    for t in ch.security_triggers
                                ],
                                "performance_audit_required": ch.performance_audit_required,
                                "performance_triggers": [
                                    {
                                        "category": t.category,
                                        "path": t.path,
                                        "reasons": list(t.reasons),
                                    }
                                    for t in ch.performance_triggers
                                ],
                                "specialist_routing": (
                                    _serialize_skill_routing(ch.specialist_routing)
                                    if ch.specialist_routing is not None
                                    else None
                                ),
                            }
                            for ch in b_report.chunks
                        ],
                        "test_run": test_run_payload,
                        "bundle_path": (
                            str(b_report.bundle_path)
                            if b_report.bundle_path is not None
                            else None
                        ),
                    }
                )
                return 0 if b_report.ok else 1

            b_rows: list[tuple[str, str, str]] = [
                (c.status, c.name, _sanitize_terminal_text(c.detail)) for c in b_report.checks
            ]
            b_rows.extend(
                [
                    (
                        "INFO",
                        "branch",
                        f"{_sanitize_terminal_text(b_report.branch)} ({b_report.mode} mode, baseline)",
                    ),
                    ("INFO", "head", b_report.head_sha[:12]),
                    (
                        "INFO",
                        "tracked",
                        f"{b_report.total_tracked_files} tracked, "
                        f"{b_report.excluded_files_count} excluded, "
                        f"{b_report.total_bytes} bytes",
                    ),
                ]
            )
            oversized_cnt = sum(1 for ch in b_report.chunks if ch.oversized)
            chunk_summary = f"{len(b_report.chunks)} chunk(s) (max {b_report.max_bytes} bytes)"
            if oversized_cnt:
                chunk_summary += f"; {oversized_cnt} oversized"
            b_rows.append(("INFO", "chunks", chunk_summary))
            if not b_report.security_audit_enabled:
                b_rows.append(("INFO", "security", "disabled (bar.security_audit = false)"))
            elif b_report.security_audit_required:
                sec_chunks = [str(ch.index) for ch in b_report.chunks if ch.security_audit_required]
                b_rows.append(
                    (
                        "WARN",
                        "security",
                        f"audit required for chunk(s): {', '.join(sec_chunks)}",
                    )
                )
            else:
                b_rows.append(("INFO", "security", "no security-sensitive surfaces detected"))
            if not b_report.performance_audit_enabled:
                b_rows.append(("INFO", "performance", "disabled (bar.performance_audit = false)"))
            elif b_report.performance_audit_required:
                perf_chunks = [
                    str(ch.index) for ch in b_report.chunks if ch.performance_audit_required
                ]
                b_rows.append(
                    (
                        "WARN",
                        "performance",
                        f"audit required for chunk(s): {', '.join(perf_chunks)}",
                    )
                )
            else:
                b_rows.append(("INFO", "performance", "no performance-sensitive surfaces detected"))
            for ch in b_report.chunks:
                ch_detail = f"{ch.subsystem}: {len(ch.files)} file(s), {ch.total_bytes} bytes"
                if ch.oversized:
                    ch_detail += " [oversized]"
                if ch.security_audit_required:
                    ch_detail += " [security]"
                if ch.performance_audit_required:
                    ch_detail += " [performance]"
                b_rows.append(("INFO", f"chunk_{ch.index}", _sanitize_terminal_text(ch_detail)))
            b_bundle_detail = (
                str(b_report.bundle_path)
                if b_report.bundle_path is not None
                else "not written (pass --out <file>)"
            )
            b_rows.append(("INFO", "bundle", _sanitize_terminal_text(b_bundle_detail)))
            _print_table(b_rows)
            return 0 if b_report.ok else 1

        report = prepare_sweep(
            repo_root=repo,
            base_ref=args.base,
            out_path=out_path,
            skip_checks=args.skip_checks,
            home_dir=home_dir,
            prev_sha=args.prev_sha,
            allow_protected=args.allow_protected,
            grep_patterns=args.grep_patterns or (),
            auto_refs=not args.no_auto_refs,
            include_skills=not args.no_skills,
            include_prescreens=not args.no_prescreens,
            run_tests=args.run_tests,
            test_cmd=args.test_cmd,
            test_timeout=args.test_timeout,
        )
    except (SweepPrepError, ConfigError, MarkerError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("sweep-prep", exc, as_json=args.json)

    if args.json:
        test_payload: dict[str, Any] | None = None
        if report.test_result is not None:
            tr = report.test_result
            test_payload = {
                "command": [redact_secrets_in_text(arg) for arg in tr.command],
                "exit_code": tr.exit_code,
                "passed": tr.passed,
                "timed_out": tr.timed_out,
                "duration_sec": tr.duration_sec,
                "output_excerpt": redact_secrets_in_text(tr.output_excerpt),
                "truncated": tr.truncated,
            }
        _emit_json(
            {
                "ok": report.ok,
                "mode": report.mode,
                "orchestration_mode": report.orchestration_mode,
                "repo": str(report.repo_root),
                "git_toplevel": str(report.git_toplevel),
                "branch": report.branch,
                "base_ref": report.base_ref,
                "base_sha": report.base_sha,
                "head_sha": report.head_sha,
                "merge_base": report.merge_base,
                "prev_sha": report.prev_sha,
                "dirty": report.dirty,
                "dirty_files": list(report.dirty_files),
                "checks": [
                    {"name": c.name, "status": c.status, "detail": c.detail}
                    for c in report.checks
                ],
                "reviewable_files": [
                    {"status": cf.status, "path": cf.path, "old_path": cf.old_path}
                    for cf in report.reviewable_files
                ],
                "exempt_files": [
                    {"status": cf.status, "path": cf.path, "old_path": cf.old_path}
                    for cf in report.exempt_files
                ],
                "diff_stat": report.diff_stat,
                "diff_bytes": report.diff_bytes,
                "incremental_diff_stat": report.incremental_diff_stat,
                "incremental_diff_bytes": report.incremental_diff_bytes,
                "security_audit_enabled": report.security_audit_enabled,
                "security_audit_required": report.security_audit_required,
                "security_triggers": [
                    {
                        "category": t.category,
                        "path": t.path,
                        "reasons": list(t.reasons),
                    }
                    for t in report.security_triggers
                ],
                "performance_audit_enabled": report.performance_audit_enabled,
                "performance_audit_required": report.performance_audit_required,
                "performance_domains": list(report.performance_domains),
                "performance_triggers": [
                    {
                        "category": t.category,
                        "path": t.path,
                        "reasons": list(t.reasons),
                    }
                    for t in report.performance_triggers
                ],
                "interaction_refs": [
                    {
                        "query": r.query,
                        "source": r.source,
                        "matches": [redact_secrets_in_text(m) for m in r.matches],
                        "truncated": r.truncated,
                        "timed_out": r.timed_out,
                    }
                    for r in report.interaction_refs
                ],
                "specialist_routing": (
                    _serialize_skill_routing(report.specialist_routing)
                    if report.specialist_routing is not None
                    else None
                ),
                "test_result": test_payload,
                "prescreen_findings": [
                    _serialize_prescreen_finding(pf) for pf in report.prescreen_findings
                ],
                "zero_change_exit": report.zero_change_exit,
                "bundle_path": str(report.bundle_path) if report.bundle_path is not None else None,
            }
        )
        return 0 if report.ok else 1

    rows: list[tuple[str, str, str]] = [
        (c.status, c.name, _sanitize_terminal_text(c.detail)) for c in report.checks
    ]
    changes_detail = (
        f"{len(report.reviewable_files)} reviewable, {len(report.exempt_files)} exempt, "
        f"{report.diff_bytes} bytes"
    )
    if report.zero_change_exit:
        changes_detail += " (zero-change exit)"
    bundle_detail = (
        str(report.bundle_path)
        if report.bundle_path is not None
        else "not written (pass --out <file>)"
    )
    rows.extend(
        [
            ("INFO", "branch", f"{_sanitize_terminal_text(report.branch)} ({report.mode} mode)"),
            ("INFO", "base", f"{_sanitize_terminal_text(report.base_ref)} ({report.base_sha[:12]})"),
            ("INFO", "head", report.head_sha[:12]),
        ]
    )
    if report.prev_sha is not None:
        rows.append(
            (
                "INFO",
                "prev_sha",
                f"{report.prev_sha[:12]} ({report.incremental_diff_bytes} incremental bytes)",
            )
        )
    rows.append(("INFO", "changes", changes_detail))
    if not report.security_audit_enabled:
        rows.append(("INFO", "security", "disabled (bar.security_audit = false)"))
    elif report.security_audit_required:
        cats = list(dict.fromkeys(t.category for t in report.security_triggers))
        cats_label = ", ".join(cats)
        rows.append(
            (
                "WARN",
                "security",
                _sanitize_terminal_text(
                    f"audit required ({len(report.security_triggers)} trigger(s): {cats_label})"
                ),
            )
        )
    else:
        rows.append(("INFO", "security", "no security-sensitive surfaces detected"))
    if not report.performance_audit_enabled:
        rows.append(("INFO", "performance", "disabled (bar.performance_audit = false)"))
    elif report.performance_audit_required:
        perf_cats = list(dict.fromkeys(t.category for t in report.performance_triggers))
        perf_cats_label = ", ".join(perf_cats)
        rows.append(
            (
                "WARN",
                "performance",
                _sanitize_terminal_text(
                    f"audit required ({len(report.performance_triggers)} trigger(s): {perf_cats_label})"
                ),
            )
        )
    else:
        rows.append(("INFO", "performance", "no performance-sensitive surfaces detected"))
    if report.interaction_refs:
        rows.append(
            ("INFO", "refs", f"{len(report.interaction_refs)} reference query(ies) bundled")
        )
    if report.specialist_routing is not None:
        sr = report.specialist_routing
        total_domains = len(sr.domains)
        matched_domains = sum(1 for d in sr.domains if d.matched)
        if sr.orchestration_mode == "single-agent":
            detail = (
                f"{matched_domains}/{total_domains} domain(s) matched "
                "(advisory in single-agent mode; specialist skills not required)"
            )
            if sr.unmatched_domains:
                detail += f"; unmatched: {', '.join(sr.unmatched_domains)}"
            rows.append(("INFO", "specialists", _sanitize_terminal_text(detail)))
        elif sr.unmatched_domains or sr.pause_required:
            unmatched_csv = ", ".join(sr.unmatched_domains)
            detail = (
                f"{matched_domains}/{total_domains} domain(s) matched; "
                f"unmatched: {unmatched_csv}"
            )
            if sr.pause_required:
                if sr.orchestration_mode == "auto":
                    detail += (
                        " (pause required when delegating: require_specialist_skills = true; "
                        "not required under Phased Single-Agent Fallback)"
                    )
                else:
                    detail += " (pause required: require_specialist_skills = true)"
            rows.append(("WARN", "specialists", _sanitize_terminal_text(detail)))
        else:
            rows.append(("INFO", "specialists", f"{matched_domains}/{total_domains} domain(s) matched"))
    rows.append(("INFO", "bundle", _sanitize_terminal_text(bundle_detail)))
    _print_table(rows)
    return 0 if report.ok else 1


def _single_line_truncate(text: str, max_len: int = 80) -> str:
    collapsed = _sanitize_terminal_text(text)
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 3].rstrip() + "..."


def _cmd_skills_list(args: argparse.Namespace) -> int:
    try:
        repo = find_repo_root(Path(args.repo))
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        harnesses = _flatten_csv(args.harness)
        inventory = discover_skills(
            repo_root=repo,
            harnesses=harnesses,
            home_dir=home_dir,
            include_managed=args.include_managed,
        )
    except (SkillsError, ConfigError, MarkerError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("skills list", exc, as_json=args.json)

    if args.json:
        _emit_json(
            {
                "ok": True,
                "count": len(inventory.skills),
                "harnesses_scanned": list(inventory.harnesses_scanned),
                "orchestration_mode": inventory.orchestration_mode,
                "require_specialist_skills": inventory.require_specialist_skills,
                "recommended_specialist_catalog": inventory.recommended_specialist_catalog,
                "warnings": list(inventory.warnings),
                "skills": [
                    {
                        "name": s.name,
                        "dir_name": s.dir_name,
                        "category": s.category,
                        "description": s.description,
                        "path": str(s.path),
                        "harnesses": list(s.harnesses),
                        "managed": s.managed,
                    }
                    for s in inventory.skills
                ],
            }
        )
        return 0

    rows: list[tuple[str, str, str]] = []
    if inventory.skills:
        for skill in inventory.skills:
            name = _sanitize_terminal_text(skill.name)
            desc = _single_line_truncate(skill.description, 80)
            path_text = _sanitize_terminal_text(str(skill.path))
            detail = f"{desc} ({path_text})" if desc else path_text
            rows.append((name, ",".join(skill.harnesses), detail))
        rows.append(
            (
                "INFO",
                "summary",
                f"{len(inventory.skills)} skill(s) across "
                f"{len(inventory.harnesses_scanned)} harness(es)",
            )
        )
    else:
        msg = (
            f"no specialist skills found across "
            f"{len(inventory.harnesses_scanned)} harness(es)"
        )
        if inventory.orchestration_mode == "single-agent":
            msg += " (advisory in single-agent mode; specialist skills not required)"
        elif inventory.require_specialist_skills:
            if inventory.orchestration_mode == "auto":
                msg += (
                    " (require_specialist_skills = true when delegating; "
                    "not required under Phased Single-Agent Fallback)"
                )
            else:
                msg += " (require_specialist_skills = true)"
        catalog = _sanitize_terminal_text(inventory.recommended_specialist_catalog)
        if catalog:
            msg += f"; recommended catalog: {catalog}"
        rows.append(("INFO", "skills", msg))

    for warning in inventory.warnings:
        rows.append(("WARN", "warning", _sanitize_terminal_text(warning)))
    _print_table(rows)
    return 0


def _cmd_skills_match(args: argparse.Namespace) -> int:
    try:
        query = " ".join(args.query) if args.query else ""
        has_query_args = bool(args.query)
        has_query = bool(query.strip())
        if args.from_diff and has_query_args:
            raise SkillsError("cannot combine positional query with --from-diff")
        if not args.from_diff and not has_query:
            if has_query_args:
                raise SkillsError("query must be non-empty")
            raise SkillsError("provide a non-empty query or pass --from-diff")
        if args.base is not None and not args.from_diff:
            raise SkillsError("--base requires --from-diff")
        effective_limit = args.limit if args.limit is not None else (3 if args.from_diff else 5)
        if effective_limit < 1:
            raise SkillsError("limit must be >= 1")
        repo = find_repo_root(Path(args.repo))
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        harnesses = _flatten_csv(args.harness)

        if args.from_diff:
            changed_paths, routing, inventory = match_skills_from_diff(
                repo,
                base_ref=args.base,
                harnesses=harnesses,
                home_dir=home_dir,
                limit=effective_limit,
            )
            if args.json:
                routing_payload = _serialize_skill_routing(routing)
                _emit_json(
                    {
                        "ok": True,
                        "mode": "from-diff",
                        "base_ref": routing.base_ref,
                        "limit": effective_limit,
                        "files": list(changed_paths),
                        "harnesses_scanned": list(inventory.harnesses_scanned),
                        "warnings": list(inventory.warnings),
                        **routing_payload,
                    }
                )
                return 0

            rows: list[tuple[str, str, str]] = []
            if not routing.domains:
                rows.append(("INFO", "from-diff", "no reviewable changed files found"))
            else:
                is_single_agent = routing.orchestration_mode == "single-agent"
                if is_single_agent:
                    rows.append(
                        (
                            "INFO",
                            "specialists",
                            "advisory in single-agent mode; specialist skills not required",
                        )
                    )
                for dom in routing.domains:
                    dom_label = _sanitize_terminal_text(dom.domain)
                    if dom.matched:
                        top = dom.matches[0]
                        detail = _sanitize_terminal_text(
                            f"{top.skill.name} ({top.score:.2f}) — {top.skill.path}"
                        )
                        rows.append(("MATCH", dom_label, detail))
                    else:
                        rows.append(
                            (
                                "INFO" if is_single_agent else "WARN",
                                dom_label,
                                _sanitize_terminal_text(f"unmatched (query: {dom.query})"),
                            )
                        )
                if routing.pause_required and not is_single_agent:
                    unmatched_csv = ", ".join(routing.unmatched_domains)
                    if routing.orchestration_mode == "auto":
                        pause_detail = (
                            f"require_specialist_skills = true when delegating "
                            f"(not required under Phased Single-Agent Fallback) with "
                            f"unmatched domain(s): {unmatched_csv}"
                        )
                    else:
                        pause_detail = (
                            f"require_specialist_skills = true with unmatched domain(s): "
                            f"{unmatched_csv}"
                        )
                    if routing.recommended_specialist_catalog:
                        pause_detail += (
                            f"; recommended catalog: {routing.recommended_specialist_catalog}"
                        )
                    rows.append(("WARN", "pause", _sanitize_terminal_text(pause_detail)))
            for warning in inventory.warnings:
                rows.append(("WARN", "warning", _sanitize_terminal_text(warning)))
            _print_table(rows)
            return 0

        inventory = discover_skills(
            repo_root=repo,
            harnesses=harnesses,
            home_dir=home_dir,
            include_managed=False,
        )
        matches = match_skills(query, inventory, limit=effective_limit)
    except (SkillsError, ConfigError, MarkerError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("skills match", exc, as_json=args.json)

    if args.json:
        _emit_json(
            {
                "ok": True,
                "query": query,
                "matched": bool(matches),
                "count": len(matches),
                "limit": effective_limit,
                "harnesses_scanned": list(inventory.harnesses_scanned),
                "orchestration_mode": inventory.orchestration_mode,
                "require_specialist_skills": inventory.require_specialist_skills,
                "recommended_specialist_catalog": inventory.recommended_specialist_catalog,
                "warnings": list(inventory.warnings),
                "matches": [
                    {
                        "rank": idx,
                        "score": m.score,
                        "matched_tokens": list(m.matched_tokens),
                        "name": m.skill.name,
                        "dir_name": m.skill.dir_name,
                        "category": m.skill.category,
                        "description": m.skill.description,
                        "path": str(m.skill.path),
                        "harnesses": list(m.skill.harnesses),
                    }
                    for idx, m in enumerate(matches, start=1)
                ],
            }
        )
        return 0

    rows = []
    if matches:
        for idx, m in enumerate(matches, start=1):
            name = _sanitize_terminal_text(m.skill.name)
            desc = _single_line_truncate(m.skill.description, 80)
            path_text = _sanitize_terminal_text(str(m.skill.path))
            detail = f"{path_text} — {desc}" if desc else path_text
            rows.append((f"#{idx} ({m.score:.2f})", name, detail))
    else:
        safe_query = _sanitize_terminal_text(query)
        msg = f"no matching specialist skills found for query {safe_query!r}"
        if inventory.orchestration_mode == "single-agent":
            msg += " (advisory in single-agent mode; specialist skills not required)"
        elif inventory.require_specialist_skills:
            if inventory.orchestration_mode == "auto":
                msg += (
                    " (require_specialist_skills = true — pause for owner approval "
                    "when delegating; not required under Phased Single-Agent Fallback)"
                )
            else:
                msg += " (require_specialist_skills = true — pause for owner approval)"
        catalog = _sanitize_terminal_text(inventory.recommended_specialist_catalog)
        if catalog:
            msg += f"; recommended catalog: {catalog}"
        rows.append(("INFO", "unmatched", msg))

    for warning in inventory.warnings:
        rows.append(("WARN", "warning", _sanitize_terminal_text(warning)))
    _print_table(rows)
    return 0


def _cmd_check_delivery(args: argparse.Namespace) -> int:
    try:
        repo = find_repo_root(Path(args.repo))
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        report = check_delivery(
            repo_root=repo,
            base_ref=args.base,
            skip_ci=args.skip_ci,
            allow_protected=args.allow_protected,
            home_dir=home_dir,
        )
    except (DeliveryError, ConfigError, MarkerError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("check-delivery", exc, as_json=args.json)

    if args.json:
        _emit_json(
            {
                "ok": report.ok,
                "mode": report.mode,
                "repo": str(report.repo_root),
                "git_toplevel": str(report.git_toplevel),
                "branch": report.branch,
                "base_ref": report.base_ref,
                "delivery_mode": report.delivery_mode,
                "merge_strategy": report.merge_strategy,
                "dirty": report.dirty,
                "dirty_files": list(report.dirty_files),
                "pr_number": report.pr_number,
                "pr_state": report.pr_state,
                "pr_base_ref": report.pr_base_ref,
                "pr_merge_state": report.pr_merge_state,
                "checks": [
                    {"name": c.name, "status": c.status, "detail": c.detail}
                    for c in report.checks
                ],
                "prescreen_findings": [
                    _serialize_prescreen_finding(pf) for pf in report.prescreen_findings
                ],
            }
        )
        return 0 if report.ok else 1

    rows: list[tuple[str, str, str]] = [
        (c.status, c.name, _sanitize_terminal_text(c.detail)) for c in report.checks
    ]
    rows.extend(
        [
            ("INFO", "branch", f"{_sanitize_terminal_text(report.branch)} ({report.mode} mode)"),
            (
                "INFO",
                "delivery",
                _sanitize_terminal_text(
                    f"mode={report.delivery_mode}, strategy={report.merge_strategy}, base={report.base_ref}"
                ),
            ),
        ]
    )
    _print_table(rows)
    return 0 if report.ok else 1


def _cmd_cleanup(args: argparse.Namespace) -> int:
    try:
        repo = find_repo_root(Path(args.repo))
        home_dir = (
            resolve_path_strict_cycles(Path(args.home).expanduser()) if args.home else None
        )
        report = cleanup_artifacts(
            repo_root=repo,
            scratch_dir=args.scratch,
            dry_run=args.dry_run,
            home_dir=home_dir,
        )
    except (DeliveryError, ConfigError, MarkerError, ValueError, OSError, RuntimeError) as exc:
        return _emit_error("cleanup", exc, as_json=args.json)

    if args.json:
        _emit_json(
            {
                "ok": report.ok,
                "repo": str(report.repo_root),
                "scratch_dir": str(report.scratch_dir) if report.scratch_dir is not None else None,
                "dry_run": report.dry_run,
                "removed_count": report.removed_count,
                "skipped_count": report.skipped_count,
                "items": [
                    {
                        "path": str(item.path),
                        "scope": item.scope,
                        "kind": item.kind,
                        "action": item.action,
                        "detail": item.detail,
                    }
                    for item in report.items
                ],
            }
        )
        return 0 if report.ok else 1

    rows: list[tuple[str, str, str]] = []
    for item in report.items:
        status = "SKIP" if item.action == "skipped" else "PASS"
        detail = f"{item.action} ({item.kind})"
        if item.detail:
            detail += f": {item.detail}"
        rows.append(
            (
                status,
                f"{item.scope}:{_sanitize_terminal_text(item.path.name)}",
                _sanitize_terminal_text(f"{item.path} — {detail}"),
            )
        )
    if not rows:
        prefix = "[dry-run] " if report.dry_run else ""
        rows.append(("INFO", "cleanup", f"{prefix}no matching ephemeral artifacts found"))
    else:
        prefix = "[dry-run] " if report.dry_run else ""
        rows.append(
            (
                "INFO",
                "summary",
                f"{prefix}matched={len(report.items)}, removed={report.removed_count}, skipped={report.skipped_count}",
            )
        )
    _print_table(rows)
    return 0 if report.ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="stewardkit",
        description="Multi-harness workflow orchestration, sweep, and test-parity toolkit.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # install-global
    p_inst = sub.add_parser(
        "install-global",
        help="Install or uninstall stewardkit globally across coding harnesses.",
    )
    p_inst.add_argument("--kit-root", help="Path to stewardkit repo root.")
    p_inst.add_argument("--home", help="Override user home directory (useful for testing).")
    p_inst.add_argument(
        "--harnesses",
        nargs="+",
        help=f"Target harnesses ({', '.join(VALID_HARNESSES)}).",
    )
    p_inst.add_argument(
        "--all",
        action="store_true",
        help="Install across all supported harnesses instead of only auto-detected ones.",
    )
    p_inst.add_argument(
        "--mode",
        choices=("auto", "symlink", "copy"),
        default="auto",
        help=(
            "Install mode (default: auto — copy on Windows or bundled wheel _kit_data; "
            "symlink with copy fallback on macOS/Linux source checkouts)."
        ),
    )
    p_inst.add_argument(
        "--with-global-rules",
        action="store_true",
        help="Also upsert managed workflow rules into global harness rules files.",
    )
    p_inst.add_argument(
        "--uninstall",
        action="store_true",
        help=(
            "Remove stewardkit's global plugin and workflow skills and strip managed workflow "
            "blocks from global harness rules files (deleting empty ones while preserving user "
            "rules and skipping symlinked rules files) without touching other skills."
        ),
    )
    p_inst.add_argument("--dry-run", action="store_true", help="Print actions without writing.")
    p_inst.add_argument(
        "--json",
        action="store_true",
        help="Output install-global actions as JSON.",
    )
    p_inst.set_defaults(func=_cmd_install_global)

    # init
    p_init = sub.add_parser(
        "init",
        help="Initialize .stewardkit.toml and managed harness rule files in a repository.",
    )
    p_init.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_init.add_argument(
        "--harnesses",
        nargs="+",
        help=f"Enabled harnesses ('all' or any of: {', '.join(VALID_HARNESSES)}).",
    )
    p_init.add_argument(
        "--antigravity-file",
        choices=("AGENTS.md", "GEMINI.md"),
        default=None,
        help="Antigravity repo rule file (default: AGENTS.md).",
    )
    p_init.add_argument(
        "--junie-legacy-guidelines",
        action="store_true",
        help="Also manage legacy .junie/guidelines.md.",
    )
    p_init.add_argument(
        "--copilot-apply-to",
        default=None,
        help="applyTo glob for .github/instructions/stewardkit.instructions.md (default: **).",
    )
    p_init.add_argument(
        "--profile",
        choices=VALID_PROFILES,
        default=None,
        help="Workflow profile preset (light, standard, strict; default: standard).",
    )
    p_init.add_argument(
        "--team",
        action="store_true",
        help=(
            "Use conflict-free multi-developer doc defaults (directory docs under "
            'docs/decisions, docs/architecture, docs/tests; PR-based findings = ""; '
            "pull-request delivery)."
        ),
    )
    p_init.add_argument(
        "--orchestration-mode",
        choices=VALID_ORCHESTRATION_MODES,
        default=None,
        help="Orchestration mode override (auto, subagents, single-agent; default: from profile).",
    )
    p_init.add_argument(
        "--require-specialist-skills",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Require user-level specialist skills for subagent delegation and doctor (default: from profile).",
    )
    p_init.add_argument(
        "--delivery-mode",
        choices=VALID_DELIVERY_MODES,
        default=None,
        help="Git delivery mode override (pull-request, direct-merge; default: from profile).",
    )
    p_init.add_argument(
        "--require-tests-doc-parity",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable or disable 1:1 tests doc parity enforcement (default: from profile).",
    )
    p_init.add_argument(
        "--recommended-specialist-catalog",
        default=None,
        help="Optional recommended specialist skills catalog URL (empty string disables).",
    )
    p_init.add_argument(
        "--real-cases-only",
        action="store_true",
        default=None,
        help="Enable the Real Cases Only gate in .stewardkit.toml (bar.real_cases_only).",
    )
    p_init.add_argument(
        "--no-security-audit",
        action="store_true",
        help="Disable automatic security audit triggers in .stewardkit.toml (bar.security_audit = false).",
    )
    p_init.add_argument(
        "--no-performance-audit",
        action="store_true",
        help="Disable automatic performance audit triggers and perf_prescreen in .stewardkit.toml (bar.performance_audit = false).",
    )
    p_init.add_argument(
        "--default-branch",
        default=None,
        help="Default repository branch name (default: main).",
    )
    p_init.add_argument(
        "--merge-strategy",
        choices=VALID_MERGE_STRATEGIES,
        default=None,
        help="Preferred merge strategy after a clean sweep (default: no-ff).",
    )
    p_init.add_argument(
        "--min-free-disk-gb",
        type=float,
        default=None,
        help="Minimum free disk space in GB (0 disables check; default: 5.0).",
    )
    p_init.add_argument(
        "--disk-check-path",
        default=None,
        help="Optional explicit filesystem path to check for free disk space.",
    )
    p_init.add_argument(
        "--timezone",
        default=None,
        help="Timezone for user-facing docs/reports ('local' or IANA name; default: local).",
    )
    p_init.add_argument(
        "--clock-format",
        choices=VALID_CLOCK_FORMATS,
        default=None,
        help="Clock format for user-facing timestamps (default: 12h).",
    )
    p_init.add_argument(
        "--nits-dir",
        default=None,
        help="Relative directory for categorized out-of-bar nits (empty string disables; default: docs/nits).",
    )
    p_init.add_argument(
        "--docs-intent",
        default=None,
        help="Relative path to intent doc file or directory (default: docs/intent.md, or docs/decisions with --team).",
    )
    p_init.add_argument(
        "--docs-how-it-works",
        default=None,
        help="Relative path to architecture/decisions doc file or directory (default: docs/how-it-works.md, or docs/architecture with --team).",
    )
    p_init.add_argument(
        "--docs-tests",
        default=None,
        help="Relative path to tests parity doc file or directory (default: docs/tests.md, or docs/tests with --team).",
    )
    p_init.add_argument(
        "--docs-findings",
        default=None,
        help='Relative path to findings log file or per-branch directory, or "" to disable (default: docs/findings.md, or "" with --team).',
    )
    p_init.add_argument(
        "--test-roots",
        nargs="+",
        help="Relative directories containing tests (default: tests).",
    )
    p_init.add_argument(
        "--scaffold-docs",
        action="store_true",
        help=(
            "Create missing starter workflow docs (intent and how-it-works on all profiles; "
            "findings and categorized nits README when enabled on standard/strict; and tests "
            "when parity is enabled)."
        ),
    )
    p_init.add_argument(
        "--scaffold-ci",
        action="store_true",
        help=(
            "Also generate hardened, SHA-pinned .github/workflows/stewardkit-ci.yml "
            "for this repository."
        ),
    )
    p_init.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing .stewardkit.toml instead of failing closed.",
    )
    p_init.add_argument(
        "--full",
        action="store_true",
        help="Emit all profile-governed keys explicitly in .stewardkit.toml.",
    )
    p_init.add_argument(
        "--update-gitignore",
        action="store_true",
        help="Idempotently append .stewardkit.local.toml to .gitignore.",
    )
    p_init.add_argument(
        "--update-gitattributes",
        action="store_true",
        help="Idempotently add '<nits_dir>/*.md merge=union' to .gitattributes (skipped when nits_dir is disabled).",
    )
    p_init.add_argument("--dry-run", action="store_true", help="Preview without writing.")
    p_init.add_argument(
        "--detect",
        action="store_true",
        help="Inspect an existing repository read-only and print recommended init flags (writes nothing).",
    )
    p_init.add_argument(
        "--home",
        default=None,
        help="Override user home directory (used with --detect).",
    )
    p_init.add_argument(
        "--json",
        action="store_true",
        help="Output init results as JSON.",
    )
    p_init.set_defaults(func=_cmd_init)

    # config
    p_cfg = sub.add_parser(
        "config",
        help="Show effective resolved configuration, mode, timezone, overrides, and provenance.",
    )
    p_cfg.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_cfg.add_argument("--home", help="Override user home directory.")
    p_cfg.add_argument(
        "--json",
        action="store_true",
        help="Output resolved configuration and provenance as JSON.",
    )
    p_cfg.set_defaults(func=_cmd_config)

    # user-config
    p_uc = sub.add_parser(
        "user-config",
        help="Initialize, locate, or inspect user-level stewardkit defaults.",
    )
    uc_sub = p_uc.add_subparsers(dest="user_config_command", required=True)

    p_uc_init = uc_sub.add_parser(
        "init",
        help="Create user-level config.toml with personal and Global Mode defaults.",
    )
    p_uc_init.add_argument(
        "--profile",
        choices=VALID_PROFILES,
        default="standard",
        help="Default Global Mode profile (light, standard, strict; default: standard).",
    )
    p_uc_init.add_argument(
        "--orchestration-mode",
        choices=VALID_ORCHESTRATION_MODES,
        default=None,
        help="Preferred orchestration mode (auto, subagents, single-agent).",
    )
    p_uc_init.add_argument(
        "--require-specialist-skills",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Require user-level specialist skills for Global Mode subagent delegation and doctor (default: from profile).",
    )
    p_uc_init.add_argument(
        "--delivery-mode",
        choices=VALID_DELIVERY_MODES,
        default=None,
        help="Default Global Mode git delivery mode (pull-request, direct-merge).",
    )
    p_uc_init.add_argument(
        "--timezone",
        default="local",
        help="Preferred timezone ('local' or IANA name; default: local).",
    )
    p_uc_init.add_argument(
        "--clock-format",
        choices=VALID_CLOCK_FORMATS,
        default="12h",
        help="Preferred clock format (default: 12h).",
    )
    p_uc_init.add_argument(
        "--min-free-disk-gb",
        type=float,
        default=5.0,
        help="Minimum free disk space in GB (0 disables check; default: 5.0).",
    )
    p_uc_init.add_argument(
        "--state-mode",
        choices=VALID_STATE_MODES,
        default="chat",
        help="Global Mode state storage mode (chat or external; default: chat).",
    )
    p_uc_init.add_argument(
        "--exclude-path",
        action="append",
        default=None,
        help="Directory path to exclude from Global Mode (repeatable).",
    )
    p_uc_init.add_argument("--home", help="Override user home directory.")
    p_uc_init.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing user config file instead of failing closed.",
    )
    p_uc_init.add_argument("--json", action="store_true", help="Output result as JSON.")
    p_uc_init.set_defaults(func=_cmd_user_config_init)

    p_uc_path = uc_sub.add_parser(
        "path",
        help="Print the resolved path to the user-level config.toml file.",
    )
    p_uc_path.add_argument("--home", help="Override user home directory.")
    p_uc_path.add_argument("--json", action="store_true", help="Output path as JSON.")
    p_uc_path.set_defaults(func=_cmd_user_config_path)

    p_uc_show = uc_sub.add_parser(
        "show",
        help="Display the validated user-level config.toml settings.",
    )
    p_uc_show.add_argument("--home", help="Override user home directory.")
    p_uc_show.add_argument("--json", action="store_true", help="Output config as JSON.")
    p_uc_show.set_defaults(func=_cmd_user_config_show)

    # scaffold-ci
    p_sci = sub.add_parser(
        "scaffold-ci",
        help="Generate hardened, SHA-pinned GitHub Actions CI workflows for a Project Mode repo.",
    )
    p_sci.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_sci.add_argument(
        "--with-check-bar",
        action="store_true",
        help="Include automated `stewardkit check-bar` step (sets checkout fetch-depth: 0).",
    )
    p_sci.add_argument(
        "--with-sync-nits",
        action="store_true",
        help="Also generate .github/workflows/stewardkit-sync-nits.yml for one-way nits-to-Issues sync.",
    )
    p_sci.add_argument(
        "--base-branch",
        default=None,
        help="Base branch for workflow triggers and guards (default: configured git.default_branch).",
    )
    p_sci.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing workflow files when rendered content differs.",
    )
    p_sci.add_argument("--dry-run", action="store_true", help="Preview without writing.")
    p_sci.add_argument(
        "--json",
        action="store_true",
        help="Output scaffold-ci results as JSON.",
    )
    p_sci.set_defaults(func=_cmd_scaffold_ci)

    # sync
    p_sync = sub.add_parser(
        "sync",
        help="Idempotently update managed workflow blocks across configured harness files.",
    )
    p_sync.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_sync.add_argument(
        "--check",
        action="store_true",
        help="Report drift without writing and exit 1 if out of sync.",
    )
    p_sync.add_argument(
        "--backfill-harnesses",
        action="store_true",
        help='Migrate a legacy default harnesses list in .stewardkit.toml to "all" before syncing (preserves custom subsets).',
    )
    p_sync.add_argument("--dry-run", action="store_true", help="Preview without writing.")
    p_sync.add_argument("--json", action="store_true", help="Output sync results as JSON.")
    p_sync.set_defaults(func=_cmd_sync)

    # uninstall-repo
    p_uninst = sub.add_parser(
        "uninstall-repo",
        help="Remove stewardkit managed blocks from repo harness files (and optionally .stewardkit.toml).",
    )
    p_uninst.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_uninst.add_argument(
        "--remove-config",
        action="store_true",
        help="Also delete .stewardkit.toml from the repository root.",
    )
    p_uninst.add_argument("--dry-run", action="store_true", help="Preview without writing.")
    p_uninst.add_argument(
        "--json",
        action="store_true",
        help="Output uninstall-repo actions as JSON.",
    )
    p_uninst.set_defaults(func=_cmd_uninstall_repo)

    # check-tests
    p_tests = sub.add_parser(
        "check-tests",
        help="Verify 1:1 parity between test files and the configured tests doc (default: docs/tests.md).",
        description=(
            "Check 1:1 parity between test files and docs/tests.md. "
            f"Supported languages: {SUPPORTED_LANGUAGE_SUMMARY}."
        ),
    )
    p_tests.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_tests.add_argument("--tests-doc", help="Path to tests doc (default: config or docs/tests.md).")
    p_tests.add_argument(
        "--test-roots",
        nargs="+",
        help="Relative test root directories (default: config or tests).",
    )
    p_tests.add_argument(
        "--ignore-globs",
        nargs="+",
        help="Glob patterns excluded from test discovery (overrides config).",
    )
    p_tests.add_argument(
        "--no-doc-reader-check",
        action="store_true",
        help="Skip scanning tests across supported languages for repo Markdown doc file reads.",
    )
    p_tests.add_argument(
        "--doc-readers-only",
        action="store_true",
        help="Run only the universal doc-reader check without requiring .stewardkit.toml or docs/tests.md.",
    )
    p_tests.add_argument(
        "--scaffold",
        action="store_true",
        help="Emit ready-to-paste docs/tests.md Markdown stubs for missing tests in source order.",
    )
    p_tests.add_argument(
        "--json",
        action="store_true",
        help="Output test parity results as JSON.",
    )
    p_tests.set_defaults(func=_cmd_check_tests)

    # check-bar
    p_bar = sub.add_parser(
        "check-bar",
        help="Verify Bar gates: protected_files, universal doc_readers, and no_test_figures_in_docs.",
    )
    p_bar.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_bar.add_argument(
        "--base",
        default=None,
        help="Base git ref to diff against for protected_files (default: configured git.default_branch).",
    )
    p_bar.add_argument(
        "--allow-protected",
        action="store_true",
        help="Downgrade modified bar.protected_files from FAIL to WARN after explicit owner approval.",
    )
    p_bar.add_argument(
        "--no-prescreens",
        action="store_true",
        help="Skip static pre-screens (secret_scan, python_compat, perf_prescreen).",
    )
    p_bar.add_argument("--home", help="Override user home directory.")
    p_bar.add_argument(
        "--json",
        action="store_true",
        help="Output check-bar results as JSON.",
    )
    p_bar.set_defaults(func=_cmd_check_bar)

    # nits
    p_nits = sub.add_parser(
        "nits",
        help="Log, archive, or one-way sync categorized nits to GitHub Issues.",
    )
    nits_sub = p_nits.add_subparsers(dest="nits_command", required=True)

    p_nits_add = nits_sub.add_parser(
        "add",
        help="Deterministically append a GFM-escaped, timestamped nit to <nits_dir>/<category>.md.",
    )
    p_nits_add.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_nits_add.add_argument(
        "--category",
        required=True,
        help="Nit category filename stem (e.g., style, wording, coverage, refactor, dx).",
    )
    p_nits_add.add_argument(
        "--location",
        required=True,
        help="File or symbol location for the nit.",
    )
    p_nits_add.add_argument(
        "--note",
        required=True,
        help="Concise description of the out-of-bar nit.",
    )
    p_nits_add.add_argument(
        "--status",
        default="Open",
        help="Nit status (default: Open).",
    )
    p_nits_add.add_argument(
        "--issue",
        default="",
        help="Optional GitHub issue link or #NN reference.",
    )
    p_nits_add.add_argument(
        "--branch",
        default=None,
        help="Branch name for provenance suffix (default: auto-detected current git branch).",
    )
    p_nits_add.add_argument(
        "--nits-dir",
        default=None,
        help="Relative nits directory override in Project Mode (default: [stewardkit.docs].nits_dir).",
    )
    p_nits_add.add_argument(
        "--no-new-nits",
        action="store_true",
        help="Fail closed when adding new nits is forbidden (e.g., during a nit-clearing pass).",
    )
    p_nits_add.add_argument("--dry-run", action="store_true", help="Preview without writing.")
    p_nits_add.add_argument("--home", help="Override user home directory.")
    p_nits_add.add_argument(
        "--json",
        action="store_true",
        help="Output nit add result as JSON.",
    )
    p_nits_add.set_defaults(func=_cmd_nits_add)

    p_nits_arch = nits_sub.add_parser(
        "archive",
        help="Move resolved/closed nits from <nits_dir>/<category>.md into <nits_dir>/archive/<category>.md.",
    )
    p_nits_arch.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_nits_arch.add_argument(
        "--nits-dir",
        default=None,
        help="Relative nits directory override in Project Mode (default: [stewardkit.docs].nits_dir).",
    )
    p_nits_arch.add_argument("--dry-run", action="store_true", help="Preview without writing.")
    p_nits_arch.add_argument("--home", help="Override user home directory.")
    p_nits_arch.add_argument(
        "--json",
        action="store_true",
        help="Output archive results as JSON.",
    )
    p_nits_arch.set_defaults(func=_cmd_nits_archive)

    p_nits_gh = nits_sub.add_parser(
        "sync-github",
        help="One-way sync categorized nits Markdown tables to GitHub Issues via `gh`.",
    )
    p_nits_gh.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_nits_gh.add_argument(
        "--repo",
        dest="github_repo",
        default=None,
        help="Target GitHub repository in OWNER/REPO format (default: detected from origin remote).",
    )
    p_nits_gh.add_argument(
        "--nits-dir",
        default=None,
        help="Relative nits directory override in Project Mode (default: [stewardkit.docs].nits_dir).",
    )
    p_nits_gh.add_argument(
        "--include-archive",
        action="store_true",
        help="Also scan <nits_dir>/archive/*.md files.",
    )
    p_nits_gh.add_argument(
        "--backfill-closed",
        action="store_true",
        help="Create and immediately close GitHub issues for unlinked resolved/closed nits.",
    )
    p_nits_gh.add_argument(
        "--no-write",
        action="store_true",
        help="Do not write `#NN` issue links back to Markdown files.",
    )
    p_nits_gh.add_argument("--dry-run", action="store_true", help="Preview without calling mutating `gh` commands or writing files.")
    p_nits_gh.add_argument("--home", help="Override user home directory.")
    p_nits_gh.add_argument(
        "--json",
        action="store_true",
        help="Output GitHub sync results as JSON.",
    )
    p_nits_gh.set_defaults(func=_cmd_nits_sync_github)

    # findings
    p_find = sub.add_parser(
        "findings",
        help="Deterministically record, drop, complete, or archive findings ledger entries.",
    )
    find_sub = p_find.add_subparsers(dest="findings_command", required=True)

    p_find_rec = find_sub.add_parser(
        "record",
        help="Record or update a finding row in the configured findings ledger.",
    )
    p_find_rec.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_find_rec.add_argument("--id", dest="finding_id", required=True, help="Unique finding ID.")
    p_find_rec.add_argument("--status", required=True, help="Finding status (never deletes rows).")
    p_find_rec.add_argument("--summary", required=True, help="Concise finding summary.")
    p_find_rec.add_argument("--triage", default="", help="Optional triage column value (e.g., Keep).")
    p_find_rec.add_argument("--bar", default="", help="Optional Bar category column value.")
    p_find_rec.add_argument(
        "--branch",
        default=None,
        help="Branch name override (default: auto-detected current git branch).",
    )
    p_find_rec.add_argument(
        "--branch-status",
        default=None,
        help="Optional status text to update in the Current Branch table.",
    )
    p_find_rec.add_argument(
        "--step",
        default=None,
        help="Optional timestamped step heading to insert in the active branch section.",
    )
    p_find_rec.add_argument("--dry-run", action="store_true", help="Preview without writing.")
    p_find_rec.add_argument("--home", help="Override user home directory.")
    p_find_rec.add_argument("--json", action="store_true", help="Output result as JSON.")
    p_find_rec.set_defaults(func=_cmd_findings_record)

    p_find_drop = find_sub.add_parser(
        "drop",
        help="Mark a finding Dropped with a mandatory reason and timestamp (never deletes rows).",
    )
    p_find_drop.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_find_drop.add_argument("--id", dest="finding_id", required=True, help="Finding ID to mark Dropped.")
    p_find_drop.add_argument("--reason", required=True, help="Mandatory reason for dropping the finding.")
    p_find_drop.add_argument("--summary", default="", help="Optional summary override.")
    p_find_drop.add_argument(
        "--branch",
        default=None,
        help="Branch name override (default: auto-detected current git branch).",
    )
    p_find_drop.add_argument("--dry-run", action="store_true", help="Preview without writing.")
    p_find_drop.add_argument("--home", help="Override user home directory.")
    p_find_drop.add_argument("--json", action="store_true", help="Output result as JSON.")
    p_find_drop.set_defaults(func=_cmd_findings_drop)

    p_find_comp = find_sub.add_parser(
        "complete",
        help="Stamp branch completion with timestamp, optional merge commit SHA, and summary.",
    )
    p_find_comp.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_find_comp.add_argument("--summary", required=True, help="Completion summary for the branch.")
    p_find_comp.add_argument(
        "--branch",
        default=None,
        help="Branch name override (default: auto-detected current git branch).",
    )
    p_find_comp.add_argument(
        "--merge-commit",
        default="",
        help="Optional hexadecimal merge commit SHA (7-64 hex chars).",
    )
    p_find_comp.add_argument("--dry-run", action="store_true", help="Preview without writing.")
    p_find_comp.add_argument("--home", help="Override user home directory.")
    p_find_comp.add_argument("--json", action="store_true", help="Output result as JSON.")
    p_find_comp.set_defaults(func=_cmd_findings_complete)

    p_find_arch = find_sub.add_parser(
        "archive",
        help="Archive completed branch history (single-file) or archive/delete a per-branch findings file.",
    )
    p_find_arch.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_find_arch.add_argument(
        "--branch",
        default=None,
        help="Branch name for per-branch findings directory mode (default: current git branch).",
    )
    p_find_arch.add_argument(
        "--delete",
        action="store_true",
        help="Delete a per-branch findings file instead of moving to archive/ (rejected in single-file mode).",
    )
    p_find_arch.add_argument(
        "--keep-recent",
        type=int,
        default=0,
        help="Number of newest Completed Branches rows to retain in single-file mode (default: 0).",
    )
    p_find_arch.add_argument("--dry-run", action="store_true", help="Preview without writing.")
    p_find_arch.add_argument("--home", help="Override user home directory.")
    p_find_arch.add_argument("--json", action="store_true", help="Output result as JSON.")
    p_find_arch.set_defaults(func=_cmd_findings_archive)

    # doctor
    p_doc = sub.add_parser(
        "doctor",
        help="Run environment, kit manifest, global install, repo sync, git, and test checks.",
    )
    p_doc.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_doc.add_argument("--kit-root", help="Optional explicit stewardkit root directory.")
    p_doc.add_argument("--home", help="Override user home directory.")
    p_doc.add_argument(
        "--min-free-disk-gb",
        "--min-free-gb",
        dest="min_free_disk_gb",
        type=float,
        default=None,
        help="Override configured hygiene.min_free_disk_gb threshold (0 disables).",
    )
    p_doc.add_argument(
        "--allow-missing-specialists",
        action="store_true",
        default=False,
        help=(
            "Downgrade missing user-level specialist skills from FAIL to WARN when "
            "require_specialist_skills = true (useful for headless CI runners)."
        ),
    )
    p_doc.add_argument(
        "--json",
        action="store_true",
        help="Output doctor diagnostics as JSON.",
    )
    p_doc.set_defaults(func=_cmd_doctor)

    # sweep-prep
    p_sp = sub.add_parser(
        "sweep-prep",
        help="Run pre-sweep checks and generate a frozen review handoff bundle.",
    )
    p_sp.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_sp.add_argument(
        "--base",
        default=None,
        help="Base git ref to diff against (default: configured git.default_branch).",
    )
    p_sp.add_argument(
        "--baseline",
        action="store_true",
        help="Partition tracked non-exempt files into deterministic subsystem chunks for a baseline whole-repo sweep.",
    )
    p_sp.add_argument(
        "--max-bytes",
        type=int,
        default=None,
        help="Maximum byte budget per baseline chunk (requires --baseline; default: 100000).",
    )
    p_sp.add_argument(
        "--prev-sha",
        default=None,
        help="Previous checkpoint commit ref to compute an incremental fix diff (<prev-sha>..HEAD).",
    )
    p_sp.add_argument(
        "--allow-protected",
        action="store_true",
        help="Downgrade modified bar.protected_files from FAIL to WARN after explicit owner approval.",
    )
    p_sp.add_argument(
        "--grep",
        action="append",
        dest="grep_patterns",
        default=None,
        help="Bundle fixed-string repo-wide git grep results for this pattern (repeatable).",
    )
    p_sp.add_argument(
        "--no-auto-refs",
        action="store_true",
        help="Disable automatic changed-symbol reference lookups in the handoff bundle.",
    )
    p_sp.add_argument(
        "--no-skills",
        action="store_true",
        help="Skip embedded specialist skill routing in the handoff bundle.",
    )
    p_sp.add_argument(
        "--no-prescreens",
        action="store_true",
        help="Skip static pre-screens (secret_scan, python_compat, perf_prescreen).",
    )
    p_sp.add_argument(
        "--run-tests",
        action="store_true",
        help="Opt-in execution of configured [stewardkit.tests].command (or --test-cmd) and capture output.",
    )
    p_sp.add_argument(
        "--test-cmd",
        default=None,
        help="Explicit test command to run when --run-tests is set (overrides [stewardkit.tests].command).",
    )
    p_sp.add_argument(
        "--test-timeout",
        type=int,
        default=300,
        help="Timeout in seconds for --run-tests execution (default: 300).",
    )
    p_sp.add_argument(
        "--out",
        default=None,
        help="Write the frozen review handoff bundle Markdown to this file path.",
    )
    p_sp.add_argument(
        "--skip-checks",
        action="store_true",
        help="Skip standard pre-sweep checks (disk space, repo sync, tests parity, git hygiene, Bar gates, working tree, branch target).",
    )
    p_sp.add_argument("--home", help="Override user home directory.")
    p_sp.add_argument(
        "--json",
        action="store_true",
        help="Output sweep-prep summary as JSON.",
    )
    p_sp.set_defaults(func=_cmd_sweep_prep)

    # skills
    p_skills = sub.add_parser(
        "skills",
        help="Discover installed specialist skills and match tasks deterministically.",
    )
    skills_sub = p_skills.add_subparsers(dest="skills_command", required=True)

    p_skills_list = skills_sub.add_parser(
        "list",
        help="List installed specialist skills discovered across configured harnesses.",
    )
    p_skills_list.add_argument(
        "repo",
        nargs="?",
        default=".",
        help="Target repository directory (default: .).",
    )
    p_skills_list.add_argument(
        "--harness",
        action="append",
        default=None,
        help="Filter to specific harness ID(s) (repeatable or comma-separated).",
    )
    p_skills_list.add_argument("--home", help="Override user home directory.")
    p_skills_list.add_argument(
        "--include-managed",
        action="store_true",
        help="Include stewardkit's managed workflow skills (steward-*).",
    )
    p_skills_list.add_argument(
        "--json",
        action="store_true",
        help="Output discovered skills as JSON.",
    )
    p_skills_list.set_defaults(func=_cmd_skills_list)

    p_skills_match = skills_sub.add_parser(
        "match",
        help="Deterministically match a task/domain query or git diff against installed specialist skills.",
    )
    p_skills_match.add_argument(
        "query",
        nargs="*",
        help="Task or domain query to match (omit when using --from-diff).",
    )
    p_skills_match.add_argument(
        "--from-diff",
        action="store_true",
        help="Infer domains from non-exempt changed files in the current git diff and working tree.",
    )
    p_skills_match.add_argument(
        "--base",
        default=None,
        help="Base git ref for --from-diff (default: configured git.default_branch).",
    )
    p_skills_match.add_argument(
        "--repo",
        default=".",
        help="Target repository directory (default: .).",
    )
    p_skills_match.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum number of ranked matches to return per query/domain (default: 5, or 3 with --from-diff).",
    )
    p_skills_match.add_argument(
        "--harness",
        action="append",
        default=None,
        help="Filter to specific harness ID(s) (repeatable or comma-separated).",
    )
    p_skills_match.add_argument("--home", help="Override user home directory.")
    p_skills_match.add_argument(
        "--json",
        action="store_true",
        help="Output ranked matches as JSON.",
    )
    p_skills_match.set_defaults(func=_cmd_skills_match)

    # check-delivery
    p_cd = sub.add_parser(
        "check-delivery",
        help="Run deterministic pre-delivery gates (working tree, branch, hygiene, Bar, disk, PR CI checks).",
    )
    p_cd.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_cd.add_argument(
        "--base",
        default=None,
        help="Base git ref to validate against (default: configured git.default_branch).",
    )
    p_cd.add_argument(
        "--skip-ci",
        action="store_true",
        help="Skip querying GitHub PR CI/status checks via `gh pr view`.",
    )
    p_cd.add_argument(
        "--allow-protected",
        action="store_true",
        help="Downgrade modified bar.protected_files from FAIL to WARN after explicit owner approval.",
    )
    p_cd.add_argument("--home", help="Override user home directory.")
    p_cd.add_argument(
        "--json",
        action="store_true",
        help="Output check-delivery results as JSON.",
    )
    p_cd.set_defaults(func=_cmd_check_delivery)

    # cleanup
    p_clean = sub.add_parser(
        "cleanup",
        help="Safely remove allowlisted ephemeral pytest/stewardkit temp artifacts without following symlinks.",
    )
    p_clean.add_argument("repo", nargs="?", default=".", help="Target repository directory.")
    p_clean.add_argument(
        "--scratch",
        default=None,
        help="Optional external scratch directory to clean allowlisted pytest/stewardkit artifacts from.",
    )
    p_clean.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview matched artifacts without deleting anything.",
    )
    p_clean.add_argument("--home", help="Override user home directory.")
    p_clean.add_argument(
        "--json",
        action="store_true",
        help="Output cleanup results as JSON.",
    )
    p_clean.set_defaults(func=_cmd_cleanup)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
