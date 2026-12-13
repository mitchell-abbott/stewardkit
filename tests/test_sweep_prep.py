"""Unit tests for `stewardkit sweep-prep`."""

from __future__ import annotations

from collections import namedtuple
import errno
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
from types import SimpleNamespace
import pytest

import stewardkit._git_utils as git_utils_mod
import stewardkit.cli as cli_mod
from stewardkit.cli import main
import stewardkit.config as config_mod
import stewardkit.skills as skills_mod
import stewardkit.sweep_prep as sweep_prep_mod
from stewardkit._git_utils import (
    PerformanceTrigger,
    _is_path_exempt,
    detect_audit_surfaces,
    detect_performance_surfaces,
)
from stewardkit.config import (
    CONFIG_FILENAME,
    BarConfig,
    TestsConfig,
    load_config,
    user_config_path,
    write_config,
    write_user_config,
)
from stewardkit.doctor import CheckResult
from stewardkit.installer import init_repo
from stewardkit.sweep_prep import (
    BaselineChunk,
    BaselineSweepReport,
    ChangedFile,
    InteractionRef,
    SecurityTrigger,
    SweepPrepError,
    SweepPrepReport,
    TestRunResult,
    _escape_md_cell,
    _extract_changed_symbols,
    _sanitize_inline_control_chars,
    _split_test_cmd,
    _truncate_tail_utf8,
    _write_bundle_safely,
    detect_security_surfaces,
    prepare_baseline_sweep,
    prepare_sweep,
    render_baseline_bundle,
    render_handoff_bundle,
)

_DiskUsage = namedtuple("_DiskUsage", ["total", "used", "free"])
_AMPLE_DISK = lambda _p: _DiskUsage(100 * 1024**3, 20 * 1024**3, 80 * 1024**3)


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return proc.stdout.strip()


def _init_git(repo: Path, *, default_branch: str = "main", commit_all: bool = True) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "init", "-b", default_branch, str(repo)],
        check=True,
        capture_output=True,
    )
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "commit.gpgsign", "false")
    if commit_all:
        _git(repo, "add", "-A")
        _git(repo, "commit", "-m", "initial")


def _commit_all(repo: Path, message: str) -> str:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def _setup_project_repo(
    tmp_path: Path,
    *,
    default_branch: str = "main",
    feature_branch: str = "feat/demo",
    require_tests_doc_parity: bool = True,
) -> tuple[Path, Path]:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    repo = tmp_path / "repo"
    init_repo(
        repo,
        default_branch=default_branch,
        require_tests_doc_parity=require_tests_doc_parity,
        min_free_disk_gb=0.0,
    )
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("def greet() -> str:\n    return 'hi'\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_app.py").write_text(
        "def test_greet():\n    assert True\n", encoding="utf-8"
    )
    (repo / "docs").mkdir()
    (repo / "docs" / "tests.md").write_text(
        "# Tests\n\n## Core\n\n### tests/test_app.py\n\n- test_greet: Verifies greet.\n",
        encoding="utf-8",
    )
    (repo / "docs" / "findings.md").write_text("# Findings\n", encoding="utf-8")
    (repo / "docs" / "nits").mkdir()
    (repo / "docs" / "nits" / "style.md").write_text("# Style Nits\n", encoding="utf-8")

    _init_git(repo, default_branch=default_branch)
    if feature_branch != default_branch:
        _git(repo, "checkout", "-b", feature_branch)
    return home, repo


def test_project_mode_happy_path_filters_exempt_files(tmp_path: Path) -> None:
    home, repo = _setup_project_repo(tmp_path)
    (repo / "src" / "app.py").write_text(
        "def greet() -> str:\n    return 'hello world'\n", encoding="utf-8"
    )
    (repo / "docs" / "findings.md").write_text("# Findings\n\n- Item 1\n", encoding="utf-8")
    (repo / "docs" / "nits" / "style.md").write_text("# Style Nits\n\n- Nit 1\n", encoding="utf-8")
    (repo / "docs" / "nits" / "note [1].md").write_text("# Bracketed Nit\n", encoding="utf-8")
    _commit_all(repo, "feature change with exempt edits")

    report = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)

    assert report.ok is True
    assert report.mode == "project"
    assert report.branch == "feat/demo"
    assert report.base_ref == "main"
    assert report.merge_base == report.base_sha
    assert report.dirty is False
    assert report.dirty_files == []
    assert report.zero_change_exit is False

    by_name = {c.name: c.status for c in report.checks}
    assert by_name == {
        "disk_space": "PASS",
        "repo_sync": "PASS",
        "tests_parity": "PASS",
        "git_hygiene": "PASS",
        "protected_files": "PASS",
        "no_test_figures_in_docs": "PASS",
        "working_tree": "PASS",
        "branch_target": "PASS",
        "secret_scan": "PASS",
        "python_compat": "PASS",
        "perf_prescreen": "PASS",
    }

    assert [cf.path for cf in report.reviewable_files] == ["src/app.py"]
    assert all(not cf.exempt for cf in report.reviewable_files)
    assert sorted(cf.path for cf in report.exempt_files) == [
        "docs/findings.md",
        "docs/nits/note [1].md",
        "docs/nits/style.md",
    ]
    assert all(cf.exempt for cf in report.exempt_files)

    assert "src/app.py" in report.diff_stat
    assert "docs/findings.md" not in report.diff_stat
    assert "docs/nits/style.md" not in report.diff_stat
    assert "note [1].md" not in report.diff_stat

    assert "hello world" in report.diff_text
    assert "docs/findings.md" not in report.diff_text
    assert "docs/nits/style.md" not in report.diff_text
    assert "note [1].md" not in report.diff_text
    assert report.diff_bytes == len(report.diff_text.encode("utf-8"))
    assert report.diff_bytes > 0

    assert "> Do not attempt to read .git/; the complete frozen diff is provided below." in report.bundle_markdown
    assert "## Pre-Sweep Verification" in report.bundle_markdown
    assert "```diff\n" in report.bundle_markdown
    assert "hello world" in report.bundle_markdown
    assert report.bundle_path is None


def test_exempt_only_changes_trigger_zero_change_exit(tmp_path: Path) -> None:
    home, repo = _setup_project_repo(tmp_path)
    (repo / "docs" / "findings.md").write_text("# Findings\n\nLogged.\n", encoding="utf-8")
    (repo / "docs" / "nits" / "style.md").write_text("# Style Nits\n\nMinor.\n", encoding="utf-8")
    _commit_all(repo, "exempt only edits")

    report = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)

    assert report.ok is True
    assert report.zero_change_exit is True
    assert report.reviewable_files == []
    assert sorted(cf.path for cf in report.exempt_files) == [
        "docs/findings.md",
        "docs/nits/style.md",
    ]
    assert report.diff_stat == ""
    assert report.diff_text == ""
    assert report.diff_bytes == 0
    assert "_No non-exempt changes (zero-change exit)._" in report.bundle_markdown


def test_rename_between_exempt_and_reviewable_paths(tmp_path: Path) -> None:
    home, repo = _setup_project_repo(tmp_path)
    content = "\n".join(f"line {i} unique payload for rename detection" for i in range(20)) + "\n"
    exempt_src = repo / "docs" / "nits" / "old.md"
    exempt_a = repo / "docs" / "nits" / "a.md"
    reviewable_src = repo / "src" / "moving.py"
    exempt_src.write_text(content, encoding="utf-8")
    exempt_a.write_text("exempt content a\n" * 15, encoding="utf-8")
    reviewable_src.write_text("code content\n" * 15, encoding="utf-8")
    _git(repo, "checkout", "main")
    _git(repo, "merge", "--ff-only", "feat/demo")
    # Put all three files onto base branch main
    _commit_all(repo, "seed files on main")
    _git(repo, "branch", "-f", "feat/demo", "main")
    _git(repo, "checkout", "feat/demo")

    # 1. Exempt -> reviewable rename (MUST be reviewable!)
    _git(repo, "mv", "docs/nits/old.md", "src/moved.py")
    # 2. Exempt -> exempt rename (MUST be exempt!)
    _git(repo, "mv", "docs/nits/a.md", "docs/nits/b.md")
    # 3. Reviewable -> exempt rename (MUST be reviewable!)
    _git(repo, "mv", "src/moving.py", "docs/nits/archived_code.md")
    _commit_all(repo, "renames across exempt boundary")

    report = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)

    assert report.ok is True
    assert report.zero_change_exit is False

    reviewable_pairs = {(cf.old_path, cf.path) for cf in report.reviewable_files}
    exempt_pairs = {(cf.old_path, cf.path) for cf in report.exempt_files}

    assert ("docs/nits/old.md", "src/moved.py") in reviewable_pairs
    assert ("src/moving.py", "docs/nits/archived_code.md") in reviewable_pairs
    assert ("docs/nits/a.md", "docs/nits/b.md") in exempt_pairs

    assert "src/moved.py" in report.diff_text
    assert "docs/nits/archived_code.md" in report.diff_text
    assert "docs/nits/b.md" not in report.diff_text
    assert "docs/nits/a.md" not in report.diff_text


def test_custom_base_override_and_invalid_base_rejected(tmp_path: Path) -> None:
    home, repo = _setup_project_repo(tmp_path, feature_branch="release/next")
    (repo / "src" / "release_only.py").write_text("X = 1\n", encoding="utf-8")
    _commit_all(repo, "commit on release/next")

    _git(repo, "checkout", "-b", "feat/on-release")
    (repo / "src" / "feature_only.py").write_text("Y = 2\n", encoding="utf-8")
    _commit_all(repo, "commit on feat/on-release")

    report = prepare_sweep(repo, base_ref="release/next", home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert report.ok is True
    assert report.base_ref == "release/next"
    assert [cf.path for cf in report.reviewable_files] == ["src/feature_only.py"]
    assert "release_only.py" not in report.diff_text

    # Passing --base refs/heads/<branch> while on <branch> normalizes prefix and triggers branch_target WARN
    _git(repo, "checkout", "release/next")
    refs_report = prepare_sweep(
        repo,
        base_ref="refs/heads/release/next",
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
    )
    refs_by_name = {c.name: c for c in refs_report.checks}
    assert refs_by_name["branch_target"].status == "WARN"
    _git(repo, "checkout", "feat/on-release")

    # Unknown base ref
    with pytest.raises(SweepPrepError, match="could not be resolved"):
        prepare_sweep(repo, base_ref="refs/heads/does-not-exist", home_dir=home)

    # Leading-dash flag injection and invalid whitespace/control chars
    for bad_ref in ("--output=evil", "-n", "", "main HEAD", "main\nHEAD", "main\x00HEAD"):
        with pytest.raises(SweepPrepError):
            prepare_sweep(repo, base_ref=bad_ref, home_dir=home)


def test_global_mode_infers_branch_and_stays_zero_footprint(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    repo = tmp_path / "global_repo"
    repo.mkdir()
    (repo / "app.py").write_text("VAL = 1\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_app.py").write_text(
        "def test_val():\n    assert 1 == 1\n", encoding="utf-8"
    )
    _init_git(repo, default_branch="master")
    _git(repo, "checkout", "-b", "feat/global")
    (repo / "app.py").write_text("VAL = 2\n", encoding="utf-8")
    _commit_all(repo, "update val")

    before_entries = sorted(p.relative_to(repo).as_posix() for p in repo.rglob("*") if ".git" not in p.parts)
    report = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    after_entries = sorted(p.relative_to(repo).as_posix() for p in repo.rglob("*") if ".git" not in p.parts)

    assert before_entries == after_entries
    assert not (repo / CONFIG_FILENAME).exists()
    assert report.ok is True
    assert report.mode == "global"
    assert report.base_ref == "master"
    assert report.branch == "feat/global"
    by_name = {c.name: c for c in report.checks}
    assert by_name["repo_sync"].status == "PASS"
    assert "global mode" in by_name["repo_sync"].detail
    assert by_name["tests_parity"].status == "PASS"
    assert "0 doc-reader violations" in by_name["tests_parity"].detail
    assert [cf.path for cf in report.reviewable_files] == ["app.py"]


def test_excluded_mode_non_git_and_unborn_head_raise(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    excluded_dir = tmp_path / "excluded_repo"
    excluded_dir.mkdir()
    (excluded_dir / "a.txt").write_text("hi\n", encoding="utf-8")
    _init_git(excluded_dir)

    uc_path = user_config_path(home=home)
    write_user_config(uc_path, exclude_paths=[str(excluded_dir)], min_free_disk_gb=0.0)

    with pytest.raises(SweepPrepError, match="excluded"):
        prepare_sweep(excluded_dir, home_dir=home)
    assert main(["sweep-prep", str(excluded_dir), "--home", str(home)]) == 1

    # Non-git directory
    non_git = tmp_path / "plain_dir"
    non_git.mkdir()
    with pytest.raises(SweepPrepError, match="not a git repository"):
        prepare_sweep(non_git, home_dir=home)
    assert main(["sweep-prep", str(non_git), "--home", str(home)]) == 1

    # Non-existent path
    with pytest.raises(SweepPrepError, match="does not exist"):
        prepare_sweep(tmp_path / "missing_dir", home_dir=home)

    # Unborn HEAD (git init with zero commits)
    unborn = tmp_path / "unborn_repo"
    _init_git(unborn, commit_all=False)
    with pytest.raises(SweepPrepError, match="no commits yet"):
        prepare_sweep(unborn, home_dir=home)


def test_failing_checks_and_skip_checks_behavior(tmp_path: Path) -> None:
    # 1. Project Mode: drifted managed file causes repo_sync FAIL
    home, repo = _setup_project_repo(tmp_path)
    (repo / "AGENTS.md").write_text("# Tampered unmanaged content\n", encoding="utf-8")
    _commit_all(repo, "drift managed file")

    report = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert report.ok is False
    by_name = {c.name: c.status for c in report.checks}
    assert by_name["repo_sync"] == "FAIL"
    assert main(["sweep-prep", str(repo), "--home", str(home)]) == 1

    # --skip-checks bypasses checks and succeeds
    skipped = prepare_sweep(repo, home_dir=home, skip_checks=True)
    assert skipped.ok is True
    assert skipped.checks == []
    assert "_Checks skipped via `--skip-checks`._" in skipped.bundle_markdown
    assert main(["sweep-prep", str(repo), "--home", str(home), "--skip-checks"]) == 0

    # 2. Global Mode: doc-reading test causes tests_parity FAIL
    g_repo = tmp_path / "global_doc_reader"
    g_repo.mkdir()
    (g_repo / "tests").mkdir()
    (g_repo / "tests" / "test_bad.py").write_text(
        'from pathlib import Path\n\n'
        'def test_reads_doc():\n'
        '    text = Path("README.md").read_text(encoding="utf-8")\n'
        '    assert text\n',
        encoding="utf-8",
    )
    _init_git(g_repo)
    _git(g_repo, "checkout", "-b", "feat/doc-reader")
    (g_repo / "app.py").write_text("X = 1\n", encoding="utf-8")
    _commit_all(g_repo, "add app")

    g_report = prepare_sweep(g_repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert g_report.ok is False
    g_by_name = {c.name: c for c in g_report.checks}
    assert g_by_name["tests_parity"].status == "FAIL"
    assert "doc_readers=1" in g_by_name["tests_parity"].detail

    # 3. Blocked staged file causes git_hygiene FAIL
    home2, repo2 = _setup_project_repo(tmp_path / "hygiene_case")
    (repo2 / ".env").write_text("SECRET=1\n", encoding="utf-8")
    _git(repo2, "add", ".env")
    hyg_report = prepare_sweep(repo2, home_dir=home2, disk_usage_fn=_AMPLE_DISK)
    assert hyg_report.ok is False
    hyg_by_name = {c.name: c.status for c in hyg_report.checks}
    assert hyg_by_name["git_hygiene"] == "FAIL"


def test_dirty_tree_default_branch_warns_and_detached_head(tmp_path: Path) -> None:
    home, repo = _setup_project_repo(tmp_path, feature_branch="main")
    (repo / "src" / "app.py").write_text("def greet() -> str:\n    return 'dirty'\n", encoding="utf-8")
    (repo / "untracked.txt").write_text("temp\n", encoding="utf-8")

    report = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)

    assert report.ok is True
    assert report.dirty is True
    assert sorted(report.dirty_files) == ["src/app.py", "untracked.txt"]
    by_name = {c.name: c.status for c in report.checks}
    assert by_name["working_tree"] == "WARN"
    assert by_name["branch_target"] == "WARN"
    assert "dirty (2 paths)" in report.bundle_markdown

    # Staged rename in porcelain -z is parsed without leaking the extra NUL source path
    _git(repo, "mv", "docs/nits/style.md", "docs/nits/renamed_style.md")
    ren_report = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert "docs/nits/renamed_style.md" in ren_report.dirty_files
    assert "docs/nits/style.md" not in ren_report.dirty_files
    _git(repo, "mv", "docs/nits/renamed_style.md", "docs/nits/style.md")

    # Detached HEAD passes branch_target check
    (repo / "untracked.txt").unlink()
    _commit_all(repo, "commit dirty")
    head_sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "--detach", head_sha)

    det_report = prepare_sweep(repo, base_ref="HEAD~1", home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert det_report.ok is True
    assert det_report.branch == "HEAD"
    det_by_name = {c.name: c for c in det_report.checks}
    assert det_by_name["branch_target"].status == "PASS"
    assert "detached HEAD" in det_by_name["branch_target"].detail


def test_out_writing_and_symlink_safety(tmp_path: Path) -> None:
    home, repo = _setup_project_repo(tmp_path)
    (repo / "src" / "app.py").write_text("def greet() -> str:\n    return 'out'\n", encoding="utf-8")
    _commit_all(repo, "change for out test")

    # 1. External scratch path (creates missing parent dirs)
    ext_out = tmp_path / "scratch" / "nested" / "handoff.md"
    rep_ext = prepare_sweep(repo, out_path=ext_out, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert rep_ext.bundle_path == ext_out.resolve()
    assert ext_out.is_file()
    assert ext_out.read_text(encoding="utf-8") == rep_ext.bundle_markdown

    # 1b. External scratch path under a symlinked parent dir (e.g., macOS /tmp -> /private/tmp)
    real_ext_parent = tmp_path / "real_scratch"
    real_ext_parent.mkdir()
    symlink_ext_parent = tmp_path / "tmp_alias"
    symlink_ext_parent.symlink_to(real_ext_parent, target_is_directory=True)
    aliased_out = symlink_ext_parent / "bundle_via_alias.md"
    rep_alias = prepare_sweep(repo, out_path=aliased_out, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert rep_alias.bundle_path == (real_ext_parent / "bundle_via_alias.md").resolve()
    assert (real_ext_parent / "bundle_via_alias.md").is_file()

    # 2. Repo-contained path (creates missing parent dirs inside repo)
    in_repo_out = repo / "artifacts" / "bundle.md"
    rep_in = prepare_sweep(repo, out_path=in_repo_out, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert rep_in.bundle_path == in_repo_out.resolve()
    assert in_repo_out.is_file()
    assert in_repo_out.read_text(encoding="utf-8") == rep_in.bundle_markdown

    # 3. Refuse existing directory target
    existing_dir = tmp_path / "some_dir"
    existing_dir.mkdir()
    with pytest.raises(SweepPrepError, match="not a directory"):
        prepare_sweep(repo, out_path=existing_dir, home_dir=home, disk_usage_fn=_AMPLE_DISK)

    # 4. Refuse symlinked --out outside repo (both live and dangling)
    real_target = tmp_path / "real_file.txt"
    real_target.write_text("original", encoding="utf-8")
    ext_symlink = tmp_path / "ext_link.md"
    ext_symlink.symlink_to(real_target)
    with pytest.raises(SweepPrepError, match="symlink"):
        prepare_sweep(repo, out_path=ext_symlink, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert real_target.read_text(encoding="utf-8") == "original"

    dangling_link = tmp_path / "dangling_link.md"
    dangling_link.symlink_to(tmp_path / "never_existed.md")
    with pytest.raises(SweepPrepError, match="symlink"):
        prepare_sweep(repo, out_path=dangling_link, home_dir=home, disk_usage_fn=_AMPLE_DISK)

    # 5. Refuse symlinked --out leaf inside repo
    in_repo_link = repo / "leaf_link.md"
    in_repo_link.symlink_to(real_target)
    with pytest.raises(SweepPrepError, match="symlink"):
        prepare_sweep(repo, out_path=in_repo_link, home_dir=home, disk_usage_fn=_AMPLE_DISK)

    # 6. Refuse symlinked parent directory inside repo pointing outside
    outside_dir = tmp_path / "outside_target_dir"
    outside_dir.mkdir()
    symlink_parent = repo / "escape_dir"
    symlink_parent.symlink_to(outside_dir, target_is_directory=True)
    with pytest.raises(SweepPrepError, match="symlink"):
        prepare_sweep(
            repo,
            out_path=symlink_parent / "bundle.md",
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
    assert not (outside_dir / "bundle.md").exists()


def test_dynamic_backtick_fence_escaping(tmp_path: Path) -> None:
    home, repo = _setup_project_repo(tmp_path)
    (repo / "src" / "snippet.py").write_text(
        'DOC = """\n'
        '```python\n'
        'print("triple")\n'
        '```\n'
        '````text\n'
        'quad\n'
        '````\n'
        '"""\n',
        encoding="utf-8",
    )
    _commit_all(repo, "add fenced code snippet")

    report = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)

    assert report.ok is True
    # Longest backtick run in diff is 4 -> opening and closing fences must use 5 backticks
    assert "`````diff\n" in report.bundle_markdown
    assert "\n`````\n" in report.bundle_markdown


def test_cli_table_json_and_monorepo_subdir(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home, repo = _setup_project_repo(tmp_path)
    (repo / "src" / "app.py").write_text("def greet() -> str:\n    return 'cli'\n", encoding="utf-8")
    (repo / "docs" / "findings.md").write_text("# Findings\n\n- note\n", encoding="utf-8")
    _commit_all(repo, "cli test commit")

    bundle_file = tmp_path / "out" / "bundle.md"

    # Human table mode without --out
    rc_table = main(["sweep-prep", str(repo), "--home", str(home)])
    assert rc_table == 0
    out_table = capsys.readouterr().out
    assert "PASS" in out_table
    assert "disk_space" in out_table
    assert "1 reviewable, 1 exempt" in out_table
    assert "pass --out <file>" in out_table

    # JSON mode with --out
    rc_json = main(
        [
            "sweep-prep",
            str(repo),
            "--home",
            str(home),
            "--out",
            str(bundle_file),
            "--json",
        ]
    )
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["mode"] == "project"
    assert payload["branch"] == "feat/demo"
    assert payload["base_ref"] == "main"
    assert len(payload["base_sha"]) == 40
    assert len(payload["head_sha"]) == 40
    assert payload["merge_base"] == payload["base_sha"]
    assert payload["dirty"] is False
    assert payload["dirty_files"] == []
    assert [f["path"] for f in payload["reviewable_files"]] == ["src/app.py"]
    assert [f["path"] for f in payload["exempt_files"]] == ["docs/findings.md"]
    assert payload["diff_bytes"] > 0
    assert payload["zero_change_exit"] is False
    assert payload["bundle_path"] == str(bundle_file.resolve())
    assert "diff_text" not in payload
    assert "bundle_markdown" not in payload
    assert bundle_file.is_file()

    # Monorepo subdirectory support (package with its own .stewardkit.toml)
    mono = tmp_path / "mono"
    pkg_a = mono / "packages" / "pkg_a"
    pkg_b = mono / "packages" / "pkg_b"
    init_repo(pkg_a, require_tests_doc_parity=False, min_free_disk_gb=0.0)
    (pkg_a / "mod.py").write_text("A = 1\n", encoding="utf-8")
    (pkg_a / "docs").mkdir()
    (pkg_a / "docs" / "findings.md").write_text("# A Findings\n", encoding="utf-8")
    pkg_b.mkdir(parents=True)
    (pkg_b / "other.py").write_text("B = 1\n", encoding="utf-8")
    _init_git(mono)
    _git(mono, "checkout", "-b", "feat/mono")
    (pkg_a / "mod.py").write_text("A = 2\n", encoding="utf-8")
    (pkg_a / "docs" / "findings.md").write_text("# A Findings\n\n- exempt\n", encoding="utf-8")
    (pkg_b / "other.py").write_text("B = 2\n", encoding="utf-8")
    _commit_all(mono, "modify both packages")

    rc_mono = main(["sweep-prep", str(pkg_a), "--home", str(home), "--json"])
    assert rc_mono == 0
    mono_payload = json.loads(capsys.readouterr().out)
    assert mono_payload["ok"] is True
    assert mono_payload["repo"] == str(pkg_a.resolve())
    assert mono_payload["git_toplevel"] == str(mono.resolve())
    assert [f["path"] for f in mono_payload["reviewable_files"]] == ["mod.py"]
    assert [f["path"] for f in mono_payload["exempt_files"]] == ["docs/findings.md"]
    assert "other.py" not in mono_payload["diff_stat"]
    assert "findings.md" not in mono_payload["diff_stat"]

    # Zero-change exit human table output
    home_z, repo_z = _setup_project_repo(tmp_path / "zero_cli")
    (repo_z / "docs" / "findings.md").write_text("# Findings\n\n- only exempt\n", encoding="utf-8")
    _commit_all(repo_z, "exempt only")
    rc_zero = main(["sweep-prep", str(repo_z), "--home", str(home_z)])
    assert rc_zero == 0
    out_zero = capsys.readouterr().out
    assert "(zero-change exit)" in out_zero

    # Terminal sanitization in human-readable sweep-prep output (ANSI/OSC, Bidi, lone surrogates)
    hostile_report = SweepPrepReport(
        ok=True,
        mode="project",
        repo_root=repo,
        git_toplevel=repo,
        branch="feat/\x1b]52;c;YnJhbmNo\x07\x1b[2J\u202ebranch\udc80",
        base_ref="main\x1b]52;c;YmFzZQ==\x1b\\\x1b[2J\u202ebase\udc80",
        base_sha="a" * 40,
        head_sha="b" * 40,
        merge_base="a" * 40,
        dirty=False,
        dirty_files=[],
        checks=[
            CheckResult(
                "branch_target",
                "WARN",
                "detail \x1b]52;c;Y2hlY2s=\x07\x1b[2J\u202e\nSPOOFED\udc80",
            )
        ],
        reviewable_files=[],
        exempt_files=[],
        diff_stat="",
        diff_text="",
        diff_bytes=0,
        zero_change_exit=True,
        bundle_markdown="# bundle\n",
        bundle_path=Path("/tmp/out_\x1b]52;c;cGF0aA==\x07\x1b[2J\u202epath\udc80.md"),
    )
    with monkeypatch.context() as mp:
        mp.setattr(cli_mod, "prepare_sweep", lambda *_a, **_kw: hostile_report)
        rc_san = main(["sweep-prep", str(repo), "--home", str(home)])
    assert rc_san == 0
    san_out = capsys.readouterr().out
    assert "\x1b" not in san_out
    assert "\u202e" not in san_out
    assert "\udc80" not in san_out
    assert "52;c;" not in san_out
    assert "[2J" not in san_out
    assert "\ufffd" in san_out
    san_out.encode("utf-8")
    detail_lines = [line for line in san_out.splitlines() if "branch_target" in line]
    assert len(detail_lines) == 1
    assert "SPOOFED" in detail_lines[0]
    assert "branch" in san_out and "base" in san_out and "path" in san_out


def test_out_symlink_escape_traversal_and_loops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home, repo = _setup_project_repo(tmp_path)
    (repo / "src" / "app.py").write_text("def greet() -> str:\n    return 'safe'\n", encoding="utf-8")
    _commit_all(repo, "change for symlink traversal test")

    outside_dir = tmp_path / "outside_escape"
    outside_dir.mkdir()
    escape_dir = repo / "escape_dir"
    escape_dir.symlink_to(outside_dir, target_is_directory=True)

    # 1. Symlink inside repo followed by .. escaping outside repo
    outside_target = tmp_path / "outside.md"
    with pytest.raises(SweepPrepError, match="symlink"):
        prepare_sweep(
            repo,
            out_path=escape_dir / ".." / ".." / "outside.md",
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
    assert not outside_target.exists()

    # 2. Symlink inside repo followed by .. bouncing back inside repo
    inside_target = repo / "inside.md"
    with pytest.raises(SweepPrepError, match="symlink"):
        prepare_sweep(
            repo,
            out_path=escape_dir / ".." / "inside.md",
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
    assert not inside_target.exists()

    # 3. External alias to repo traversing in-repo symlink
    repo_alias = tmp_path / "repo_alias"
    repo_alias.symlink_to(repo, target_is_directory=True)
    with pytest.raises(SweepPrepError, match="symlink"):
        prepare_sweep(
            repo,
            out_path=repo_alias / "escape_dir" / "bundle.md",
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
    assert not (outside_dir / "bundle.md").exists()

    # 4. External symlink pointing directly to in-repo escape symlink
    direct_escape = tmp_path / "direct_escape"
    direct_escape.symlink_to(escape_dir, target_is_directory=True)
    with pytest.raises(SweepPrepError, match="symlink"):
        prepare_sweep(
            repo,
            out_path=direct_escape / "bundle.md",
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
    assert not (outside_dir / "bundle.md").exists()

    # 5. External alias to repo targeting legitimate non-symlink subdir inside repo succeeds
    legit_via_alias = repo_alias / "artifacts" / "bundle.md"
    rep_alias = prepare_sweep(
        repo, out_path=legit_via_alias, home_dir=home, disk_usage_fn=_AMPLE_DISK
    )
    assert rep_alias.bundle_path == (repo / "artifacts" / "bundle.md").resolve()
    assert (repo / "artifacts" / "bundle.md").is_file()

    # 6. Relative ../scratch/bundle.md when cwd == repo_root succeeds (no symlinks traversed)
    monkeypatch.chdir(repo)
    rep_rel = prepare_sweep(
        repo,
        out_path=Path("..") / "scratch_rel" / "bundle.md",
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
    )
    expected_rel = (tmp_path / "scratch_rel" / "bundle.md").resolve()
    assert rep_rel.bundle_path == expected_rel
    assert expected_rel.is_file()

    # 7. Symlink cycle in external path is rejected
    loop_a = tmp_path / "loop_a"
    loop_b = tmp_path / "loop_b"
    loop_a.symlink_to(loop_b, target_is_directory=True)
    loop_b.symlink_to(loop_a, target_is_directory=True)
    with pytest.raises(SweepPrepError, match="symlink loop"):
        prepare_sweep(
            repo,
            out_path=loop_a / "bundle.md",
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )

    # 8. Live external leaf symlink with trailing x/.. is rejected without touching victim
    victim_file = tmp_path / "victim.txt"
    victim_file.write_text("untouched-victim", encoding="utf-8")
    ext_file_link = tmp_path / "ext_file_link.md"
    ext_file_link.symlink_to(victim_file)
    with pytest.raises(SweepPrepError, match="symlink"):
        prepare_sweep(
            repo,
            out_path=ext_file_link / "x" / "..",
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
    assert victim_file.read_text(encoding="utf-8") == "untouched-victim"

    # 9. Dangling external leaf symlink with trailing x/.. is rejected without creating target
    dangling_target = tmp_path / "never_created.md"
    dangling_link = tmp_path / "dangling_ext_link.md"
    dangling_link.symlink_to(dangling_target)
    with pytest.raises(SweepPrepError, match="symlink"):
        prepare_sweep(
            repo,
            out_path=dangling_link / "x" / "..",
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
    assert not dangling_target.exists()

    # 10. External symlink to in-repo regular file with trailing x/.. is rejected
    in_repo_file = repo / "src" / "app.py"
    original_app_py = in_repo_file.read_text(encoding="utf-8")
    ext_to_repo_file = tmp_path / "ext_to_repo_file.py"
    ext_to_repo_file.symlink_to(in_repo_file)
    with pytest.raises(SweepPrepError, match="symlink"):
        prepare_sweep(
            repo,
            out_path=ext_to_repo_file / "x" / "..",
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
    assert in_repo_file.read_text(encoding="utf-8") == original_app_py

    # 11. External file symlink with ../other.md and regular file with x/.. or ../other.md are rejected
    other_from_link = tmp_path / "other_from_link.md"
    with pytest.raises(SweepPrepError, match="symlink"):
        prepare_sweep(
            repo,
            out_path=ext_file_link / ".." / "other_from_link.md",
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
    assert not other_from_link.exists()

    with pytest.raises(SweepPrepError, match="not a directory"):
        prepare_sweep(
            repo,
            out_path=victim_file / "x" / "..",
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
    assert victim_file.read_text(encoding="utf-8") == "untouched-victim"

    other_from_reg = tmp_path / "other_from_reg.md"
    with pytest.raises(SweepPrepError, match="non-directory"):
        prepare_sweep(
            repo,
            out_path=victim_file / ".." / "other_from_reg.md",
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
    assert not other_from_reg.exists()

    # 12. Case-variant repo path on case-insensitive filesystems (macOS APFS, Windows NTFS)
    alt_case_repo = repo.parent / repo.name.upper()
    if alt_case_repo.exists() and os.path.samefile(repo, alt_case_repo):
        with pytest.raises(SweepPrepError, match="symlink"):
            prepare_sweep(
                repo,
                out_path=alt_case_repo / "escape_dir" / "bundle.md",
                home_dir=home,
                disk_usage_fn=_AMPLE_DISK,
            )
        assert not (outside_dir / "bundle.md").exists()

        rep_case = prepare_sweep(
            repo,
            out_path=alt_case_repo / "artifacts" / "bundle_case.md",
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
        expected_case = (repo / "artifacts" / "bundle_case.md").resolve()
        assert rep_case.bundle_path == expected_case
        assert expected_case.is_file()

    # 13. Windows extended-length \\?\ prefix cannot bypass in-repo symlink blocking
    if os.name == "nt":
        win_repo_str = str(repo.resolve()).removeprefix("\\\\?\\")
        win_ext_escape = f"\\\\?\\{win_repo_str}\\escape_dir\\bundle.md"
        with pytest.raises(SweepPrepError, match="symlink"):
            prepare_sweep(
                repo,
                out_path=win_ext_escape,
                home_dir=home,
                disk_usage_fn=_AMPLE_DISK,
            )
        assert not (outside_dir / "bundle.md").exists()

    # 14. Python 3.11 Windows NTFS junction parity (os.path.isjunction=None, st_reparse_tag=0xA0000003)
    #     and fail-closed OSError propagation in `_write_bundle_safely` / `prepare_sweep`.
    class _FakeOsPath:
        def __init__(self, real_path: object, isjunction: object) -> None:
            self._real = real_path
            self.isjunction = isjunction

        def __getattr__(self, item: str) -> object:
            return getattr(self._real, item)

    class _FakeNtOs:
        name = "nt"

        def __init__(self, real_os: object, lstat_fn: object, path_mod: object) -> None:
            self._real = real_os
            self.lstat = lstat_fn
            self.path = path_mod

        def __getattr__(self, item: str) -> object:
            return getattr(self._real, item)

    real_lstat = os.lstat
    mount_point_tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)

    # 14a. Intermediate NTFS junction inside repo_root is rejected fail-closed
    in_repo_junc = repo / "ntfs_junction_dir"
    in_repo_junc.mkdir()
    in_repo_junc_key = os.path.normcase(os.fspath(in_repo_junc.resolve()))

    def _lstat_in_repo_junc(path: object) -> object:
        if os.path.normcase(os.fspath(path)) == in_repo_junc_key:
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=mount_point_tag)
        return real_lstat(path)  # type: ignore[arg-type]

    with monkeypatch.context() as mp:
        mp.setattr(
            config_mod,
            "os",
            _FakeNtOs(os, _lstat_in_repo_junc, _FakeOsPath(os.path, None)),
        )
        with pytest.raises(SweepPrepError, match="symlink"):
            prepare_sweep(
                repo,
                out_path=in_repo_junc / "bundle.md",
                home_dir=home,
                disk_usage_fn=_AMPLE_DISK,
            )
        assert not (in_repo_junc / "bundle.md").exists()

    # 14b. Leaf NTFS junction at --out is rejected fail-closed
    leaf_junc = tmp_path / "leaf_ntfs_junction"
    leaf_junc.mkdir()
    leaf_junc_key = os.path.normcase(os.fspath(leaf_junc.resolve()))

    def _lstat_leaf_junc(path: object) -> object:
        if os.path.normcase(os.fspath(path)) == leaf_junc_key:
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=mount_point_tag)
        return real_lstat(path)  # type: ignore[arg-type]

    with monkeypatch.context() as mp:
        mp.setattr(
            config_mod,
            "os",
            _FakeNtOs(os, _lstat_leaf_junc, _FakeOsPath(os.path, None)),
        )
        with pytest.raises(SweepPrepError, match="symlink"):
            _write_bundle_safely(leaf_junc, repo, "# blocked\n")
        with pytest.raises(SweepPrepError, match="symlink"):
            prepare_sweep(
                repo,
                out_path=leaf_junc,
                home_dir=home,
                disk_usage_fn=_AMPLE_DISK,
            )

    # 14c. Unexpected OSError (e.g. EACCES) from lstat propagates fail-closed rather than swallowing
    blocked_out = tmp_path / "eacces_bundle.md"
    blocked_out_key = os.path.normcase(os.fspath(blocked_out.resolve()))

    def _lstat_eacces(path: object) -> object:
        if os.path.normcase(os.fspath(path)) == blocked_out_key:
            raise PermissionError(errno.EACCES, "Permission denied", os.fspath(path))
        return real_lstat(path)  # type: ignore[arg-type]

    with monkeypatch.context() as mp:
        mp.setattr(
            config_mod,
            "os",
            _FakeNtOs(os, _lstat_eacces, _FakeOsPath(os.path, None)),
        )
        with pytest.raises(SweepPrepError, match="unable to inspect"):
            _write_bundle_safely(blocked_out, repo, "# blocked\n")
        assert not blocked_out.exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX literal backslash filenames")
def test_posix_backslash_filenames_not_falsely_exempt(tmp_path: Path) -> None:
    home, repo = _setup_project_repo(tmp_path)
    (repo / r"docs\findings.md").write_text("SNEAKY_FINDINGS_PAYLOAD = 1\n", encoding="utf-8")
    (repo / r"docs\nits\payload.py").write_text("SNEAKY_NITS_PAYLOAD = 2\n", encoding="utf-8")
    _commit_all(repo, "add literal backslash filenames")

    report = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)

    assert report.ok is True
    assert report.zero_change_exit is False
    assert report.exempt_files == []
    assert sorted(cf.path for cf in report.reviewable_files) == [
        r"docs\findings.md",
        r"docs\nits\payload.py",
    ]
    assert "SNEAKY_FINDINGS_PAYLOAD" in report.diff_text
    assert "SNEAKY_NITS_PAYLOAD" in report.diff_text


def test_monorepo_bracketed_subdir_scope_literal(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    mono = tmp_path / "mono_brackets"
    pkg_tenant = mono / "packages" / "[tenant]"
    pkg_glob_match = mono / "packages" / "t"
    init_repo(pkg_tenant, require_tests_doc_parity=False, min_free_disk_gb=0.0)
    (pkg_tenant / "service.py").write_text("TENANT = 1\n", encoding="utf-8")
    pkg_glob_match.mkdir(parents=True)
    (pkg_glob_match / "unrelated.py").write_text("OTHER = 1\n", encoding="utf-8")
    _init_git(mono)
    _git(mono, "checkout", "-b", "feat/bracket-scope")

    (pkg_tenant / "service.py").write_text("TENANT = 2\n", encoding="utf-8")
    (pkg_glob_match / "unrelated.py").write_text("OTHER = 2\n", encoding="utf-8")
    _commit_all(mono, "modify bracketed package and glob-matching sibling")

    # Add an untracked dirty file inside packages/[tenant]
    (pkg_tenant / "dirty_note.txt").write_text("untracked\n", encoding="utf-8")

    report = prepare_sweep(pkg_tenant, home_dir=home, disk_usage_fn=_AMPLE_DISK)

    assert report.ok is True
    assert report.dirty is True
    assert report.dirty_files == ["dirty_note.txt"]
    assert [cf.path for cf in report.reviewable_files] == ["service.py"]
    assert "TENANT = 2" in report.diff_text
    assert "OTHER = 2" not in report.diff_text


def test_git_diff_ignores_color_and_external_diff(tmp_path: Path) -> None:
    home, repo = _setup_project_repo(tmp_path)
    _git(repo, "config", "color.diff", "always")
    _git(repo, "config", "diff.external", "printf EXT_DIFF_INVOKED")
    (repo / "src" / "app.py").write_text(
        "def greet() -> str:\n    return 'clean diff'\n", encoding="utf-8"
    )
    _commit_all(repo, "change under hostile git diff config")

    report = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)

    assert report.ok is True
    assert "EXT_DIFF_INVOKED" not in report.diff_text
    assert "\x1b[" not in report.diff_text
    assert "\x1b[" not in report.diff_stat
    assert "clean diff" in report.diff_text
    assert "@@ " in report.diff_text


def test_markdown_escaping_prevents_structure_injection(tmp_path: Path) -> None:
    bundle = render_handoff_bundle(
        mode="project",
        branch="feat/`inject`\n## Fake",
        base_ref="main`ref",
        base_sha="a" * 40,
        head_sha="b" * 40,
        merge_base="a" * 40,
        dirty=False,
        dirty_files=[],
        checks=[
            CheckResult(
                "check|`name`",
                "WARN",
                "bad\\|pipe | col\n| FAKE | ROW |\tC:\\Users\\dev\\repo",
            )
        ],
        skip_checks=False,
        reviewable_files=[
            ChangedFile(status="M", path="src/evil\n## Heading ``code``.py"),
            ChangedFile(status="R100", path=" spaced ", old_path="`lead`"),
        ],
        exempt_files=[],
        diff_stat="1 file changed",
        diff_text="diff --git a/x b/x\n",
        zero_change_exit=False,
    )

    # No injected headings or raw table-breaking newlines
    assert "\n## Fake" not in bundle
    assert "\n## Heading" not in bundle
    assert "\n| FAKE | ROW |" not in bundle

    # CommonMark §6.1 inline code spans with dynamic backtick runs & space padding
    assert "- **Branch:** ``feat/`inject`\\n## Fake``" in bundle
    assert "- **Base:** ``main`ref`` at `" + ("a" * 40) + "`" in bundle
    assert "- `M` ```src/evil\\n## Heading ``code``.py```" in bundle
    assert "- `R100` `` `lead` `` -> `  spaced  `" in bundle

    # Table cell escaping: \| -> \\\|, | -> \|, normal Windows path preserved
    table_lines = [line for line in bundle.splitlines() if line.startswith("| WARN |")]
    assert len(table_lines) == 1
    assert r"bad\\\|pipe \| col\n\| FAKE \| ROW \|\tC:\Users\dev\repo" in table_lines[0]
    assert r"`` check\|`name` ``" in table_lines[0]

    # End-to-end POSIX filename with newline and backticks
    if os.name != "nt":
        home, repo = _setup_project_repo(tmp_path)
        weird_name = "evil\n`name`.py"
        (repo / "src" / weird_name).write_text("X = 1\n", encoding="utf-8")
        _commit_all(repo, "add newline backtick filename")
        report = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
        assert report.ok is True
        assert "- `A` ``src/evil\\n`name`.py``" in report.bundle_markdown

    # Exact backslash-before-pipe escaping semantics + strictly linear performance on 50k backslashes
    assert _escape_md_cell(r"a|b") == r"a\|b"
    assert _escape_md_cell(r"a\|b") == r"a\\\|b"
    assert _escape_md_cell(r"a\\|b") == r"a\\\\\|b"
    assert _escape_md_cell(r"||") == r"\|\|"

    long_backslashes = "\\" * 50_000
    t_esc = time.monotonic()
    assert _escape_md_cell(long_backslashes) == long_backslashes
    assert _escape_md_cell(long_backslashes + "a|b") == long_backslashes + r"a\|b"
    assert time.monotonic() - t_esc < 0.5


def test_project_mode_doc_readers_enforced_when_parity_disabled(tmp_path: Path) -> None:
    home, repo = _setup_project_repo(tmp_path, require_tests_doc_parity=False)
    (repo / "tests" / "test_bad.py").write_text(
        'from pathlib import Path\n\n'
        'def test_reads_doc():\n'
        '    text = Path("README.md").read_text(encoding="utf-8")\n'
        '    assert text\n',
        encoding="utf-8",
    )
    _commit_all(repo, "add doc-reading test with parity disabled")

    # 1. Default tests.check_doc_readers = true MUST fail even when parity is false
    rep_fail = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert rep_fail.ok is False
    by_name_fail = {c.name: c for c in rep_fail.checks}
    assert by_name_fail["tests_parity"].status == "FAIL"
    assert "doc_readers=1" in by_name_fail["tests_parity"].detail

    # 2. Explicitly disabling tests.check_doc_readers = false passes
    cfg_path = repo / CONFIG_FILENAME
    cfg_text = cfg_path.read_text(encoding="utf-8").replace(
        "check_doc_readers = true", "check_doc_readers = false"
    )
    assert "check_doc_readers = false" in cfg_text
    cfg_path.write_text(cfg_text, encoding="utf-8")
    _commit_all(repo, "disable doc-reader check")

    rep_pass = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert rep_pass.ok is True
    by_name_pass = {c.name: c for c in rep_pass.checks}
    assert by_name_pass["tests_parity"].status == "PASS"
    assert "tests.check_doc_readers = false" in by_name_pass["tests_parity"].detail


def test_cli_empty_out_path_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home, repo = _setup_project_repo(tmp_path)
    (repo / "src" / "app.py").write_text("def greet() -> str:\n    return 'empty out'\n", encoding="utf-8")
    _commit_all(repo, "change for empty out test")

    rc_empty = main(["sweep-prep", str(repo), "--home", str(home), "--out", ""])
    assert rc_empty == 1
    err_out = capsys.readouterr().err
    assert "non-empty" in err_out

    rc_spaces_json = main(
        ["sweep-prep", str(repo), "--home", str(home), "--out", "   ", "--json"]
    )
    assert rc_spaces_json == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert "non-empty" in payload["error"]

    with pytest.raises(SweepPrepError, match="non-empty"):
        prepare_sweep(repo, out_path="", home_dir=home, disk_usage_fn=_AMPLE_DISK)


def test_sweep_prep_folded_check_bar_protected_and_figures(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Modifying protected docs/intent.md fails protected_files; --allow-protected downgrades to WARN
    home, repo = _setup_project_repo(tmp_path)
    (repo / "docs" / "intent.md").write_text("# Owner Intent\nUpdated rule.\n", encoding="utf-8")
    _commit_all(repo, "edit protected intent doc")

    rep_fail = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert rep_fail.ok is False
    by_name = {c.name: c for c in rep_fail.checks}
    assert by_name["protected_files"].status == "FAIL"
    assert main(["sweep-prep", str(repo), "--home", str(home)]) == 1
    capsys.readouterr()

    rep_allowed = prepare_sweep(
        repo, allow_protected=True, home_dir=home, disk_usage_fn=_AMPLE_DISK
    )
    assert rep_allowed.ok is True
    by_name_allowed = {c.name: c for c in rep_allowed.checks}
    assert by_name_allowed["protected_files"].status == "WARN"
    assert main(["sweep-prep", str(repo), "--home", str(home), "--allow-protected"]) == 0
    capsys.readouterr()

    # 2. Concrete test figure leaked in docs/tests.md fails no_test_figures_in_docs
    home2, repo2 = _setup_project_repo(tmp_path / "figures_case")
    (repo2 / "docs" / "tests.md").write_text(
        "# Tests\n\n## Core\n\n### tests/test_app.py\n\n"
        "- test_greet: Verifies total is $42.50 on 2026-01-15.\n",
        encoding="utf-8",
    )
    _commit_all(repo2, "leak concrete figures into tests doc")

    rep_fig = prepare_sweep(repo2, home_dir=home2, disk_usage_fn=_AMPLE_DISK)
    assert rep_fig.ok is False
    fig_by_name = {c.name: c for c in rep_fig.checks}
    assert fig_by_name["no_test_figures_in_docs"].status == "FAIL"

    # 3. Global Mode skips protected_files and no_test_figures_in_docs gracefully
    g_repo = tmp_path / "global_bar"
    g_repo.mkdir()
    (g_repo / "app.py").write_text("X = 1\n", encoding="utf-8")
    _init_git(g_repo)
    _git(g_repo, "checkout", "-b", "feat/global-bar")
    (g_repo / "app.py").write_text("X = 2\n", encoding="utf-8")
    _commit_all(g_repo, "update app")

    g_rep = prepare_sweep(g_repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert g_rep.ok is True
    g_by_name = {c.name: c for c in g_rep.checks}
    assert g_by_name["protected_files"].status == "PASS"
    assert "global mode" in g_by_name["protected_files"].detail
    assert g_by_name["no_test_figures_in_docs"].status == "PASS"
    assert "global mode" in g_by_name["no_test_figures_in_docs"].detail


def test_sweep_prep_prev_sha_incremental_diff_and_invalid_ref(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home, repo = _setup_project_repo(tmp_path)
    (repo / "src" / "app.py").write_text(
        "def greet() -> str:\n    return 'round one'\n", encoding="utf-8"
    )
    commit1 = _commit_all(repo, "round 1")

    (repo / "src" / "app.py").write_text(
        "def greet() -> str:\n    return 'round two fix'\n", encoding="utf-8"
    )
    (repo / "docs" / "findings.md").write_text("# Findings\n- round 2 exempt\n", encoding="utf-8")
    _commit_all(repo, "round 2 fix with exempt note")

    report = prepare_sweep(repo, prev_sha=commit1, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert report.ok is True
    assert report.prev_sha == commit1
    assert "src/app.py" in report.incremental_diff_stat
    assert "docs/findings.md" not in report.incremental_diff_stat
    assert "round two fix" in report.incremental_diff_text
    assert "round 2 exempt" not in report.incremental_diff_text
    assert report.incremental_diff_bytes == len(report.incremental_diff_text.encode("utf-8"))
    assert report.incremental_diff_bytes > 0
    assert "## Incremental Fix Diff" in report.bundle_markdown
    assert f"`{commit1}`..`{report.head_sha}`" in report.bundle_markdown

    # CLI --prev-sha --json and human table
    rc_json = main(["sweep-prep", str(repo), "--home", str(home), "--prev-sha", commit1, "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["prev_sha"] == commit1
    assert payload["incremental_diff_bytes"] == report.incremental_diff_bytes
    assert "src/app.py" in payload["incremental_diff_stat"]

    rc_tbl = main(["sweep-prep", str(repo), "--home", str(home), "--prev-sha", commit1])
    assert rc_tbl == 0
    tbl_out = capsys.readouterr().out
    assert "prev_sha" in tbl_out
    assert commit1[:12] in tbl_out

    # Invalid/unresolvable --prev-sha rejected
    for bad_prev in ("--evil", "does-not-exist-ref", "bad ref", "bad\nref", ""):
        with pytest.raises(SweepPrepError):
            prepare_sweep(repo, prev_sha=bad_prev, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert main(["sweep-prep", str(repo), "--home", str(home), "--prev-sha=--evil"]) == 1
    capsys.readouterr()

    # Cross-boundary rename in prev_sha..HEAD remains visible even when the old exempt path
    # was classified as exempt-deleted in base..HEAD (inc_pathspecs uses inc_exempt_git_paths only).
    home_cb, repo_cb = _setup_project_repo(tmp_path / "prev_sha_cross_boundary")
    _git(repo_cb, "checkout", "main")
    (repo_cb / "docs" / "nits").mkdir(parents=True, exist_ok=True)
    (repo_cb / "docs" / "nits" / "staged.md").write_text(
        "".join(f"original exempt line {i}\n" for i in range(25)),
        encoding="utf-8",
    )
    _commit_all(repo_cb, "seed exempt file on main")
    _git(repo_cb, "checkout", "-b", "feat/cross-boundary-prev")

    # Commit 1 (prev_sha): completely rewrite exempt file so base..HEAD sees D + A (0% similarity)
    promoted_body = "".join(f"PROMOTED_CODE_LINE_{i} = {i}\n" for i in range(25))
    (repo_cb / "docs" / "nits" / "staged.md").write_text(promoted_body, encoding="utf-8")
    prev_cb = _commit_all(repo_cb, "rewrite exempt file before move")

    # Commit 2 (HEAD): rename exempt file into reviewable src/ (100% similarity in prev_cb..HEAD)
    _git(repo_cb, "mv", "docs/nits/staged.md", "src/promoted.py")
    _commit_all(repo_cb, "move staged file into src")

    rep_cb = prepare_sweep(repo_cb, prev_sha=prev_cb, home_dir=home_cb, disk_usage_fn=_AMPLE_DISK)
    assert rep_cb.ok is True
    assert any(cf.path == "docs/nits/staged.md" for cf in rep_cb.exempt_files)
    assert any(cf.path == "src/promoted.py" for cf in rep_cb.reviewable_files)
    assert "rename from docs/nits/staged.md" in rep_cb.incremental_diff_text
    assert "rename to src/promoted.py" in rep_cb.incremental_diff_text


def test_sweep_prep_detect_security_surfaces_paths_hunks_and_clean(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Clean non-security diff returns security_audit_required = False
    home, repo = _setup_project_repo(tmp_path)
    (repo / "src" / "app.py").write_text(
        "def greet() -> str:\n    return 'harmless message'\n", encoding="utf-8"
    )
    _commit_all(repo, "clean harmless change")

    clean_rep = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert clean_rep.ok is True
    assert clean_rep.security_audit_required is False
    assert clean_rep.security_triggers == []
    assert "**Security Audit Required:** no" in clean_rep.bundle_markdown

    # Direct unit test of path & hunk triggers (ignoring +++ headers and removed - lines)
    synthetic_diff = (
        "diff --git a/src/runner.py b/src/runner.py\n"
        "--- a/src/runner.py\n"
        "+++ b/src/runner.py\n"
        "@@ -1,3 +1,8 @@\n"
        "-os.system('old removed line')\n"
        "+import subprocess\n"
        "+os.open(p, os.O_NOFOLLOW)\n"
        "+urllib.request.urlopen(url)\n"
        "+digest = hashlib.sha256(b'x')\n"
        "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n"
        "+++ b/.github/workflows/ci.yml\n"
        "@@ -1,2 +1,4 @@\n"
        "+permissions:\n"
        "+  id-token: write\n"
    )
    triggers = detect_security_surfaces(
        [
            ".github/workflows/ci.yml",
            "scripts/release.sh",
            "src/auth_tokens.py",
            "pyproject.toml",
            "src/runner.py",
            "src/monkey.py",
        ],
        synthetic_diff,
    )
    assert all(isinstance(t, SecurityTrigger) for t in triggers)
    by_cat_path = {(t.category, t.path): t.reasons for t in triggers}
    assert ("ci_workflow", ".github/workflows/ci.yml") in by_cat_path
    assert ("build_release_script", "scripts/release.sh") in by_cat_path
    assert ("auth_crypto_secrets", "src/auth_tokens.py") in by_cat_path
    assert ("dependencies_packaging", "pyproject.toml") in by_cat_path
    assert ("shell_exec", "src/runner.py") in by_cat_path
    assert ("filesystem_symlink", "src/runner.py") in by_cat_path
    assert ("network_api", "src/runner.py") in by_cat_path
    assert ("crypto_deserialization", "src/runner.py") in by_cat_path
    assert ("ci_permissions_secrets", ".github/workflows/ci.yml") in by_cat_path
    # Removed line os.system must NOT be flagged, and monkey.py must NOT trigger auth/key
    assert not any("os.system" in r for r in by_cat_path[("shell_exec", "src/runner.py")])
    assert not any(t.path == "src/monkey.py" for t in triggers)

    # Hardened diff parser: in-hunk `++ /dev/null` and `++ b/decoy.py` (diff lines `+++ ...`)
    # plus control chars (\r, \x0c, \u2028) MUST NOT suppress or spoof hunk detection.
    spoof_diff = (
        "diff --git a/src/victim.py b/src/victim.py\n"
        "--- a/src/victim.py\n"
        "+++ b/src/victim.py\t\n"
        "@@ -1,2 +1,7 @@\n"
        "+++ /dev/null\n"
        "+subprocess.run(['id'])\n"
        "+++ b/decoy.py\n"
        "+os.system('pwn')\n"
        "+x = 'a'\r+++ /dev/null\ros.popen('cr')\n"
        "+y = 'b'\x0c+++ /dev/null\x0ceval('ff')\n"
        "+z = 'c'\u2028+++ /dev/null\u2028exec('ls')\n"
    )
    spoof_triggers = detect_security_surfaces(["src/victim.py"], spoof_diff)
    spoof_map = {(t.category, t.path): t.reasons for t in spoof_triggers}
    assert ("shell_exec", "src/victim.py") in spoof_map
    assert not any(t.path == "decoy.py" for t in spoof_triggers)
    victim_reasons = " ".join(spoof_map[("shell_exec", "src/victim.py")])
    for needle in ("subprocess", "os.system", "os.popen", "eval(", "exec("):
        assert needle in victim_reasons

    # .stewardkit.toml triggers workflow_policy_config; Acronym-PascalCase & OAuth2Client trigger auth_crypto_secrets
    policy_and_acronym = detect_security_surfaces(
        [
            ".stewardkit.toml",
            "src/JWTVerifier.py",
            "src/RBACGuard.py",
            "src/ACLPolicy.py",
            "src/OAuth2Client.py",
        ]
    )
    pa_map = {(t.category, t.path): t.reasons for t in policy_and_acronym}
    assert ("workflow_policy_config", ".stewardkit.toml") in pa_map
    assert ("auth_crypto_secrets", "src/JWTVerifier.py") in pa_map
    assert ("auth_crypto_secrets", "src/RBACGuard.py") in pa_map
    assert ("auth_crypto_secrets", "src/ACLPolicy.py") in pa_map
    assert ("auth_crypto_secrets", "src/OAuth2Client.py") in pa_map

    # End-to-end: diff.noprefix=true does not break hunk path attribution, and cross-boundary
    # rename from security-sensitive src/ into exempt docs/nits/ still triggers security audit.
    home_sec2, repo_sec2 = _setup_project_repo(tmp_path / "sec_hardening")
    _git(repo_sec2, "checkout", "main")
    (repo_sec2 / "src" / "auth_legacy.py").write_text(
        "def verify_jwt_legacy() -> bool:\n    return True\n", encoding="utf-8"
    )
    _commit_all(repo_sec2, "seed auth_legacy on main")
    _git(repo_sec2, "checkout", "-b", "feat/sec-hardening")
    _git(repo_sec2, "config", "diff.noprefix", "true")
    (repo_sec2 / "docs" / "nits").mkdir(parents=True, exist_ok=True)
    _git(repo_sec2, "mv", "src/auth_legacy.py", "docs/nits/old_auth.md")
    (repo_sec2 / "src" / "app.py").write_text(
        "import subprocess\n\ndef greet() -> str:\n    return 'hi'\n", encoding="utf-8"
    )
    _commit_all(repo_sec2, "rename auth file to exempt dir and add subprocess")

    sec_rep2 = prepare_sweep(repo_sec2, home_dir=home_sec2, disk_usage_fn=_AMPLE_DISK)
    assert sec_rep2.security_audit_required is True
    sec_pairs2 = {(t.category, t.path) for t in sec_rep2.security_triggers}
    assert ("shell_exec", "src/app.py") in sec_pairs2
    assert ("auth_crypto_secrets", "src/auth_legacy.py") in sec_pairs2

    # Modifying .stewardkit.toml alone sets security_audit_required = True
    home_cfg, repo_cfg = _setup_project_repo(tmp_path / "cfg_sec_trigger")
    cfg_file = repo_cfg / CONFIG_FILENAME
    cfg_file.write_text(
        cfg_file.read_text(encoding="utf-8") + "\n# policy touch\n",
        encoding="utf-8",
    )
    _commit_all(repo_cfg, "modify stewardkit policy config")
    cfg_rep = prepare_sweep(repo_cfg, home_dir=home_cfg, disk_usage_fn=_AMPLE_DISK)
    assert cfg_rep.security_audit_required is True
    assert any(
        t.category == "workflow_policy_config" and t.path == ".stewardkit.toml"
        for t in cfg_rep.security_triggers
    )

    # Defense-in-depth: _is_path_exempt NEVER exempts .stewardkit.toml or .stewardkit.local.toml,
    # even when a parent directory (e.g. monorepo `packages`) is listed in bar.exempt_review_files.
    assert _is_path_exempt(".stewardkit.toml", (".stewardkit.toml",)) is False
    assert _is_path_exempt(".STEWARDKIT.TOML", (".STEWARDKIT.TOML",)) is False
    assert _is_path_exempt(".stewardkit.local.toml", (".stewardkit.local.toml",)) is False
    assert _is_path_exempt("packages/sub/.stewardkit.toml", ("packages",)) is False
    assert _is_path_exempt("packages/sub/.stewardkit.local.toml", ("packages",)) is False
    assert _is_path_exempt("packages/sub/notes.md", ("packages",)) is True

    home_nested, repo_nested = _setup_project_repo(tmp_path / "nested_cfg_exempt")
    _git(repo_nested, "checkout", "main")
    nested_cfg = load_config(repo_nested, include_local=False, include_user=False)
    nested_cfg.bar = BarConfig(
        real_cases_only=nested_cfg.bar.real_cases_only,
        no_test_figures_in_docs=nested_cfg.bar.no_test_figures_in_docs,
        require_tests_doc_parity=nested_cfg.bar.require_tests_doc_parity,
        protected_files=nested_cfg.bar.protected_files,
        exempt_review_files=["docs/findings.md", "docs/nits", "packages"],
    )
    write_config(repo_nested, nested_cfg)
    _commit_all(repo_nested, "exempt packages directory on main")
    _git(repo_nested, "branch", "-f", "feat/demo", "main")
    _git(repo_nested, "checkout", "feat/demo")
    sub_pkg = repo_nested / "packages" / "sub"
    sub_pkg.mkdir(parents=True)
    (sub_pkg / "notes.md").write_text("# Exempt note\n", encoding="utf-8")
    (sub_pkg / CONFIG_FILENAME).write_text("[stewardkit]\nprofile = 'light'\n", encoding="utf-8")
    _commit_all(repo_nested, "add nested policy config under exempt parent dir")
    nested_rep = prepare_sweep(repo_nested, home_dir=home_nested, disk_usage_fn=_AMPLE_DISK)
    assert [cf.path for cf in nested_rep.exempt_files] == ["packages/sub/notes.md"]
    assert [cf.path for cf in nested_rep.reviewable_files] == ["packages/sub/.stewardkit.toml"]
    assert nested_rep.security_audit_required is True
    assert any(
        t.category == "workflow_policy_config" and t.path == "packages/sub/.stewardkit.toml"
        for t in nested_rep.security_triggers
    )

    # Committed git symlink mode (120000): new symlink with +++ header, mode-only 100644 -> 120000
    # without +++ header (both mid-diff and at EOF, including spaces), retargeted existing symlink
    # (`index <old>..<new> 120000`), and repo_subpath normalization; deleted symlinks and
    # 120000 -> 100644 conversions are ignored.
    symlink_diff = (
        "diff --git a/docs/link b/docs/link\n"
        "new file mode 120000\n"
        "index 0000000..1111111\n"
        "--- /dev/null\n"
        "+++ b/docs/link\n"
        "@@ -0,0 +1 @@\n"
        "+../secret.txt\n"
        "diff --git a/docs/mode_link b/docs/mode_link\n"
        "old mode 100644\n"
        "new mode 120000\n"
        "diff --git a/docs/retarget_link b/docs/retarget_link\n"
        "index 3b18e51..9daeafb 120000\n"
        "--- a/docs/retarget_link\n"
        "+++ b/docs/retarget_link\n"
        "@@ -1 +1 @@\n"
        "-../safe.txt\n"
        "+../secret.txt\n"
        "diff --git a/docs/sym_to_reg b/docs/sym_to_reg\n"
        "old mode 120000\n"
        "new mode 100644\n"
        "index 3b18e51..9daeafb\n"
        "--- a/docs/sym_to_reg\n"
        "+++ b/docs/sym_to_reg\n"
        "@@ -1 +1 @@\n"
        "-../safe.txt\n"
        "+plain regular text\n"
        "diff --git a/docs/deleted_link b/docs/deleted_link\n"
        "deleted file mode 120000\n"
        "index 1111111..0000000\n"
        "--- a/docs/deleted_link\n"
        "+++ /dev/null\n"
        "@@ -1 +0,0 @@\n"
        "-../old.txt\n"
        "diff --git a/docs/tail link b/docs/tail link\n"
        "old mode 100644\n"
        "new mode 120000\n"
    )
    sym_triggers = detect_security_surfaces(
        [
            "docs/link",
            "docs/mode_link",
            "docs/retarget_link",
            "docs/sym_to_reg",
            "docs/deleted_link",
            "docs/tail link",
        ],
        symlink_diff,
    )
    sym_map = {(t.category, t.path): t.reasons for t in sym_triggers}
    assert ("filesystem_symlink", "docs/link") in sym_map
    assert ("filesystem_symlink", "docs/mode_link") in sym_map
    assert ("filesystem_symlink", "docs/retarget_link") in sym_map
    assert ("filesystem_symlink", "docs/tail link") in sym_map
    assert ("filesystem_symlink", "docs/sym_to_reg") not in sym_map
    assert ("filesystem_symlink", "docs/deleted_link") not in sym_map
    assert "120000" in " ".join(sym_map[("filesystem_symlink", "docs/mode_link")])
    assert "120000" in " ".join(sym_map[("filesystem_symlink", "docs/retarget_link")])

    # Isolated synthetic retarget diff triggers security audit on exact path; isolated
    # 120000 -> 100644 symlink-to-regular conversion produces zero triggers.
    retarget_only_diff = (
        "diff --git a/docs/existing_link b/docs/existing_link\n"
        "index 3b18e51..9daeafb 120000\n"
        "--- a/docs/existing_link\n"
        "+++ b/docs/existing_link\n"
        "@@ -1 +1 @@\n"
        "-../old_target.txt\n"
        "+../new_target.txt\n"
    )
    retarget_only_triggers = detect_security_surfaces(["docs/existing_link"], retarget_only_diff)
    assert bool(retarget_only_triggers) is True
    assert {(t.category, t.path) for t in retarget_only_triggers} == {
        ("filesystem_symlink", "docs/existing_link")
    }

    sym_to_reg_only_diff = (
        "diff --git a/docs/regularized b/docs/regularized\n"
        "old mode 120000\n"
        "new mode 100644\n"
        "index 3b18e51..9daeafb\n"
        "--- a/docs/regularized\n"
        "+++ b/docs/regularized\n"
        "@@ -1 +1 @@\n"
        "-../old_target.txt\n"
        "+regular content\n"
    )
    assert detect_security_surfaces(["docs/regularized"], sym_to_reg_only_diff) == []

    sub_sym_diff = (
        "diff --git a/packages/a/docs/sub_link b/packages/a/docs/sub_link\n"
        "old mode 100644\n"
        "new mode 120000\n"
    )
    sub_sym_triggers = detect_security_surfaces(
        ["docs/sub_link"], sub_sym_diff, repo_subpath="packages/a"
    )
    assert {(t.category, t.path) for t in sub_sym_triggers} == {
        ("filesystem_symlink", "docs/sub_link")
    }

    if os.name != "nt":
        # End-to-end git repo: new symlink (new file mode 120000) and content-identical
        # 100644 -> 120000 mode-only transition (no +++ header).
        home_sym, repo_sym = _setup_project_repo(tmp_path / "git_symlink_sec")
        _git(repo_sym, "checkout", "main")
        (repo_sym / "docs" / "sym_mode").write_bytes(b"../target.txt")
        _commit_all(repo_sym, "seed regular file matching symlink target bytes")
        _git(repo_sym, "branch", "-f", "feat/demo", "main")
        _git(repo_sym, "checkout", "feat/demo")

        (repo_sym / "docs" / "sym_new").symlink_to("../target.txt")
        (repo_sym / "docs" / "sym_mode").unlink()
        (repo_sym / "docs" / "sym_mode").symlink_to("../target.txt")
        _commit_all(repo_sym, "add new symlink and convert regular file to symlink")

        sym_rep = prepare_sweep(repo_sym, home_dir=home_sym, disk_usage_fn=_AMPLE_DISK)
        assert sym_rep.security_audit_required is True
        assert "new file mode 120000" in sym_rep.diff_text
        sym_pairs = {(t.category, t.path) for t in sym_rep.security_triggers}
        assert ("filesystem_symlink", "docs/sym_new") in sym_pairs
        assert ("filesystem_symlink", "docs/sym_mode") in sym_pairs

        # End-to-end git repo: retargeting an already-committed symlink (`index <old>..<new> 120000`)
        # sets security_audit_required = True with filesystem_symlink, while converting an existing
        # symlink to a regular file does not falsely trigger.
        home_rt, repo_rt = _setup_project_repo(tmp_path / "git_symlink_retarget")
        _git(repo_rt, "checkout", "main")
        (repo_rt / "docs" / "sym_retarget").symlink_to("../safe.txt")
        (repo_rt / "docs" / "sym_to_reg").symlink_to("../safe.txt")
        _commit_all(repo_rt, "seed committed symlinks on main")
        _git(repo_rt, "branch", "-f", "feat/demo", "main")
        _git(repo_rt, "checkout", "feat/demo")

        (repo_rt / "docs" / "sym_retarget").unlink()
        (repo_rt / "docs" / "sym_retarget").symlink_to("../outside_target.txt")
        (repo_rt / "docs" / "sym_to_reg").unlink()
        (repo_rt / "docs" / "sym_to_reg").write_text("plain regular file\n", encoding="utf-8")
        _commit_all(repo_rt, "retarget existing symlink and convert other symlink to regular file")

        rt_rep = prepare_sweep(repo_rt, home_dir=home_rt, disk_usage_fn=_AMPLE_DISK)
        assert rt_rep.security_audit_required is True
        assert "new file mode 120000" not in rt_rep.diff_text
        assert " 120000\n" in rt_rep.diff_text
        assert "deleted file mode 120000\n" in rt_rep.diff_text
        assert "new file mode 100644\n" in rt_rep.diff_text
        rt_pairs = {(t.category, t.path) for t in rt_rep.security_triggers}
        assert rt_pairs == {("filesystem_symlink", "docs/sym_retarget")}

    # 2. End-to-end prepare_sweep + CLI with security-sensitive commit
    (repo / "src" / "auth_helper.py").write_text(
        "import subprocess\n\ndef verify_token() -> None:\n    subprocess.run(['true'])\n",
        encoding="utf-8",
    )
    _commit_all(repo, "add auth helper using subprocess")

    sec_rep = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert sec_rep.security_audit_required is True
    sec_cats = {t.category for t in sec_rep.security_triggers}
    assert {"auth_crypto_secrets", "shell_exec"}.issubset(sec_cats)
    assert "## Security Audit Trigger" in sec_rep.bundle_markdown
    assert "**Security Audit Required:** yes" in sec_rep.bundle_markdown

    rc_json = main(["sweep-prep", str(repo), "--home", str(home), "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["security_audit_required"] is True
    assert len(payload["security_triggers"]) >= 2

    rc_tbl = main(["sweep-prep", str(repo), "--home", str(home)])
    assert rc_tbl == 0
    out_tbl = capsys.readouterr().out
    assert "WARN" in out_tbl
    assert "audit required" in out_tbl


def test_sweep_prep_interaction_refs_auto_symbols_grep_and_caps(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home, repo = _setup_project_repo(tmp_path)
    (repo / "src" / "ledger.py").write_text(
        "def compute_ledger_balance(amount: int) -> int:\n"
        "    return amount + 1\n\n"
        "def test_helper_ignored() -> int:\n"
        "    return 0\n",
        encoding="utf-8",
    )
    (repo / "src" / "caller.py").write_text(
        "from src.ledger import compute_ledger_balance\n"
        "FLAG = '-e'\n"
        "VAL = compute_ledger_balance(10)\n",
        encoding="utf-8",
    )
    # File with >30 occurrences to test per-query 25-line truncation cap
    many_lines = "\n".join(f"CAP_MARKER_TOKEN_{i} = 'CAP_MARKER_TOKEN'" for i in range(35)) + "\n"
    (repo / "src" / "many.py").write_text(many_lines, encoding="utf-8")
    _commit_all(repo, "add ledger, caller, and many occurrences")

    # 1. Auto-symbol extraction + explicit option-like --grep "-e" + truncation cap
    rep = prepare_sweep(
        repo,
        grep_patterns=["-e", "CAP_MARKER_TOKEN", "NON_EXISTENT_NEEDLE"],
        auto_refs=True,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
    )
    assert rep.ok is True
    by_query = {r.query: r for r in rep.interaction_refs}
    assert all(isinstance(r, InteractionRef) for r in rep.interaction_refs)
    assert "compute_ledger_balance" in by_query
    assert by_query["compute_ledger_balance"].source == "auto-symbol"
    assert any("src/caller.py:" in line for line in by_query["compute_ledger_balance"].matches)
    # test_* functions are not auto-extracted
    assert "test_helper_ignored" not in by_query

    # Option-like pattern "-e" safely matched via fixed-string -F -e
    assert "-e" in by_query
    assert by_query["-e"].source == "grep"
    assert any("src/caller.py:" in line for line in by_query["-e"].matches)

    # Cap at 25 lines marks truncated=True
    assert "CAP_MARKER_TOKEN" in by_query
    assert len(by_query["CAP_MARKER_TOKEN"].matches) == 25
    assert by_query["CAP_MARKER_TOKEN"].truncated is True

    # Explicit grep with 0 matches still recorded
    assert "NON_EXISTENT_NEEDLE" in by_query
    assert by_query["NON_EXISTENT_NEEDLE"].matches == ()

    assert "## Interaction Surface & Repo-Wide References" in rep.bundle_markdown
    assert "### `compute_ledger_balance` (auto-symbol)" in rep.bundle_markdown
    assert "### `CAP_MARKER_TOKEN` (grep) _(truncated)_" in rep.bundle_markdown

    # 2. --no-auto-refs disables auto-symbol lookup while honoring explicit --grep
    rc_no_auto = main(
        [
            "sweep-prep",
            str(repo),
            "--home",
            str(home),
            "--no-auto-refs",
            "--grep=-e",
            "--json",
        ]
    )
    assert rc_no_auto == 0
    payload = json.loads(capsys.readouterr().out)
    assert [r["query"] for r in payload["interaction_refs"]] == ["-e"]
    assert payload["interaction_refs"][0]["timed_out"] is False

    # 3. Empty, NUL, and newline (\n, \r) --grep patterns rejected
    for bad_pat in ("", "   ", "bad\x00pat", "bad\npat", "bad\rpat"):
        with pytest.raises(SweepPrepError, match="--grep"):
            prepare_sweep(repo, grep_patterns=[bad_pat], home_dir=home, disk_usage_fn=_AMPLE_DISK)

    # 4. Long matching lines are capped at 512 chars + '...'
    long_line = "LONG_CAP_NEEDLE = '" + ("z" * 900) + "'\n"
    (repo / "src" / "longline.py").write_text(long_line, encoding="utf-8")
    _commit_all(repo, "add long line for grep cap test")
    rep_long = prepare_sweep(
        repo,
        grep_patterns=["LONG_CAP_NEEDLE"],
        auto_refs=False,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
    )
    long_ref = rep_long.interaction_refs[0]
    assert len(long_ref.matches) == 1
    assert long_ref.matches[0].endswith("...")
    assert len(long_ref.matches[0]) == 515

    # 5. Byte-cap exhaustion short-circuits remaining --grep and auto-symbol queries without
    #    spawning extra git grep subprocesses and renders the cap notice (NOT "_No matches._").
    real_popen = subprocess.Popen
    grep_spawns = 0

    def _counting_popen(cmd: object, *args: object, **kwargs: object) -> subprocess.Popen[bytes]:
        nonlocal grep_spawns
        if isinstance(cmd, list) and "grep" in cmd:
            grep_spawns += 1
        return real_popen(cmd, *args, **kwargs)  # type: ignore[arg-type]

    with monkeypatch.context() as mp:
        mp.setattr(sweep_prep_mod, "_MAX_INTERACTION_REF_BYTES", 80)
        mp.setattr(sweep_prep_mod.subprocess, "Popen", _counting_popen)
        rep_capped = prepare_sweep(
            repo,
            grep_patterns=["CAP_MARKER_TOKEN", "-e", "LONG_CAP_NEEDLE"],
            auto_refs=True,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )

    assert grep_spawns == 1
    capped_by_q = {r.query: r for r in rep_capped.interaction_refs}
    assert capped_by_q["CAP_MARKER_TOKEN"].truncated is True
    assert capped_by_q["-e"].matches == ()
    assert capped_by_q["-e"].truncated is True
    assert capped_by_q["LONG_CAP_NEEDLE"].matches == ()
    assert capped_by_q["LONG_CAP_NEEDLE"].truncated is True
    assert "compute_ledger_balance" not in capped_by_q
    assert "_Matches omitted due to 32 KiB reference cap._" in rep_capped.bundle_markdown
    assert "_No matches._" not in rep_capped.bundle_markdown

    # 5b. Grep query timeout sets timed_out=True cleanly (lock + Event + timer.join) and renders
    #     timeout notice instead of the 32 KiB reference cap message.
    def _sleeping_grep_popen(
        cmd: object, *args: object, **kwargs: object
    ) -> subprocess.Popen[bytes]:
        if isinstance(cmd, list) and "grep" in cmd:
            return real_popen(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                shell=False,
            )
        return real_popen(cmd, *args, **kwargs)  # type: ignore[arg-type]

    with monkeypatch.context() as mp:
        mp.setattr(sweep_prep_mod, "_GREP_QUERY_TIMEOUT_SEC", 0.15)
        mp.setattr(sweep_prep_mod.subprocess, "Popen", _sleeping_grep_popen)
        rep_timed = prepare_sweep(
            repo,
            grep_patterns=["SLOW_GREP_NEEDLE"],
            auto_refs=False,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )

    assert len(rep_timed.interaction_refs) == 1
    timed_ref = rep_timed.interaction_refs[0]
    assert timed_ref.query == "SLOW_GREP_NEEDLE"
    assert timed_ref.matches == ()
    assert timed_ref.timed_out is True
    assert timed_ref.truncated is True
    assert "### `SLOW_GREP_NEEDLE` (grep) _(timed out)_" in rep_timed.bundle_markdown
    assert "_Matches omitted due to grep query timeout._" in rep_timed.bundle_markdown
    assert "_Matches omitted due to 32 KiB reference cap._" not in rep_timed.bundle_markdown

    # 6. _extract_changed_symbols uses strict \n split + in_hunk tracking
    tricky_diff = (
        "diff --git a/src/a.py b/src/a.py\n"
        "--- a/src/a.py\n"
        "+++ b/src/a.py\n"
        "@@ -1,1 +1,3 @@\n"
        "+def real_symbol_name():\n"
        "+    x = 'a'\r+def spoofed_after_cr():\n"
        "+    y = 'b'\u2028+def spoofed_after_ls():\n"
    )
    assert _extract_changed_symbols(tricky_diff) == ["real_symbol_name"]


def test_sweep_prep_embedded_specialist_routing_and_no_skills(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home, repo = _setup_project_repo(tmp_path)
    sdir = home / ".claude" / "skills"
    for rel, name, desc in (
        ("backend-architect", "agency-backend-architect", "Backend software architecture engineering"),
        ("code-reviewer", "agency-code-reviewer", "Code reviewer review correctness"),
        ("appsec-engineer", "agency-appsec-engineer", "Application security audit appsec"),
        ("git-workflow-master", "agency-git-workflow-master", "Git workflow branching commits"),
        ("reality-checker", "agency-reality-checker", "Reality checker evidence verification qa"),
    ):
        d = sdir / rel
        d.mkdir(parents=True, exist_ok=True)
        (d / "SKILL.md").write_text(
            f"---\nname: {name}\ndescription: {desc}\n---\n# {name}\n",
            encoding="utf-8",
        )

    (repo / "src" / "auth_service.py").write_text("TOKEN = 'v2'\n", encoding="utf-8")
    _commit_all(repo, "add auth service")

    rep = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert rep.ok is True
    assert rep.specialist_routing is not None
    assert rep.specialist_routing.base_ref == "main"
    doms = {d.domain: d for d in rep.specialist_routing.domains}
    assert {"backend", "code-review", "security-audit", "git-workflow", "triage"}.issubset(
        doms.keys()
    )
    assert doms["backend"].matched is True
    assert doms["security-audit"].matched is True
    assert doms["git-workflow"].matched is True
    assert doms["triage"].matched is True
    assert "## Recommended Specialist Bindings" in rep.bundle_markdown
    assert "`agency-appsec-engineer`" in rep.bundle_markdown

    # CLI JSON & --no-skills
    rc_json = main(["sweep-prep", str(repo), "--home", str(home), "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["specialist_routing"] is not None
    assert payload["specialist_routing"]["unmatched_domains"] == []

    rep_no_skills = prepare_sweep(
        repo, include_skills=False, home_dir=home, disk_usage_fn=_AMPLE_DISK
    )
    assert rep_no_skills.specialist_routing is None
    assert "## Recommended Specialist Bindings" not in rep_no_skills.bundle_markdown

    rc_no_skills = main(["sweep-prep", str(repo), "--home", str(home), "--no-skills", "--json"])
    assert rc_no_skills == 0
    payload_no_skills = json.loads(capsys.readouterr().out)
    assert payload_no_skills["specialist_routing"] is None


def test_sweep_prep_opt_in_run_tests_pass_fail_timeout_and_guards(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home, repo = _setup_project_repo(tmp_path)
    sentinel = tmp_path / "should_not_run.txt"

    # Configure [stewardkit.tests].command to write a sentinel file
    cfg = load_config(repo, include_local=False, include_user=False)
    cfg.tests = TestsConfig(
        roots=cfg.tests.roots,
        check_doc_readers=cfg.tests.check_doc_readers,
        ignore_globs=cfg.tests.ignore_globs,
        command=(
            sys.executable,
            "-c",
            f"from pathlib import Path; Path({str(sentinel)!r}).write_text('ran'); print('OK_TESTS')",
        ),
    )
    write_config(repo, cfg)
    (repo / "src" / "app.py").write_text("def greet() -> str:\n    return 'tested'\n", encoding="utf-8")
    _commit_all(repo, "configure test command")

    # 1. Default run_tests=False NEVER executes the configured test command
    rep_no_run = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert rep_no_run.ok is True
    assert rep_no_run.test_result is None
    assert not sentinel.exists()
    assert "## Verification & Test Run" not in rep_no_run.bundle_markdown

    # 2. Opt-in run_tests=True executes configured [stewardkit.tests].command and captures PASS
    rep_pass = prepare_sweep(repo, run_tests=True, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert sentinel.is_file()
    assert rep_pass.ok is True
    assert isinstance(rep_pass.test_result, TestRunResult)
    assert rep_pass.test_result.passed is True
    assert rep_pass.test_result.exit_code == 0
    assert rep_pass.test_result.timed_out is False
    assert "OK_TESTS" in rep_pass.test_result.output_excerpt
    by_name = {c.name: c for c in rep_pass.checks}
    assert by_name["test_suite"].status == "PASS"
    assert "## Verification & Test Run" in rep_pass.bundle_markdown

    # 3. Failing --test-cmd marks test_suite FAIL and report.ok = False (CLI exits 1)
    fail_cmd = f'"{sys.executable}" -c "import sys; print(\'BOOM_FAIL\'); sys.exit(2)"'
    rep_fail = prepare_sweep(
        repo, run_tests=True, test_cmd=fail_cmd, home_dir=home, disk_usage_fn=_AMPLE_DISK
    )
    assert rep_fail.ok is False
    assert rep_fail.test_result is not None
    assert rep_fail.test_result.passed is False
    assert rep_fail.test_result.exit_code == 2
    assert "BOOM_FAIL" in rep_fail.test_result.output_excerpt
    assert {c.name: c.status for c in rep_fail.checks}["test_suite"] == "FAIL"

    rc_fail_json = main(
        [
            "sweep-prep",
            str(repo),
            "--home",
            str(home),
            "--run-tests",
            "--test-cmd",
            fail_cmd,
            "--json",
        ]
    )
    assert rc_fail_json == 1
    fail_payload = json.loads(capsys.readouterr().out)
    assert fail_payload["ok"] is False
    assert fail_payload["test_result"]["exit_code"] == 2
    assert fail_payload["test_result"]["passed"] is False

    # 4. Timeout handling
    slow_cmd = f'"{sys.executable}" -c "import time; time.sleep(5)"'
    rep_timeout = prepare_sweep(
        repo,
        run_tests=True,
        test_cmd=slow_cmd,
        test_timeout=1,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
    )
    assert rep_timeout.ok is False
    assert rep_timeout.test_result is not None
    assert rep_timeout.test_result.timed_out is True
    assert rep_timeout.test_result.passed is False
    assert rep_timeout.test_result.exit_code is None
    assert "TIMED OUT" in rep_timeout.bundle_markdown

    # 5. Large output (>16 KiB) truncated to tail, including multibyte UTF-8 without leading U+FFFD
    loud_cmd = f'"{sys.executable}" -c "print(\'A\' * 20000 + \'TAIL_MARKER\')"'
    rep_loud = prepare_sweep(
        repo, run_tests=True, test_cmd=loud_cmd, home_dir=home, disk_usage_fn=_AMPLE_DISK
    )
    assert rep_loud.test_result is not None
    assert rep_loud.test_result.truncated is True
    assert "TAIL_MARKER" in rep_loud.test_result.output_excerpt
    assert len(rep_loud.test_result.output_excerpt.encode("utf-8")) <= 16_384

    mb_cmd = (
        f'"{sys.executable}" -c '
        '"import sys; sys.stdout.buffer.write((bytes([240, 159, 154, 128]) * 5000) + b\'UTF8_TAIL\')"'
    )
    rep_mb = prepare_sweep(
        repo, run_tests=True, test_cmd=mb_cmd, home_dir=home, disk_usage_fn=_AMPLE_DISK
    )
    assert rep_mb.test_result is not None
    assert rep_mb.test_result.truncated is True
    assert not rep_mb.test_result.output_excerpt.startswith("\ufffd")
    assert "UTF8_TAIL" in rep_mb.test_result.output_excerpt
    assert len(rep_mb.test_result.output_excerpt.encode("utf-8")) <= 16_384

    # Direct unit test of _truncate_tail_utf8 advancing past 1..3 leading continuation bytes
    raw_mb = ("🚀" * 20).encode("utf-8")
    for cut in (13, 14, 15, 16):
        decoded, was_trunc = _truncate_tail_utf8(raw_mb, cut)
        assert was_trunc is True
        assert not decoded.startswith("\ufffd")
        assert len(decoded.encode("utf-8")) <= cut

    # Windows-style _split_test_cmd (posix=False) preserves backslashes and quoted spaces
    assert _split_test_cmd(r".venv\Scripts\pytest.exe -q", posix=False) == [
        r".venv\Scripts\pytest.exe",
        "-q",
    ]
    assert _split_test_cmd(
        r'"C:\Program Files\Python311\python.exe" -c "print(1)"',
        posix=False,
    ) == [
        r"C:\Program Files\Python311\python.exe",
        "-c",
        "print(1)",
    ]
    for bad_cmd in ("", "   ", 'pytest "unterminated', "pytest\x00-q"):
        with pytest.raises(SweepPrepError):
            _split_test_cmd(bad_cmd, posix=False)

    # Timeout cleans up spawned child/grandchild process group cleanly without hanging
    if os.name != "nt":
        pid_file = tmp_path / "grandchild.pid"
        grandchild_cmd = (
            f'"{sys.executable}" -c '
            f'"import subprocess, sys, time; from pathlib import Path; '
            f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
            f"Path({str(pid_file)!r}).write_text(str(p.pid), encoding='utf-8'); "
            f'time.sleep(30)"'
        )
        t_start = time.monotonic()
        rep_pg = prepare_sweep(
            repo,
            run_tests=True,
            test_cmd=grandchild_cmd,
            test_timeout=1,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
        elapsed_pg = time.monotonic() - t_start
        assert rep_pg.test_result is not None
        assert rep_pg.test_result.timed_out is True
        assert elapsed_pg < 5.0
        if pid_file.is_file():
            gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
            # Give OS a brief moment to reap the killed grandchild
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                try:
                    os.kill(gc_pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.05)
            with pytest.raises(ProcessLookupError):
                os.kill(gc_pid, 0)

    # 6. Guard checks: --test-cmd without --run-tests, invalid timeout, missing configured command
    with pytest.raises(SweepPrepError, match="--test-cmd requires --run-tests"):
        prepare_sweep(repo, run_tests=False, test_cmd="pytest", home_dir=home)
    assert main(["sweep-prep", str(repo), "--home", str(home), "--test-cmd", "pytest"]) == 1
    capsys.readouterr()

    with pytest.raises(SweepPrepError, match="positive integer"):
        prepare_sweep(repo, run_tests=True, test_timeout=0, home_dir=home)

    home_nocmd, repo_nocmd = _setup_project_repo(tmp_path / "no_cmd_repo")
    (repo_nocmd / "src" / "app.py").write_text("X = 1\n", encoding="utf-8")
    _commit_all(repo_nocmd, "change without configured test command")
    with pytest.raises(SweepPrepError, match="no test command configured"):
        prepare_sweep(repo_nocmd, run_tests=True, home_dir=home_nocmd, disk_usage_fn=_AMPLE_DISK)


def test_sweep_prep_baseline_chunks_excludes_exempt_and_routes_specialists(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "home"
    skills_root = home / ".gemini" / "config" / "skills"
    for slug, name, desc in (
        (
            "engineering-backend-architect",
            "agency-backend-architect",
            "Backend architecture python services and API design",
        ),
        (
            "engineering-code-reviewer",
            "agency-code-reviewer",
            "Code reviewer for review correctness and maintainability",
        ),
        (
            "security-appsec-engineer",
            "agency-application-security-engineer",
            "Application security audit appsec threat modeling",
        ),
        (
            "engineering-frontend-developer",
            "agency-frontend-developer",
            "Frontend UI TypeScript React web component engineering",
        ),
    ):
        sdir = skills_root / slug
        sdir.mkdir(parents=True, exist_ok=True)
        (sdir / "SKILL.md").write_text(
            f"---\nname: {name}\ndescription: {desc}\n---\n# {name}\n",
            encoding="utf-8",
        )

    repo = tmp_path / "repo"
    init_repo(
        repo,
        default_branch="main",
        require_tests_doc_parity=False,
        min_free_disk_gb=0.0,
    )
    cfg = load_config(repo)
    cfg.bar.exempt_review_files = [
        "docs/findings.md",
        "docs/nits",
    ]
    cfg.tests.ignore_globs = ["tests/fixtures/*", ".stewardkit.toml"]
    write_config(repo, cfg)

    # Multi-subsystem files with controlled byte sizes
    (repo / "README.md").write_text("# Demo Repo\n", encoding="utf-8")
    (repo / "src" / "core").mkdir(parents=True)
    (repo / "src" / "core" / "a.py").write_text("a = '" + "x" * 100 + "'\n", encoding="utf-8")
    (repo / "src" / "core" / "b.py").write_text("b = '" + "y" * 100 + "'\n", encoding="utf-8")
    (repo / "src" / "core" / "big.py").write_text("big = '" + "z" * 400 + "'\n", encoding="utf-8")
    (repo / "packages" / "web").mkdir(parents=True)
    (repo / "packages" / "web" / "index.ts").write_text(
        "export const ui = 'ok';\n", encoding="utf-8"
    )
    (repo / "apps" / "api").mkdir(parents=True)
    (repo / "apps" / "api" / "auth.py").write_text(
        "def verify_token(tok: str) -> bool:\n    return bool(tok)\n", encoding="utf-8"
    )
    (repo / "tests" / "fixtures").mkdir(parents=True)
    (repo / "tests" / "test_app.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (repo / "tests" / "fixtures" / "ignored_data.py").write_text("DATA = 1\n", encoding="utf-8")
    (repo / "docs" / "nits").mkdir(parents=True)
    (repo / "docs" / "findings.md").write_text("# Findings\n", encoding="utf-8")
    (repo / "docs" / "nits" / "style.md").write_text("# Nits\n", encoding="utf-8")

    # Committed symlink (mode 120000) pointing outside repo with large target file
    outside_big = tmp_path / "outside_huge.txt"
    outside_big.write_text("SECRET" * 500, encoding="utf-8")
    symlink_created = False
    try:
        (repo / "src" / "core" / "link_outside.txt").symlink_to(outside_big)
        symlink_created = True
    except (OSError, NotImplementedError):
        symlink_created = False

    # Stay on default branch 'main' — baseline mode must PASS branch_target!
    _init_git(repo, default_branch="main")

    out_bundle = tmp_path / "baseline_bundle.md"
    ok_cmd = f'"{sys.executable}" -c "print(\'BASELINE_TEST_OK\')"'
    report = prepare_baseline_sweep(
        repo,
        max_bytes=250,
        out_path=out_bundle,
        include_skills=True,
        run_tests=True,
        test_cmd=ok_cmd,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
    )

    assert isinstance(report, BaselineSweepReport)
    assert report.ok is True
    assert report.mode == "project"
    assert report.branch == "main"
    assert report.max_bytes == 250
    assert report.bundle_path == out_bundle.resolve()
    assert out_bundle.is_file()
    assert report.test_run is not None
    assert report.test_run.passed is True
    assert "BASELINE_TEST_OK" in report.test_run.output_excerpt

    # branch_target is PASS even on default_branch 'main'
    checks_by_name = {c.name: c.status for c in report.checks}
    assert checks_by_name["branch_target"] == "PASS"
    assert checks_by_name["test_suite"] == "PASS"

    # Excluded files: docs/findings.md, docs/nits/style.md, tests/fixtures/ignored_data.py
    assert report.excluded_files_count == 3
    all_chunk_files = [f for ch in report.chunks for f in ch.files]
    assert "docs/findings.md" not in all_chunk_files
    assert "docs/nits/style.md" not in all_chunk_files
    assert "tests/fixtures/ignored_data.py" not in all_chunk_files
    # .stewardkit.toml is NEVER exempt or ignored
    assert ".stewardkit.toml" in all_chunk_files

    # Subsystem grouping and greedy chunking
    subsystems = [ch.subsystem for ch in report.chunks]
    assert subsystems == sorted(subsystems)
    assert "(root)" in subsystems
    assert "apps/api" in subsystems
    assert "packages/web" in subsystems
    assert "src/core" in subsystems
    assert "tests" in subsystems

    # Oversized single file (src/core/big.py > 250 bytes) gets its own oversized chunk
    src_core_chunks = [ch for ch in report.chunks if ch.subsystem == "src/core"]
    oversized_src_core = [ch for ch in src_core_chunks if ch.oversized]
    assert len(oversized_src_core) == 1
    assert oversized_src_core[0].files == ("src/core/big.py",)
    assert oversized_src_core[0].total_bytes > 250
    non_oversized_src_core = [ch for ch in src_core_chunks if not ch.oversized]
    assert len(non_oversized_src_core) >= 1
    assert all(ch.total_bytes <= 250 for ch in non_oversized_src_core)

    # Non-oversized chunks strictly respect max_bytes
    for ch in report.chunks:
        assert isinstance(ch, BaselineChunk)
        if not ch.oversized:
            assert ch.total_bytes <= 250

    # Security triggers & specialist routing per chunk
    assert report.security_audit_required is True
    api_chunks = [ch for ch in report.chunks if ch.subsystem == "apps/api"]
    assert len(api_chunks) == 1
    assert api_chunks[0].security_audit_required is True
    assert any(t.category == "auth_crypto_secrets" for t in api_chunks[0].security_triggers)
    assert api_chunks[0].specialist_routing is not None
    api_domains = {d.domain: d for d in api_chunks[0].specialist_routing.domains}
    assert "security-audit" in api_domains
    assert api_domains["security-audit"].matched is True
    assert api_domains["security-audit"].matches[0].skill.name == "agency-application-security-engineer"

    # Committed symlink 120000 was NOT followed (size 0) and triggered filesystem_symlink
    if symlink_created:
        link_chunks = [ch for ch in report.chunks if "src/core/link_outside.txt" in ch.files]
        assert len(link_chunks) == 1
        assert link_chunks[0].oversized is False
        assert link_chunks[0].security_audit_required is True
        assert any(
            t.category == "filesystem_symlink" and t.path == "src/core/link_outside.txt"
            for t in link_chunks[0].security_triggers
        )

    # Bundle Markdown rendering checks
    bundle_text = out_bundle.read_text(encoding="utf-8")
    assert "# Baseline Whole-Repo Sweep Bundle" in bundle_text
    assert "Do not attempt to read .git/" in bundle_text
    assert "## Chunk Dispatch Plan" in bundle_text
    assert "## Verification & Test Run" in bundle_text
    assert "BASELINE_TEST_OK" in bundle_text
    assert "agency-application-security-engineer" in bundle_text

    # CLI --baseline --json and human table output
    rc_json = main(
        [
            "sweep-prep",
            str(repo),
            "--baseline",
            "--max-bytes",
            "250",
            "--home",
            str(home),
            "--json",
        ]
    )
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["baseline"] is True
    assert payload["excluded_files_count"] == 3
    assert payload["chunk_count"] == len(report.chunks)
    assert payload["security_audit_required"] is True

    rc_human = main(
        [
            "sweep-prep",
            str(repo),
            "--baseline",
            "--max-bytes",
            "250",
            "--home",
            str(home),
        ]
    )
    assert rc_human == 0
    human_out = capsys.readouterr().out
    assert "baseline" in human_out
    assert "chunk_1" in human_out

    # Invalid flag combinations and max_bytes validation
    assert main(["sweep-prep", str(repo), "--max-bytes", "500", "--home", str(home)]) == 1
    assert "--max-bytes requires --baseline" in capsys.readouterr().err

    assert main(["sweep-prep", str(repo), "--baseline", "--prev-sha", "HEAD", "--home", str(home)]) == 1
    assert "cannot combine --baseline with --prev-sha" in capsys.readouterr().err

    assert main(["sweep-prep", str(repo), "--baseline", "--grep", "verify_token", "--home", str(home)]) == 1
    assert "cannot combine --baseline with --grep" in capsys.readouterr().err

    assert main(["sweep-prep", str(repo), "--baseline", "--no-auto-refs", "--home", str(home)]) == 1
    assert "cannot combine --baseline with --no-auto-refs" in capsys.readouterr().err

    with pytest.raises(SweepPrepError, match="positive integer"):
        prepare_baseline_sweep(repo, max_bytes=0, home_dir=home)

    # --baseline --base <ref> forwards base_ref to protected_files & rejects option-like refs
    base_repo = tmp_path / "baseline_base_repo"
    init_repo(
        base_repo,
        default_branch="main",
        require_tests_doc_parity=False,
        min_free_disk_gb=0.0,
    )
    bcfg = load_config(base_repo)
    bcfg.bar.protected_files = ["config/policy.txt"]
    write_config(base_repo, bcfg)
    (base_repo / "config").mkdir()
    (base_repo / "config" / "policy.txt").write_text("v1\n", encoding="utf-8")
    _init_git(base_repo, default_branch="main")
    _git(base_repo, "checkout", "-b", "release/next")
    (base_repo / "config" / "policy.txt").write_text("v2\n", encoding="utf-8")
    _commit_all(base_repo, "update policy on release/next")
    _git(base_repo, "checkout", "-b", "feat/on-release")
    (base_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    _commit_all(base_repo, "add feature on release/next")

    rep_default_base = prepare_baseline_sweep(
        base_repo, home_dir=home, disk_usage_fn=_AMPLE_DISK
    )
    assert rep_default_base.ok is False
    assert {c.name: c.status for c in rep_default_base.checks}["protected_files"] == "FAIL"

    rep_release_base = prepare_baseline_sweep(
        base_repo, base_ref="release/next", home_dir=home, disk_usage_fn=_AMPLE_DISK
    )
    assert rep_release_base.ok is True
    assert {c.name: c.status for c in rep_release_base.checks}["protected_files"] == "PASS"

    rc_base_cli = main(
        [
            "sweep-prep",
            str(base_repo),
            "--baseline",
            "--base",
            "release/next",
            "--home",
            str(home),
            "--json",
        ]
    )
    assert rc_base_cli == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    with pytest.raises(SweepPrepError, match="base ref"):
        prepare_baseline_sweep(base_repo, base_ref="-evil", home_dir=home)
    assert main(["sweep-prep", str(base_repo), "--baseline", "--base=-evil", "--home", str(home)]) == 1
    capsys.readouterr()

    # _sanitize_inline_control_chars escapes NEL, LS/PS, C1 controls, and BiDi overrides
    sanitized = _sanitize_inline_control_chars("a\x85b\u2028c\u2029d\x9be\u202ef\u2066g\u061ch")
    assert sanitized == r"a\x85b\u2028c\u2029d\x9be\u202ef\u2066g\u061ch"

    # Excluded mode fails closed
    excl_home = tmp_path / "excl_home"
    excl_repo = tmp_path / "excl_repo"
    excl_repo.mkdir()
    (excl_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    _init_git(excl_repo)
    write_user_config(
        user_config_path(home=excl_home),
        exclude_paths=[str(excl_repo)],
    )
    with pytest.raises(SweepPrepError, match="excluded"):
        prepare_baseline_sweep(excl_repo, home_dir=excl_home)


def test_detect_performance_surfaces_paths_hunks_skips_and_spoof_resistance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Path triggers across all 4 categories
    path_hits = detect_performance_surfaces(
        [
            "db/schema.sql",
            "migrations/001_init.py",
            "src/user_repository.py",
            "src/cache_store.py",
            "src/lexer.py",
            "src/video_pipeline.py",
            "web/Chart.tsx",
            "shaders/water.wgsl",
            "shaders/glow.gdshader",
            "vite.config.ts",
            "webpack.config.js",
            "tsconfig.app.json",
            "src/plain_math.py",
        ]
    )
    by_cat_path = {(t.category, t.path): t for t in path_hits}
    assert ("database_query", "db/schema.sql") in by_cat_path
    assert ("database_query", "migrations/001_init.py") in by_cat_path
    assert ("database_query", "src/user_repository.py") in by_cat_path
    assert ("database_query", "src/cache_store.py") in by_cat_path
    assert ("parser_pipeline", "src/lexer.py") in by_cat_path
    assert ("parser_pipeline", "src/video_pipeline.py") in by_cat_path
    assert ("ui_shader_render", "web/Chart.tsx") in by_cat_path
    assert ("ui_shader_render", "shaders/water.wgsl") in by_cat_path
    assert ("ui_shader_render", "shaders/glow.gdshader") in by_cat_path
    assert ("build_bundle_config", "vite.config.ts") in by_cat_path
    assert ("build_bundle_config", "webpack.config.js") in by_cat_path
    assert ("build_bundle_config", "tsconfig.app.json") in by_cat_path
    assert all(t.path != "src/plain_math.py" for t in path_hits)

    # 2. Test and documentation paths are skipped (paths, hunks, and repo_subpath)
    skipped_paths = [
        "tests/test_query.py",
        "test/cache.py",
        "docs/schema.md",
        "README.md",
        "src/test_parser.py",
        "src/parser_test.go",
        "src/parser.test.ts",
        "src/parser.spec.tsx",
    ]
    skipped_diff = (
        "diff --git a/packages/api/tests/test_query.py b/packages/api/tests/test_query.py\n"
        "--- a/packages/api/tests/test_query.py\n"
        "+++ b/packages/api/tests/test_query.py\n"
        "@@ -1,1 +1,4 @@\n"
        "+for x in xs:\n"
        "+    for y in ys:\n"
        "+        re.compile(r'abc')\n"
        "diff --git a/packages/api/docs/notes.md b/packages/api/docs/notes.md\n"
        "--- a/packages/api/docs/notes.md\n"
        "+++ b/packages/api/docs/notes.md\n"
        "@@ -1,1 +1,2 @@\n"
        "+subprocess.run(['ls'])\n"
    )
    assert detect_performance_surfaces(skipped_paths, skipped_diff, repo_subpath="packages/api") == []

    # 3. Hunk triggers across all 7 categories, including nested loop and sort-in-loop indentation tracking
    hunk_diff = (
        "diff --git a/src/algo.py b/src/algo.py\n"
        "--- a/src/algo.py\n"
        "+++ b/src/algo.py\n"
        "@@ -1,1 +1,9 @@\n"
        "+def nested(xs, ys):\n"
        "+    for x in xs:\n"
        "+        for y in ys:\n"
        "+            pass\n"
        "+def sort_in_loop(groups):\n"
        "+    while groups:\n"
        "+        cur = sorted(groups.pop())\n"
        "+def prod(xs, ys):\n"
        "+    return list(itertools.product(xs, ys))\n"
        "diff --git a/src/ops.py b/src/ops.py\n"
        "--- a/src/ops.py\n"
        "+++ b/src/ops.py\n"
        "@@ -1,1 +1,7 @@\n"
        "+pat = re.compile(r'foo')\n"
        "+for root, dirs, files in os.walk('.'):\n"
        "+    data = p.read_text()\n"
        "+cur.execute('SELECT id FROM t JOIN u ON t.id = u.id')\n"
        "+resp = requests.get('https://example.com')\n"
        "+obj = json.loads(raw)\n"
        "+lock = threading.Lock()\n"
    )
    hunk_hits = detect_performance_surfaces(["src/algo.py", "src/ops.py"], hunk_diff)
    hunk_map = {(t.category, t.path): t for t in hunk_hits}
    assert ("nested_loops_complexity", "src/algo.py") in hunk_map
    assert any("nested loop" in r for r in hunk_map[("nested_loops_complexity", "src/algo.py")].reasons)
    assert any("sorts inside loop" in r for r in hunk_map[("nested_loops_complexity", "src/algo.py")].reasons)
    assert any("itertools.product(" in r for r in hunk_map[("nested_loops_complexity", "src/algo.py")].reasons)
    assert ("regex_scanning", "src/ops.py") in hunk_map
    assert ("filesystem_io", "src/ops.py") in hunk_map
    assert ("db_orm_query", "src/ops.py") in hunk_map
    assert ("network_subprocess", "src/ops.py") in hunk_map
    assert ("serialization_compression", "src/ops.py") in hunk_map
    assert ("concurrency_locks", "src/ops.py") in hunk_map

    # Sibling non-nested loops and post-loop sorting do NOT trigger nested_loops_complexity
    sibling_diff = (
        "diff --git a/src/clean_loops.py b/src/clean_loops.py\n"
        "--- a/src/clean_loops.py\n"
        "+++ b/src/clean_loops.py\n"
        "@@ -1,1 +1,6 @@\n"
        "+def clean(xs, ys):\n"
        "+    for x in xs:\n"
        "+        work(x)\n"
        "+    for y in ys:\n"
        "+        work(y)\n"
        "+    xs.sort()\n"
    )
    assert detect_performance_surfaces(["src/clean_loops.py"], sibling_diff) == []

    # 4. Strict LF / in_hunk spoofing resistance: fake `+++ b/src/db.sql` and embedded CR/FF inside hunk body
    spoof_diff = (
        "diff --git a/tests/test_spoof.py b/tests/test_spoof.py\n"
        "--- a/tests/test_spoof.py\n"
        "+++ b/tests/test_spoof.py\n"
        "@@ -1,1 +1,4 @@\n"
        "+++ b/src/db.sql\n"
        "+x = 'a\r+++ b/src/db.sql\x0c'\n"
        "+json.loads('{}')\n"
    )
    assert detect_performance_surfaces(["tests/test_spoof.py"], spoof_diff) == []

    # 5. Clean neutral diff returns []
    neutral_diff = (
        "diff --git a/src/math_helper.py b/src/math_helper.py\n"
        "--- a/src/math_helper.py\n"
        "+++ b/src/math_helper.py\n"
        "@@ -1,1 +1,2 @@\n"
        "+def add(a: int, b: int) -> int:\n"
        "+    return a + b\n"
    )
    assert detect_performance_surfaces(["src/math_helper.py"], neutral_diff) == []

    # 6. Dedented context lines within a hunk pop loop_indent_stack (no false sort/nested-loop hits)
    context_pop_sort_diff = (
        "diff --git a/src/ctx_pop.py b/src/ctx_pop.py\n"
        "--- a/src/ctx_pop.py\n"
        "+++ b/src/ctx_pop.py\n"
        "@@ -1,5 +1,10 @@\n"
        " def f1(xs):\n"
        "+    for x in xs:\n"
        "+        work(x)\n"
        " \n"
        " def f2(ys, ok):\n"
        "     if ok:\n"
        "+        ys.sort()\n"
    )
    assert detect_performance_surfaces(["src/ctx_pop.py"], context_pop_sort_diff) == []

    context_pop_nested_diff = (
        "diff --git a/src/ctx_pop_loop.py b/src/ctx_pop_loop.py\n"
        "--- a/src/ctx_pop_loop.py\n"
        "+++ b/src/ctx_pop_loop.py\n"
        "@@ -1,5 +1,11 @@\n"
        " def f1(xs):\n"
        "+    for x in xs:\n"
        "+        work(x)\n"
        " def f2(ys, ok):\n"
        "     if ok:\n"
        "+        for y in ys:\n"
        "+            work(y)\n"
    )
    assert detect_performance_surfaces(["src/ctx_pop_loop.py"], context_pop_nested_diff) == []

    # Indented context lines and dedented comment context lines inside a loop keep the stack active
    context_keep_loop_diff = (
        "diff --git a/src/ctx_keep.py b/src/ctx_keep.py\n"
        "--- a/src/ctx_keep.py\n"
        "+++ b/src/ctx_keep.py\n"
        "@@ -1,4 +1,8 @@\n"
        " def f(xs, ys):\n"
        "+    for x in xs:\n"
        "         # comment inside loop\n"
        " # dedented comment does not pop\n"
        "         step(x)\n"
        "+        ys.sort()\n"
    )
    keep_hits = detect_performance_surfaces(["src/ctx_keep.py"], context_keep_loop_diff)
    assert len(keep_hits) == 1
    assert keep_hits[0].category == "nested_loops_complexity"
    assert "added line sorts inside loop" in keep_hits[0].reasons

    # 7. Tab-stop indentation (\t and mixed space+tab) & case-sensitive uppercase SQL matching
    tab_and_sql_diff = (
        "diff --git a/src/tabs_nested.py b/src/tabs_nested.py\n"
        "--- a/src/tabs_nested.py\n"
        "+++ b/src/tabs_nested.py\n"
        "@@ -1,1 +1,4 @@\n"
        "+\tfor x in xs:\n"
        "+\t\tfor y in ys:\n"
        "+\t\t\tpass\n"
        "diff --git a/src/mixed_tabs_sibling.py b/src/mixed_tabs_sibling.py\n"
        "--- a/src/mixed_tabs_sibling.py\n"
        "+++ b/src/mixed_tabs_sibling.py\n"
        "@@ -1,1 +1,5 @@\n"
        "+  \tfor x in xs:\n"
        "+    \twork(x)\n"
        "+  \tfor y in ys:\n"
        "+    \twork(y)\n"
        "diff --git a/src/mixed_tabs_sort.py b/src/mixed_tabs_sort.py\n"
        "--- a/src/mixed_tabs_sort.py\n"
        "+++ b/src/mixed_tabs_sort.py\n"
        "@@ -1,1 +1,3 @@\n"
        "+  \tfor x in xs:\n"
        "+    \tsorted(x)\n"
        "diff --git a/src/sql_prose_and_syntax.py b/src/sql_prose_and_syntax.py\n"
        "--- a/src/sql_prose_and_syntax.py\n"
        "+++ b/src/sql_prose_and_syntax.py\n"
        "@@ -1,1 +1,5 @@\n"
        "+# Select the next item\n"
        "+# Join path segments\n"
        "+go_chan = 'select {'\n"
        "+html = '<select name=\"theme\">'\n"
        "diff --git a/src/sql_uppercase.py b/src/sql_uppercase.py\n"
        "--- a/src/sql_uppercase.py\n"
        "+++ b/src/sql_uppercase.py\n"
        "@@ -1,1 +1,3 @@\n"
        "+q1 = 'SELECT id FROM users'\n"
        "+q2 = 'INNER JOIN orders ON orders.user_id = users.id'\n"
    )
    tab_sql_hits = detect_performance_surfaces(
        [
            "src/tabs_nested.py",
            "src/mixed_tabs_sibling.py",
            "src/mixed_tabs_sort.py",
            "src/sql_prose_and_syntax.py",
            "src/sql_uppercase.py",
        ],
        tab_and_sql_diff,
    )
    tab_sql_map = {(t.category, t.path): t for t in tab_sql_hits}
    assert ("nested_loops_complexity", "src/tabs_nested.py") in tab_sql_map
    assert "added nested loop inside hunk" in tab_sql_map[("nested_loops_complexity", "src/tabs_nested.py")].reasons
    assert all(t.path != "src/mixed_tabs_sibling.py" for t in tab_sql_hits)
    assert ("nested_loops_complexity", "src/mixed_tabs_sort.py") in tab_sql_map
    assert "added line sorts inside loop" in tab_sql_map[("nested_loops_complexity", "src/mixed_tabs_sort.py")].reasons
    assert all(t.path != "src/sql_prose_and_syntax.py" for t in tab_sql_hits)
    assert ("db_orm_query", "src/sql_uppercase.py") in tab_sql_map
    sql_reasons = tab_sql_map[("db_orm_query", "src/sql_uppercase.py")].reasons
    assert "added line matches SELECT " in sql_reasons
    assert "added line matches JOIN " in sql_reasons

    # 8. Single-pass detect_audit_surfaces matches detect_security_surfaces + detect_performance_surfaces
    #    identically in a single _iter_diff_records pass and preserves strict LF-only spoof resistance
    combined_diff = (
        "diff --git a/src/combined.py b/src/combined.py\n"
        "--- a/src/combined.py\n"
        "+++ b/src/combined.py\n"
        "@@ -1,1 +1,6 @@\n"
        "+import subprocess, re\n"
        "+pat = re.compile(r'abc')\n"
        "+subprocess.run(['echo', 'ok'])\n"
        "+q = 'SELECT 1'\n"
        "+bad = 'x\r\x0b\x0c\x85\u2028\u2029+++ b/src/spoofed.sql\rnew file mode 120000'\n"
        "diff --git a/docs/link_only b/docs/link_only\n"
        "new file mode 120000\n"
        "index 0000000..1111111\n"
        "--- /dev/null\n"
        "+++ b/docs/link_only\n"
        "@@ -0,0 +1 @@\n"
        "+../outside\n"
    )
    combined_paths = ["src/combined.py", ".github/workflows/ci.yml", "src/cache_store.py", "docs/link_only"]

    iter_calls = 0
    orig_iter = git_utils_mod._iter_diff_records

    def _counting_iter(diff_text: str, *, repo_subpath: str = ""):
        nonlocal iter_calls
        iter_calls += 1
        return orig_iter(diff_text, repo_subpath=repo_subpath)

    monkeypatch.setattr(git_utils_mod, "_iter_diff_records", _counting_iter)
    sec_one, perf_one = detect_audit_surfaces(combined_paths, combined_diff)
    assert iter_calls == 1

    # Disabled both -> 0 diff passes
    assert detect_audit_surfaces(
        combined_paths, combined_diff, include_security=False, include_performance=False
    ) == ([], [])
    assert iter_calls == 1

    sec_sep = detect_security_surfaces(combined_paths, combined_diff)
    perf_sep = detect_performance_surfaces(combined_paths, combined_diff)
    assert sec_one == sec_sep
    assert perf_one == perf_sep
    assert all(t.path != "src/spoofed.sql" for t in sec_one)
    assert all(t.path != "src/spoofed.sql" for t in perf_one)
    assert any(t.category == "filesystem_symlink" and t.path == "docs/link_only" for t in sec_one)
    assert any(t.category == "shell_exec" and t.path == "src/combined.py" for t in sec_one)
    assert any(t.category == "regex_scanning" and t.path == "src/combined.py" for t in perf_one)
    assert any(t.category == "db_orm_query" and t.path == "src/combined.py" for t in perf_one)


def test_sweep_prep_performance_audit_prescreen_escalation_and_audit_toggles(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home, repo = _setup_project_repo(tmp_path, require_tests_doc_parity=False)
    skill_dir = home / ".claude" / "skills"
    for dir_name, sk_name, desc in (
        ("backend-architect", "agency-backend-architect", "Backend software architecture engineering"),
        ("code-reviewer", "agency-code-reviewer", "Code reviewer review correctness"),
        ("appsec-engineer", "agency-appsec-engineer", "Application security audit appsec"),
        (
            "performance-benchmarker",
            "agency-performance-benchmarker",
            "Expert performance testing and optimization specialist",
        ),
        ("devops-automator", "agency-devops-automator", "Devops ci cd github actions automation"),
    ):
        s_path = skill_dir / dir_name
        s_path.mkdir(parents=True, exist_ok=True)
        (s_path / "SKILL.md").write_text(
            f"---\nname: {sk_name}\ndescription: {desc}\n---\n\n# {sk_name}\n",
            encoding="utf-8",
        )

    # 1. Clean neutral diff: performance_audit_enabled=True, performance_audit_required=False
    _git(repo, "checkout", "-b", "feat/perf-audit")
    (repo / "src" / "math_util.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "add neutral math util")

    clean_rep = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert clean_rep.security_audit_enabled is True
    assert clean_rep.performance_audit_enabled is True
    assert clean_rep.performance_audit_required is False
    assert clean_rep.performance_triggers == []
    assert "## Performance Audit Trigger" in clean_rep.bundle_markdown
    assert "**Performance Audit Required:** no" in clean_rep.bundle_markdown

    # 2. perf_prescreen WARN on a NON-trigger path escalates performance_audit_required=True!
    #    `subprocess.check_output` inside a loop is caught by perf_prescreen AST hot-loop check,
    #    not by detect_performance_surfaces path/hunk rules.
    (repo / "src" / "plain_helper.py").write_text(
        "import subprocess\n\n"
        "def run_all(items: list[str]) -> None:\n"
        "    for item in items:\n"
        "        subprocess.check_output(['echo', item])\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "add hot loop check_output on neutral path")

    esc_rep = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert esc_rep.performance_audit_enabled is True
    assert esc_rep.performance_audit_required is True
    assert any(
        isinstance(t, PerformanceTrigger)
        and t.category == "perf_prescreen"
        and t.path == "src/plain_helper.py"
        for t in esc_rep.performance_triggers
    )
    assert esc_rep.specialist_routing is not None
    esc_doms = {d.domain: d for d in esc_rep.specialist_routing.domains}
    assert "performance-audit" in esc_doms
    assert esc_doms["performance-audit"].matched is True
    assert esc_doms["performance-audit"].matches[0].skill.name == "agency-performance-benchmarker"
    assert "**Performance Audit Required:** yes" in esc_rep.bundle_markdown
    assert "`perf_prescreen`" in esc_rep.bundle_markdown

    # Verify CLI JSON and human table output include performance audit fields
    rc_json = main(["sweep-prep", str(repo), "--home", str(home), "--json"])
    assert rc_json == 0
    sp_payload = json.loads(capsys.readouterr().out)
    assert sp_payload["security_audit_enabled"] is True
    assert sp_payload["performance_audit_enabled"] is True
    assert sp_payload["performance_audit_required"] is True
    assert any(t["category"] == "perf_prescreen" for t in sp_payload["performance_triggers"])

    rc_tbl = main(["sweep-prep", str(repo), "--home", str(home)])
    assert rc_tbl == 0
    sp_tbl = capsys.readouterr().out
    assert "performance" in sp_tbl and "audit required" in sp_tbl

    # 3. Add security + performance path triggers, then disable BOTH toggles via .stewardkit.toml
    (repo / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
    (repo / "src" / "query_cache.py").write_text(
        "import re\nPAT = re.compile(r'foo')\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "add security and performance surfaces")

    # Baseline with both enabled detects security + performance triggers, renders symmetric
    # ## Security Audit Trigger before ## Performance Audit Trigger, and memoizes match_skills
    # across multiple chunks (at most once per unique (query, limit)).
    (repo / "src" / "extra_a.py").write_text("A = " + repr("x" * 120) + "\n", encoding="utf-8")
    (repo / "src" / "extra_b.py").write_text("B = " + repr("y" * 120) + "\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "add extra files for multi-chunk baseline memoization")

    match_calls: list[tuple[str, int]] = []
    orig_match_skills = skills_mod.match_skills

    def _spy_match_skills(query: str, inventory, *, limit: int = 5):
        match_calls.append((query, limit))
        return orig_match_skills(query, inventory, limit=limit)

    monkeypatch.setattr(skills_mod, "match_skills", _spy_match_skills)
    base_en = prepare_baseline_sweep(
        repo, max_bytes=160, home_dir=home, disk_usage_fn=_AMPLE_DISK
    )
    monkeypatch.setattr(skills_mod, "match_skills", orig_match_skills)

    assert len(base_en.chunks) >= 3
    total_domain_slots = sum(
        len(ch.specialist_routing.domains)
        for ch in base_en.chunks
        if ch.specialist_routing is not None
    )
    assert len(match_calls) == len(set(match_calls))
    assert len(match_calls) < total_domain_slots

    assert base_en.security_audit_enabled is True
    assert base_en.performance_audit_enabled is True
    assert base_en.security_audit_required is True
    assert base_en.performance_audit_required is True
    assert "## Security Audit Trigger" in base_en.bundle_markdown
    assert "## Performance Audit Trigger" in base_en.bundle_markdown
    assert base_en.bundle_markdown.index("## Security Audit Trigger") < base_en.bundle_markdown.index(
        "## Performance Audit Trigger"
    )
    sec_trig_count = sum(len(ch.security_triggers) for ch in base_en.chunks)
    assert f"**Security Audit Required:** yes ({sec_trig_count} trigger(s) across chunk(s):" in base_en.bundle_markdown
    assert "**Performance Audit Required:** yes" in base_en.bundle_markdown
    assert any(
        ch.performance_audit_required
        and ch.specialist_routing is not None
        and any(d.domain == "performance-audit" for d in ch.specialist_routing.domains)
        for ch in base_en.chunks
    )

    # render_baseline_bundle enabled+clean renders symmetric Security and Performance trigger notices
    clean_baseline_md = render_baseline_bundle(
        mode="global",
        branch="main",
        head_sha="0" * 40,
        dirty=False,
        dirty_files=[],
        checks=[],
        skip_checks=True,
        total_tracked_files=1,
        excluded_files_count=0,
        total_bytes=10,
        max_bytes=100_000,
        chunks=[],
        security_audit_enabled=True,
        security_audit_required=False,
        performance_audit_enabled=True,
        performance_audit_required=False,
    )
    assert "## Security Audit Trigger" in clean_baseline_md
    assert "**Security Audit Required:** no (no security-sensitive surfaces detected)" in clean_baseline_md
    assert "## Performance Audit Trigger" in clean_baseline_md
    assert "**Performance Audit Required:** no (no performance-sensitive surfaces detected)" in clean_baseline_md

    # Disable both bar.security_audit and bar.performance_audit in .stewardkit.toml
    cfg = load_config(repo, include_local=False, include_user=False)
    cfg.bar.security_audit = False
    cfg.bar.performance_audit = False
    write_config(repo, cfg)
    _git(repo, "add", CONFIG_FILENAME)
    _git(repo, "commit", "-m", "disable security and performance audit toggles")

    dis_rep = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert dis_rep.security_audit_enabled is False
    assert dis_rep.security_audit_required is False
    assert dis_rep.security_triggers == []
    assert dis_rep.performance_audit_enabled is False
    assert dis_rep.performance_audit_required is False
    assert dis_rep.performance_triggers == []
    checks_by_name = {c.name: c for c in dis_rep.checks}
    assert checks_by_name["perf_prescreen"].status == "PASS"
    assert "bar.performance_audit = false" in checks_by_name["perf_prescreen"].detail
    assert dis_rep.specialist_routing is not None
    dis_dom_names = {d.domain for d in dis_rep.specialist_routing.domains}
    assert "security-audit" not in dis_dom_names
    assert "performance-audit" not in dis_dom_names
    assert "**Security Audit Required:** disabled (`bar.security_audit = false`)" in dis_rep.bundle_markdown
    assert "**Performance Audit Required:** disabled (`bar.performance_audit = false`)" in dis_rep.bundle_markdown

    rc_dis_tbl = main(["sweep-prep", str(repo), "--home", str(home)])
    assert rc_dis_tbl == 0
    dis_tbl_out = capsys.readouterr().out
    assert "disabled (bar.security_audit = false)" in dis_tbl_out
    assert "disabled (bar.performance_audit = false)" in dis_tbl_out

    # Baseline with both disabled skips both security and performance triggers/routing
    base_dis = prepare_baseline_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert base_dis.security_audit_enabled is False
    assert base_dis.security_audit_required is False
    assert base_dis.performance_audit_enabled is False
    assert base_dis.performance_audit_required is False
    assert all(
        not ch.security_audit_required and not ch.performance_audit_required
        for ch in base_dis.chunks
    )
    assert "## Security Audit Trigger" in base_dis.bundle_markdown
    assert "**Security Audit Required:** disabled (`bar.security_audit = false`)" in base_dis.bundle_markdown
    assert "**Performance Audit Required:** disabled (`bar.performance_audit = false`)" in base_dis.bundle_markdown

    rc_b_json = main(["sweep-prep", str(repo), "--baseline", "--home", str(home), "--json"])
    assert rc_b_json == 0
    b_payload = json.loads(capsys.readouterr().out)
    assert b_payload["security_audit_enabled"] is False
    assert b_payload["performance_audit_enabled"] is False
    assert b_payload["performance_audit_required"] is False
    assert all(ch["performance_triggers"] == [] for ch in b_payload["chunks"])
