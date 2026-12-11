"""Unit tests for `stewardkit sweep-prep`."""

from __future__ import annotations

from collections import namedtuple
import errno
import json
import os
from pathlib import Path
import stat
import subprocess
import time
from types import SimpleNamespace
import pytest

import stewardkit.cli as cli_mod
from stewardkit.cli import main
import stewardkit.config as config_mod
from stewardkit.config import (
    CONFIG_FILENAME,
    user_config_path,
    write_user_config,
)
from stewardkit.doctor import CheckResult
from stewardkit.installer import init_repo
from stewardkit.sweep_prep import (
    ChangedFile,
    SweepPrepError,
    SweepPrepReport,
    _escape_md_cell,
    _write_bundle_safely,
    prepare_sweep,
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
        "working_tree": "PASS",
        "branch_target": "PASS",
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
