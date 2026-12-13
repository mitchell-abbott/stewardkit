"""Config-matrix edge-case contract tests pinning CFG-1 through CFG-6."""

from __future__ import annotations

from collections import namedtuple
from collections.abc import Sequence
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any

import pytest

from stewardkit import nits as nits_mod
from stewardkit.check_bar import run_check_bar
from stewardkit.cli import main
from stewardkit.config import (
    ConfigError,
    external_state_base,
    external_state_dir,
    resolve_config_with_sources,
    user_config_path,
    write_user_config,
)
from stewardkit.delivery import (
    DeliveryError,
    check_delivery,
    cleanup_artifacts,
)
from stewardkit.installer import init_repo
from stewardkit.nits import (
    NitsError,
    add_nit,
    archive_nits,
    sync_nits_github,
)
from stewardkit.sweep_prep import prepare_baseline_sweep, prepare_sweep

_DiskUsage = namedtuple("_DiskUsage", ["total", "used", "free"])
_AMPLE_DISK = lambda _p: _DiskUsage(100 * 1024**3, 20 * 1024**3, 80 * 1024**3)


def _git(cwd: Path, *args: str) -> str:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test User",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test User",
            "GIT_COMMITTER_EMAIL": "test@example.com",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        }
    )
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=False,
    )
    assert proc.returncode == 0, f"git {args} failed: {proc.stderr}\n{proc.stdout}"
    return proc.stdout.strip()


def _init_git_repo(repo: Path, *, default_branch: str = "main", commit: bool = True) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", default_branch)
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "commit.gpgsign", "false")
    if commit:
        _git(repo, "add", "-A")
        _git(repo, "commit", "-m", "initial commit")


def _fake_gh_proc(
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["gh", "pr", "view"],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def test_config_matrix_standard_profile_absent_tests_doc_skips_figures_warn(
    tmp_path: Path,
) -> None:
    """CFG-1: absent `docs.tests` skips cleanly when parity is off, warns when parity is on, and still scans when present."""
    home = tmp_path / "home"
    home.mkdir()

    # 1. Default standard profile (require_tests_doc_parity = false) without docs/tests.md -> PASS (no perpetual WARN)
    std_repo = tmp_path / "std_repo"
    init_repo(std_repo, profile="standard", scaffold_docs=True, min_free_disk_gb=0.0)
    (std_repo / "src").mkdir()
    (std_repo / "src" / "app.py").write_text("def run() -> int:\n    return 1\n", encoding="utf-8")
    _init_git_repo(std_repo, default_branch="main")
    _git(std_repo, "checkout", "-b", "feat/std-check")
    (std_repo / "src" / "app.py").write_text("def run() -> int:\n    return 2\n", encoding="utf-8")
    _git(std_repo, "add", "-A")
    _git(std_repo, "commit", "-m", "feature edit")

    assert not (std_repo / "docs" / "tests.md").exists()

    bar_std = run_check_bar(std_repo, home_dir=home)
    assert bar_std.ok is True
    fig_std = {c.name: c for c in bar_std.checks}["no_test_figures_in_docs"]
    assert fig_std.status == "PASS"
    assert "bar.require_tests_doc_parity = false" in fig_std.detail

    deliv_std = check_delivery(
        std_repo,
        skip_ci=True,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
    )
    assert deliv_std.ok is True
    deliv_fig_std = {c.name: c for c in deliv_std.checks}["no_test_figures_in_docs"]
    assert deliv_fig_std.status == "PASS"
    assert "bar.require_tests_doc_parity = false" in deliv_fig_std.detail

    # 2. If docs/tests.md DOES exist under parity-off standard profile, figures are still scanned and caught
    (std_repo / "docs" / "tests.md").write_text(
        "# Tests\n\n### tests/test_app.py\n- `test_app`: expects 42\n",
        encoding="utf-8",
    )
    bar_present = run_check_bar(std_repo, home_dir=home)
    assert bar_present.ok is False
    fig_present = {c.name: c for c in bar_present.checks}["no_test_figures_in_docs"]
    assert fig_present.status == "FAIL"

    # 3. Strict profile (require_tests_doc_parity = true) with absent docs/tests.md still emits WARN
    strict_repo = tmp_path / "strict_repo"
    init_repo(strict_repo, profile="strict", scaffold_docs=False, min_free_disk_gb=0.0)
    assert not (strict_repo / "docs" / "tests.md").exists()
    bar_strict = run_check_bar(strict_repo, home_dir=home)
    assert bar_strict.ok is True
    fig_strict = {c.name: c for c in bar_strict.checks}["no_test_figures_in_docs"]
    assert fig_strict.status == "WARN"
    assert "not found" in fig_strict.detail


def test_config_matrix_nits_archive_and_sync_honor_excluded_and_global_modes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CFG-2: `nits archive` and `nits sync-github` honor excluded, global chat, and global external modes."""
    fixed_now = datetime(2026, 12, 12, 5, 13, 0, tzinfo=timezone.utc)

    # 1. Excluded Mode fails closed for both archive_nits and sync_nits_github (API + CLI)
    excl_home = tmp_path / "excl_home"
    excl_home.mkdir()
    excl_repo = tmp_path / "excl_repo"
    excl_repo.mkdir()
    write_user_config(
        user_config_path(home=excl_home),
        exclude_paths=[str(excl_repo)],
        force=True,
    )
    with pytest.raises(NitsError, match="excluded"):
        archive_nits(excl_repo, home_dir=excl_home)
    with pytest.raises(NitsError, match="excluded"):
        sync_nits_github(excl_repo, github_repo="acme/demo", home_dir=excl_home)

    assert main(["nits", "archive", str(excl_repo), "--home", str(excl_home), "--json"]) == 1
    assert "excluded" in json.loads(capsys.readouterr().out)["error"]
    assert (
        main(
            [
                "nits",
                "sync-github",
                str(excl_repo),
                "--repo",
                "acme/demo",
                "--home",
                str(excl_home),
                "--json",
            ]
        )
        == 1
    )
    assert "excluded" in json.loads(capsys.readouterr().out)["error"]

    # 2. Global Mode state_mode = "chat": zero repo writes, refuses --nits-dir and archive/sync
    chat_home = tmp_path / "chat_home"
    chat_home.mkdir()
    write_user_config(
        user_config_path(home=chat_home),
        state_mode="chat",
        force=True,
    )
    chat_repo = tmp_path / "chat_repo"
    (chat_repo / "docs" / "nits").mkdir(parents=True)
    untouched_file = chat_repo / "docs" / "nits" / "style.md"
    original_content = (
        "# Style Nits\n\n"
        "| Status | Location | Note |\n"
        "| --- | --- | --- |\n"
        "| `Resolved` | `src/a.py` | Third-party repo file must stay untouched. |\n"
    )
    untouched_file.write_text(original_content, encoding="utf-8")

    with pytest.raises(NitsError, match="--nits-dir cannot be used in Global Mode"):
        archive_nits(chat_repo, nits_dir="docs/nits", home_dir=chat_home)
    with pytest.raises(NitsError, match="--nits-dir cannot be used in Global Mode"):
        sync_nits_github(chat_repo, github_repo="acme/demo", nits_dir="docs/nits", home_dir=chat_home)
    with pytest.raises(NitsError, match="state_mode = 'chat'"):
        archive_nits(chat_repo, home_dir=chat_home)
    with pytest.raises(NitsError, match="state_mode = 'chat'"):
        sync_nits_github(chat_repo, github_repo="acme/demo", home_dir=chat_home)
    assert untouched_file.read_text(encoding="utf-8") == original_content
    assert not (chat_repo / "docs" / "nits" / "archive").exists()

    # 3. Global Mode state_mode = "external": operates exclusively inside external_state_dir
    ext_home = tmp_path / "ext_home"
    ext_home.mkdir()
    write_user_config(
        user_config_path(home=ext_home),
        state_mode="external",
        timezone="UTC",
        clock_format="24h",
        force=True,
    )
    ext_repo = tmp_path / "ext_repo"
    ext_repo.mkdir()

    # Explicit --nits-dir is still rejected in Global External Mode
    with pytest.raises(NitsError, match="--nits-dir cannot be used in Global Mode"):
        archive_nits(ext_repo, nits_dir="docs/nits", home_dir=ext_home)
    with pytest.raises(NitsError, match="--nits-dir cannot be used in Global Mode"):
        sync_nits_github(ext_repo, github_repo="acme/demo", nits_dir="docs/nits", home_dir=ext_home)

    # Empty external dir archives cleanly as a no-op with zero repo footprint
    empty_arch = archive_nits(ext_repo, home_dir=ext_home)
    assert empty_arch.archived_count == 0
    assert list(ext_repo.iterdir()) == []

    # Populate external nits via add_nit (1 open + 1 resolved)
    add_nit(
        ext_repo,
        category="style",
        location="app.py:10",
        note="Keep open external nit",
        status="Open",
        home_dir=ext_home,
        now=fixed_now,
    )
    add_nit(
        ext_repo,
        category="style",
        location="app.py:20",
        note="Archive resolved external nit",
        status="Resolved",
        home_dir=ext_home,
        now=fixed_now,
    )
    assert list(ext_repo.iterdir()) == []

    # Archive via CLI --home --json moves resolved row to external archive without touching repo
    assert main(["nits", "archive", str(ext_repo), "--home", str(ext_home), "--json"]) == 0
    arch_payload = json.loads(capsys.readouterr().out)
    assert arch_payload["ok"] is True
    assert arch_payload["archived_count"] == 1
    assert arch_payload["open_remaining"] == 1
    assert arch_payload["archive_files_updated"] == ["nits/archive/style.md"]

    ext_nits_root = external_state_dir(ext_repo, home=ext_home) / "nits"
    ext_active = ext_nits_root / "style.md"
    ext_archived = ext_nits_root / "archive" / "style.md"
    assert ext_active.is_file()
    assert ext_archived.is_file()
    assert "Keep open external nit" in ext_active.read_text(encoding="utf-8")
    assert "Archive resolved external nit" not in ext_active.read_text(encoding="utf-8")
    assert "Archive resolved external nit" in ext_archived.read_text(encoding="utf-8")
    assert list(ext_repo.iterdir()) == []

    # Sync external nits to GitHub via FakeGH (API + CLI --home --json)
    class _FakeGH:
        def __init__(self) -> None:
            self.created_bodies: list[str] = []
            self.issues: list[dict[str, Any]] = []

        def __call__(self, cmd: Sequence[str], cwd: Path) -> subprocess.CompletedProcess[str]:
            del cwd
            args = list(cmd)
            if args[:3] == ["gh", "issue", "list"]:
                return subprocess.CompletedProcess(args, 0, json.dumps(self.issues), "")
            if args[:3] == ["gh", "label", "list"]:
                return subprocess.CompletedProcess(
                    args,
                    0,
                    json.dumps([{"name": "nit"}, {"name": "nit:style"}]),
                    "",
                )
            if args[:3] == ["gh", "issue", "create"]:
                body = args[args.index("--body") + 1]
                self.created_bodies.append(body)
                num = 200 + len(self.issues)
                self.issues.append(
                    {
                        "number": num,
                        "state": "OPEN",
                        "stateReason": None,
                        "title": args[args.index("--title") + 1],
                        "body": body,
                    }
                )
                return subprocess.CompletedProcess(
                    args,
                    0,
                    f"https://github.com/acme/demo/issues/{num}\n",
                    "",
                )
            return subprocess.CompletedProcess(args, 1, "", f"unexpected: {args}")

    gh = _FakeGH()
    monkeypatch.setattr("stewardkit.nits._default_runner", gh)
    assert (
        main(
            [
                "nits",
                "sync-github",
                str(ext_repo),
                "--repo",
                "acme/demo",
                "--home",
                str(ext_home),
                "--json",
            ]
        )
        == 0
    )
    sync_payload = json.loads(capsys.readouterr().out)
    assert sync_payload["ok"] is True
    assert len(sync_payload["created"]) == 1
    assert sync_payload["files_updated"] == ["nits/style.md"]
    assert "#200" in ext_active.read_text(encoding="utf-8")
    assert list(ext_repo.iterdir()) == []

    # 4. Symlinked intermediate ancestor in external state fails closed for both archive and sync
    outside_target = tmp_path / "outside_ext_target"
    outside_target.mkdir()
    sym_home = tmp_path / "sym_ext_home"
    sym_home.mkdir()
    write_user_config(
        user_config_path(home=sym_home),
        state_mode="external",
        force=True,
    )
    sym_base = external_state_base(home_dir=sym_home)
    sym_base.mkdir(parents=True)
    try:
        (sym_base / "stewardkit").symlink_to(outside_target, target_is_directory=True)
        symlinks_ok = True
    except (OSError, NotImplementedError):
        symlinks_ok = False
    if symlinks_ok:
        with pytest.raises(NitsError, match="symlink"):
            archive_nits(ext_repo, home_dir=sym_home)
        with pytest.raises(NitsError, match="symlink"):
            sync_nits_github(ext_repo, github_repo="acme/demo", home_dir=sym_home, runner=gh)

        # 5. SEC-M-1: Ancestor-directory TOCTOU swap to external symlink during `gh` execution
        #    fails closed with zero writes outside containment root (Project Mode + Global External Mode)
        def _make_toctou_sync_runner(
            swap_dir: Path,
            outside_dir: Path,
            issue_num: int,
        ) -> Any:
            def _runner(cmd: Sequence[str], cwd: Path) -> subprocess.CompletedProcess[str]:
                del cwd
                args = list(cmd)
                if args[:3] == ["gh", "issue", "list"]:
                    return subprocess.CompletedProcess(args, 0, "[]", "")
                if args[:3] == ["gh", "label", "list"]:
                    return subprocess.CompletedProcess(
                        args,
                        0,
                        json.dumps([{"name": "nit"}, {"name": "nit:style"}]),
                        "",
                    )
                if args[:3] == ["gh", "issue", "create"]:
                    shutil.rmtree(swap_dir)
                    swap_dir.symlink_to(outside_dir, target_is_directory=True)
                    return subprocess.CompletedProcess(
                        args,
                        0,
                        f"https://github.com/acme/demo/issues/{issue_num}\n",
                        "",
                    )
                return subprocess.CompletedProcess(args, 1, "", f"unexpected: {args}")

            return _runner

        # 5a. Project Mode `sync_nits_github` TOCTOU swap on `docs/nits`
        proj_toctou = tmp_path / "proj_toctou_sync"
        init_repo(proj_toctou, scaffold_docs=True)
        proj_nits_dir = proj_toctou / "docs" / "nits"
        (proj_nits_dir / "style.md").write_text(
            "# Style Nits\n\n"
            "| Status | Location | Note |\n"
            "| --- | --- | --- |\n"
            "| `Open` | `src/a.py` | Project TOCTOU test nit. |\n",
            encoding="utf-8",
        )
        outside_proj_sync = tmp_path / "outside_proj_sync"
        outside_proj_sync.mkdir()
        with pytest.raises(ConfigError, match="symlink"):
            sync_nits_github(
                proj_toctou,
                github_repo="acme/demo",
                home_dir=ext_home,
                runner=_make_toctou_sync_runner(proj_nits_dir, outside_proj_sync, 301),
            )
        assert list(outside_proj_sync.iterdir()) == []

        # 5b. Global External Mode `sync_nits_github` TOCTOU swap on `<ext_root>/nits`
        ext_toctou_repo = tmp_path / "ext_toctou_sync_repo"
        ext_toctou_repo.mkdir()
        add_nit(
            ext_toctou_repo,
            category="style",
            location="app.py:1",
            note="External TOCTOU test nit",
            status="Open",
            home_dir=ext_home,
            now=fixed_now,
        )
        ext_toctou_nits = external_state_dir(ext_toctou_repo, home=ext_home) / "nits"
        outside_ext_sync = tmp_path / "outside_ext_sync"
        outside_ext_sync.mkdir()
        with pytest.raises(NitsError, match="symlink"):
            sync_nits_github(
                ext_toctou_repo,
                github_repo="acme/demo",
                home_dir=ext_home,
                runner=_make_toctou_sync_runner(ext_toctou_nits, outside_ext_sync, 302),
            )
        assert list(outside_ext_sync.iterdir()) == []

        # 5c. `archive_nits` ancestor symlink escape on `arch_path` write-back
        arch_toctou_repo = tmp_path / "arch_toctou_repo"
        init_repo(arch_toctou_repo, scaffold_docs=True)
        arch_nits_dir = arch_toctou_repo / "docs" / "nits"
        (arch_nits_dir / "style.md").write_text(
            "# Style Nits\n\n"
            "| Status | Location | Note |\n"
            "| --- | --- | --- |\n"
            "| `Resolved` | `src/a.py` | Archive TOCTOU arch_path test. |\n",
            encoding="utf-8",
        )
        outside_arch_escape = tmp_path / "outside_arch_escape"
        outside_arch_escape.mkdir()
        real_render = nits_mod.render_nits_file
        arch_swapped = False

        def _swap_before_arch_write(*args: Any, **kwargs: Any) -> str:
            nonlocal arch_swapped
            if not arch_swapped:
                arch_swapped = True
                (arch_nits_dir / "archive").symlink_to(
                    outside_arch_escape, target_is_directory=True
                )
            return real_render(*args, **kwargs)

        with monkeypatch.context() as mp:
            mp.setattr("stewardkit.nits.render_nits_file", _swap_before_arch_write)
            with pytest.raises(ConfigError, match="symlink"):
                archive_nits(arch_toctou_repo, home_dir=ext_home)
        assert list(outside_arch_escape.iterdir()) == []

        # 5d. `archive_nits` ancestor symlink escape on `fpath` write-back
        fpath_toctou_repo = tmp_path / "fpath_toctou_repo"
        init_repo(fpath_toctou_repo, scaffold_docs=True)
        fpath_nits_dir = fpath_toctou_repo / "docs" / "nits"
        (fpath_nits_dir / "style.md").write_text(
            "# Style Nits\n\n"
            "| Status | Location | Note |\n"
            "| --- | --- | --- |\n"
            "| `Resolved` | `src/b.py` | Archive TOCTOU fpath test. |\n",
            encoding="utf-8",
        )
        outside_fpath_escape = tmp_path / "outside_fpath_escape"
        outside_fpath_escape.mkdir()
        real_atomic_write = nits_mod._atomic_write_text
        write_calls = 0

        def _swap_before_fpath_write(path: Path, text: str) -> None:
            nonlocal write_calls
            write_calls += 1
            real_atomic_write(path, text)
            if write_calls == 1:
                shutil.rmtree(fpath_nits_dir)
                fpath_nits_dir.symlink_to(outside_fpath_escape, target_is_directory=True)

        with monkeypatch.context() as mp:
            mp.setattr("stewardkit.nits._atomic_write_text", _swap_before_fpath_write)
            with pytest.raises(ConfigError, match="symlink"):
                archive_nits(fpath_toctou_repo, home_dir=ext_home)
        assert write_calls == 1
        assert list(outside_fpath_escape.iterdir()) == []


def test_config_matrix_global_mode_does_not_leak_project_exempt_or_protected_files(
    tmp_path: Path,
) -> None:
    """CFG-4: Global Mode clears `bar.protected_files` and `bar.exempt_review_files` so third-party repo files are never hidden."""
    home = tmp_path / "home"
    home.mkdir()
    repo = tmp_path / "third_party_repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "third-party"\nrequires-python = ">=3.11"\n',
        encoding="utf-8",
    )
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "docs" / "nits").mkdir(parents=True)
    (repo / "docs" / "findings.md").write_text("# Audit notes\n", encoding="utf-8")
    (repo / "docs" / "nits" / "helper.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
    _init_git_repo(repo, default_branch="main")

    cfg, _sources = resolve_config_with_sources(repo, home_dir=home)
    assert cfg.mode == "global"
    assert cfg.bar.protected_files == []
    assert cfg.bar.exempt_review_files == []

    # Modify docs/findings.md and docs/nits/helper.py on a feature branch (adding a Python 3.12-only f-string)
    _git(repo, "checkout", "-b", "feat/third-party")
    (repo / "docs" / "findings.md").write_text("# Audit notes\nUpdated.\n", encoding="utf-8")
    # Include a literal backslash inside an f-string expression so python_compat flags it
    pep701_source = 'def bad() -> str:\n    return f"' + "{'a' + '\\n'}" + '"\n'
    (repo / "docs" / "nits" / "helper.py").write_text(pep701_source, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "edit docs findings and nits helper")

    # 1. sweep-prep must NOT exempt docs/findings.md or docs/nits/helper.py in Global Mode
    sweep_rep = prepare_sweep(
        repo,
        base_ref="main",
        skip_checks=True,
        include_skills=False,
        home_dir=home,
    )
    assert sweep_rep.mode == "global"
    assert sweep_rep.exempt_files == []
    reviewable_paths = {cf.path for cf in sweep_rep.reviewable_files}
    assert "docs/findings.md" in reviewable_paths
    assert "docs/nits/helper.py" in reviewable_paths

    # 2. baseline sweep must NOT exclude docs/findings.md or docs/nits/helper.py in Global Mode
    base_rep = prepare_baseline_sweep(
        repo,
        base_ref="main",
        skip_checks=True,
        include_skills=False,
        home_dir=home,
    )
    chunk_files = {f for ch in base_rep.chunks for f in ch.files}
    assert "docs/findings.md" in chunk_files
    assert "docs/nits/helper.py" in chunk_files

    # 3. check-bar prescreens must scan docs/nits/helper.py rather than exempting it
    bar_rep = run_check_bar(repo, base_ref="main", home_dir=home)
    assert bar_rep.ok is False
    compat_check = {c.name: c for c in bar_rep.checks}["python_compat"]
    assert compat_check.status == "FAIL"
    assert any(f.path == "docs/nits/helper.py" for f in bar_rep.prescreen_findings)


def test_config_matrix_delivery_fails_closed_on_unresolved_base_excluded_cleanup_and_remote_base_refs(
    tmp_path: Path,
) -> None:
    """CFG-3, CFG-5, CFG-6: delivery fails closed on unborn HEAD/unresolved base, honors excluded cleanup, and normalizes remote base refs."""
    home = tmp_path / "home"
    home.mkdir()

    # 1. CFG-3a: unborn HEAD fails closed with DeliveryError
    unborn = tmp_path / "unborn_repo"
    _init_git_repo(unborn, default_branch="main", commit=False)
    with pytest.raises(DeliveryError, match="unborn HEAD"):
        check_delivery(unborn, skip_ci=True, home_dir=home, disk_usage_fn=_AMPLE_DISK)

    # 2. CFG-3b: unresolvable --base fails closed with DeliveryError instead of silently skipping prescreens
    repo = tmp_path / "delivery_repo"
    init_repo(repo, default_branch="main", require_tests_doc_parity=False, min_free_disk_gb=0.0)
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    _init_git_repo(repo, default_branch="main")
    _git(repo, "checkout", "-b", "feat/work")
    (repo / "src" / "app.py").write_text("x = 2\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "work commit")

    with pytest.raises(DeliveryError, match="could not be resolved"):
        check_delivery(
            repo,
            base_ref="nonexistent/base-branch",
            skip_ci=True,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )

    # 3. CFG-5: cleanup_artifacts fails closed on excluded directories without deleting any files
    excl_home = tmp_path / "excl_home"
    excl_home.mkdir()
    excl_dir = tmp_path / "excluded_cleanup_repo"
    (excl_dir / ".pytest_cache").mkdir(parents=True)
    marker_file = excl_dir / ".pytest_cache" / "keep.txt"
    marker_file.write_text("must not be deleted\n", encoding="utf-8")
    tmp_dir = excl_dir / "tmp_pytest_run"
    tmp_dir.mkdir()
    write_user_config(
        user_config_path(home=excl_home),
        exclude_paths=[str(excl_dir)],
        force=True,
    )
    with pytest.raises(DeliveryError, match="excluded"):
        cleanup_artifacts(excl_dir, home_dir=excl_home)
    assert marker_file.is_file()
    assert tmp_dir.is_dir()

    # 4. CFG-6: remote-tracking base refs (origin/main, origin/release/next, refs/remotes/origin/release/next)
    #    normalize cleanly in BOTH branch_target and ci_checks
    origin_bare = tmp_path / "origin.git"
    origin_bare.mkdir()
    _git(origin_bare, "init", "--bare")

    _git(repo, "remote", "add", "origin", str(origin_bare))
    _git(repo, "push", "-u", "origin", "main")
    _git(repo, "checkout", "-b", "release/next", "main")
    _git(repo, "push", "-u", "origin", "release/next")
    _git(repo, "checkout", "feat/work")
    _git(repo, "fetch", "origin")

    green_release_pr = json.dumps(
        {
            "number": 88,
            "state": "OPEN",
            "baseRefName": "release/next",
            "mergeStateStatus": "CLEAN",
            "statusCheckRollup": [
                {"__typename": "CheckRun", "name": "pytest", "status": "COMPLETED", "conclusion": "SUCCESS"},
            ],
        }
    )
    for remote_ref in ("origin/release/next", "refs/remotes/origin/release/next"):
        rep_ok = check_delivery(
            repo,
            base_ref=remote_ref,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
            gh_runner=lambda _cmd, _cwd: _fake_gh_proc(0, stdout=green_release_pr),
        )
        assert rep_ok.ok is True
        by_name = {c.name: c for c in rep_ok.checks}
        assert by_name["branch_target"].status == "PASS"
        assert by_name["ci_checks"].status == "PASS"

    green_main_pr = json.dumps(
        {
            "number": 89,
            "state": "OPEN",
            "baseRefName": "main",
            "mergeStateStatus": "CLEAN",
            "statusCheckRollup": [
                {"__typename": "CheckRun", "name": "pytest", "status": "COMPLETED", "conclusion": "SUCCESS"},
            ],
        }
    )
    rep_origin_main = check_delivery(
        repo,
        base_ref="origin/main",
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=lambda _cmd, _cwd: _fake_gh_proc(0, stdout=green_main_pr),
    )
    assert rep_origin_main.ok is True
    assert {c.name: c for c in rep_origin_main.checks}["ci_checks"].status == "PASS"

    # Being on `release/next` and passing `--base origin/release/next` or `refs/remotes/origin/release/next`
    # MUST FAIL `branch_target` in check_delivery and WARN `branch_target` in prepare_sweep
    _git(repo, "checkout", "release/next")
    for remote_ref in ("origin/release/next", "refs/remotes/origin/release/next"):
        rep_on_base = check_delivery(
            repo,
            base_ref=remote_ref,
            skip_ci=True,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
        assert rep_on_base.ok is False
        assert {c.name: c for c in rep_on_base.checks}["branch_target"].status == "FAIL"

        sweep_on_base = prepare_sweep(
            repo,
            base_ref=remote_ref,
            include_skills=False,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
        assert {c.name: c for c in sweep_on_base.checks}["branch_target"].status == "WARN"

    # 5. CR-2: Symbolic remote refs (`origin/HEAD` / `refs/remotes/origin/HEAD` -> `refs/remotes/origin/release/next`)
    #    dereference cleanly in BOTH check_delivery and prepare_sweep (including safe detached HEAD handling)
    _git(repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/release/next")
    for sym_ref in ("origin/HEAD", "refs/remotes/origin/HEAD"):
        # Checked out on `release/next` -> FAIL in check_delivery, WARN in prepare_sweep
        rep_sym_on_base = check_delivery(
            repo,
            base_ref=sym_ref,
            skip_ci=True,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
        assert rep_sym_on_base.ok is False
        assert {c.name: c for c in rep_sym_on_base.checks}["branch_target"].status == "FAIL"

        sweep_sym_on_base = prepare_sweep(
            repo,
            base_ref=sym_ref,
            include_skills=False,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
        assert {c.name: c for c in sweep_sym_on_base.checks}["branch_target"].status == "WARN"

    # On feature branch `feat/work`: `origin/HEAD` -> `release/next` matches PR baseRefName (no false ci_checks WARN)
    _git(repo, "checkout", "feat/work")
    for sym_ref in ("origin/HEAD", "refs/remotes/origin/HEAD"):
        rep_sym_feat = check_delivery(
            repo,
            base_ref=sym_ref,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
            gh_runner=lambda _cmd, _cwd: _fake_gh_proc(0, stdout=green_release_pr),
        )
        assert rep_sym_feat.ok is True
        by_name_sym = {c.name: c for c in rep_sym_feat.checks}
        assert by_name_sym["branch_target"].status == "PASS"
        assert by_name_sym["ci_checks"].status == "PASS"

        sweep_sym_feat = prepare_sweep(
            repo,
            base_ref=sym_ref,
            include_skills=False,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
        assert {c.name: c for c in sweep_sym_feat.checks}["branch_target"].status == "PASS"

    # On detached HEAD: `prepare_sweep` keeps detached-HEAD `branch_target` PASS for symrefs and `HEAD`
    _git(repo, "checkout", "--detach", "HEAD")
    for det_ref in ("origin/HEAD", "refs/remotes/origin/HEAD", "HEAD"):
        sweep_det = prepare_sweep(
            repo,
            base_ref=det_ref,
            include_skills=False,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
        )
        det_chk = {c.name: c for c in sweep_det.checks}["branch_target"]
        assert det_chk.status == "PASS"
        assert "detached HEAD" in det_chk.detail
