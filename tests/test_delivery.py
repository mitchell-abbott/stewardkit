"""Unit tests for `stewardkit check-delivery` and `stewardkit cleanup`."""

from __future__ import annotations

from collections import namedtuple
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import pytest

from stewardkit.cli import main
from stewardkit.config import (
    load_config,
    user_config_path,
    write_config,
    write_user_config,
)
from stewardkit.delivery import (
    CleanupReport,
    DeliveryCheckReport,
    DeliveryError,
    _resolve_gh_executable,
    check_delivery,
    cleanup_artifacts,
)
from stewardkit.installer import init_repo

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


def _init_git(repo: Path, *, default_branch: str = "main") -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "init", "-b", default_branch, str(repo)],
        check=True,
        capture_output=True,
    )
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "commit.gpgsign", "false")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial")


def _setup_repo(
    tmp_path: Path,
    *,
    delivery_mode: str = "pull-request",
    feature_branch: str = "feat/ship",
) -> tuple[Path, Path]:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    repo = tmp_path / "repo"
    init_repo(
        repo,
        default_branch="main",
        delivery_mode=delivery_mode,
        require_tests_doc_parity=False,
        min_free_disk_gb=0.0,
    )
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("def run() -> int:\n    return 1\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_app.py").write_text("def test_run():\n    assert True\n", encoding="utf-8")
    _init_git(repo, default_branch="main")
    if feature_branch != "main":
        _git(repo, "checkout", "-b", feature_branch)
        (repo / "src" / "app.py").write_text("def run() -> int:\n    return 2\n", encoding="utf-8")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-m", "feature commit")
    return home, repo


def _fake_proc(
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


def test_check_delivery_gates_and_gh_ci_status_rollup(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home, repo = _setup_repo(tmp_path)

    # 1. Clean feature branch + green CheckRun & StatusContext -> PASS
    green_payload = json.dumps(
        {
            "number": 42,
            "state": "OPEN",
            "baseRefName": "main",
            "mergeStateStatus": "CLEAN",
            "statusCheckRollup": [
                {"__typename": "CheckRun", "name": "pytest", "status": "COMPLETED", "conclusion": "SUCCESS"},
                {"__typename": "StatusContext", "context": "ci/lint", "state": "SUCCESS"},
            ],
        }
    )
    rep_green = check_delivery(
        repo,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=lambda _cmd, _cwd: _fake_proc(0, stdout=green_payload),
    )
    assert isinstance(rep_green, DeliveryCheckReport)
    assert rep_green.ok is True
    assert rep_green.pr_number == 42
    assert rep_green.pr_base_ref == "main"
    by_name = {c.name: c for c in rep_green.checks}
    assert by_name["working_tree"].status == "PASS"
    assert by_name["branch_target"].status == "PASS"
    assert by_name["git_hygiene"].status == "PASS"
    assert by_name["ci_checks"].status == "PASS"
    assert "2 passed" in by_name["ci_checks"].detail

    # 2. Failing CheckRun & failing StatusContext -> FAIL
    fail_payload = json.dumps(
        {
            "number": 42,
            "state": "OPEN",
            "baseRefName": "main",
            "mergeStateStatus": "UNSTABLE",
            "statusCheckRollup": [
                {"__typename": "CheckRun", "name": "unit-tests", "status": "COMPLETED", "conclusion": "FAILURE"},
                {"__typename": "StatusContext", "context": "security/scan", "state": "ERROR"},
            ],
        }
    )
    rep_fail_ci = check_delivery(
        repo,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=lambda _cmd, _cwd: _fake_proc(0, stdout=fail_payload),
    )
    assert rep_fail_ci.ok is False
    ci_fail = {c.name: c for c in rep_fail_ci.checks}["ci_checks"]
    assert ci_fail.status == "FAIL"
    assert "unit-tests" in ci_fail.detail
    assert "security/scan" in ci_fail.detail

    # 3. Pending CheckRun (IN_PROGRESS) or pending StatusContext -> FAIL (never merge before checks pass!)
    pending_payload = json.dumps(
        {
            "number": 42,
            "state": "OPEN",
            "baseRefName": "main",
            "mergeStateStatus": "BLOCKED",
            "statusCheckRollup": [
                {"__typename": "CheckRun", "name": "build-linux", "status": "IN_PROGRESS", "conclusion": None},
                {"__typename": "StatusContext", "context": "deploy/preview", "state": "PENDING"},
            ],
        }
    )
    rep_pending = check_delivery(
        repo,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=lambda _cmd, _cwd: _fake_proc(0, stdout=pending_payload),
    )
    assert rep_pending.ok is False
    ci_pend = {c.name: c for c in rep_pending.checks}["ci_checks"]
    assert ci_pend.status == "FAIL"
    assert "build-linux" in ci_pend.detail
    assert "deploy/preview" in ci_pend.detail

    # 3b. CLOSED/MERGED PR, Draft PR, DIRTY/BLOCKED/UNSTABLE, malformed rollup, empty rollup
    for closed_state in ("CLOSED", "MERGED"):
        closed_payload = json.dumps(
            {
                "number": 42,
                "state": closed_state,
                "isDraft": False,
                "baseRefName": "main",
                "mergeStateStatus": "CLEAN",
                "statusCheckRollup": [
                    {"__typename": "CheckRun", "name": "pytest", "status": "COMPLETED", "conclusion": "SUCCESS"},
                ],
            }
        )
        rep_closed = check_delivery(
            repo,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
            gh_runner=lambda _cmd, _cwd, _p=closed_payload: _fake_proc(0, stdout=_p),
        )
        assert rep_closed.ok is False
        ci_closed = {c.name: c for c in rep_closed.checks}["ci_checks"]
        assert ci_closed.status == "FAIL"
        assert "not OPEN" in ci_closed.detail

    for draft_payload_dict in (
        {
            "number": 42,
            "state": "OPEN",
            "isDraft": True,
            "baseRefName": "main",
            "mergeStateStatus": "CLEAN",
            "statusCheckRollup": [
                {"__typename": "CheckRun", "name": "pytest", "status": "COMPLETED", "conclusion": "SUCCESS"},
            ],
        },
        {
            "number": 42,
            "state": "OPEN",
            "isDraft": False,
            "baseRefName": "main",
            "mergeStateStatus": "DRAFT",
            "statusCheckRollup": [
                {"__typename": "CheckRun", "name": "pytest", "status": "COMPLETED", "conclusion": "SUCCESS"},
            ],
        },
    ):
        dp = json.dumps(draft_payload_dict)
        rep_draft = check_delivery(
            repo,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
            gh_runner=lambda _cmd, _cwd, _p=dp: _fake_proc(0, stdout=_p),
        )
        assert rep_draft.ok is False
        ci_draft = {c.name: c for c in rep_draft.checks}["ci_checks"]
        assert ci_draft.status == "FAIL"
        assert "draft" in ci_draft.detail

    for bad_merge_state in ("DIRTY", "UNSTABLE", "BLOCKED"):
        bad_merge_payload = json.dumps(
            {
                "number": 42,
                "state": "OPEN",
                "isDraft": False,
                "baseRefName": "main",
                "mergeStateStatus": bad_merge_state,
                "statusCheckRollup": [
                    {"__typename": "CheckRun", "name": "pytest", "status": "COMPLETED", "conclusion": "SUCCESS"},
                ],
            }
        )
        rep_bm = check_delivery(
            repo,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
            gh_runner=lambda _cmd, _cwd, _p=bad_merge_payload: _fake_proc(0, stdout=_p),
        )
        assert rep_bm.ok is False
        ci_bm = {c.name: c for c in rep_bm.checks}["ci_checks"]
        assert ci_bm.status == "FAIL"
        assert bad_merge_state in ci_bm.detail

    malformed_nonlist = json.dumps(
        {
            "number": 42,
            "state": "OPEN",
            "isDraft": False,
            "baseRefName": "main",
            "mergeStateStatus": "CLEAN",
            "statusCheckRollup": {"not": "a list"},
        }
    )
    rep_ml = check_delivery(
        repo,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=lambda _cmd, _cwd: _fake_proc(0, stdout=malformed_nonlist),
    )
    assert rep_ml.ok is False
    assert {c.name: c for c in rep_ml.checks}["ci_checks"].status == "FAIL"

    malformed_entry = json.dumps(
        {
            "number": 42,
            "state": "OPEN",
            "isDraft": False,
            "baseRefName": "main",
            "mergeStateStatus": "CLEAN",
            "statusCheckRollup": ["not-a-dict"],
        }
    )
    rep_me = check_delivery(
        repo,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=lambda _cmd, _cwd: _fake_proc(0, stdout=malformed_entry),
    )
    assert rep_me.ok is False
    ci_me = {c.name: c for c in rep_me.checks}["ci_checks"]
    assert ci_me.status == "FAIL"
    assert "(malformed status entry)" in ci_me.detail

    empty_clean = json.dumps(
        {
            "number": 42,
            "state": "OPEN",
            "isDraft": False,
            "baseRefName": "main",
            "mergeStateStatus": "CLEAN",
            "statusCheckRollup": [],
        }
    )
    rep_ec = check_delivery(
        repo,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=lambda _cmd, _cwd: _fake_proc(0, stdout=empty_clean),
    )
    assert rep_ec.ok is True
    assert {c.name: c for c in rep_ec.checks}["ci_checks"].status == "WARN"

    for empty_bad_state in ("UNKNOWN", "BEHIND"):
        empty_bad = json.dumps(
            {
                "number": 42,
                "state": "OPEN",
                "isDraft": False,
                "baseRefName": "main",
                "mergeStateStatus": empty_bad_state,
                "statusCheckRollup": [],
            }
        )
        rep_eb = check_delivery(
            repo,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
            gh_runner=lambda _cmd, _cwd, _p=empty_bad: _fake_proc(0, stdout=_p),
        )
        assert rep_eb.ok is False
        assert {c.name: c for c in rep_eb.checks}["ci_checks"].status == "FAIL"

    # 3c. _resolve_gh_executable rejects repo-local gh binaries, never lets them shadow safe PATH
    # entries, and filters empty/CWD PATH entries across POSIX and Windows modes.
    fake_cwd_bin = tmp_path / "fake_repo_cwd"
    fake_cwd_bin.mkdir()
    local_gh = fake_cwd_bin / "gh"
    local_gh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    local_gh_cmd = fake_cwd_bin / "gh.cmd"
    local_gh_cmd.write_text("@echo off\r\nexit /b 0\r\n", encoding="utf-8")
    safe_bin = tmp_path / "safe_bin"
    safe_bin.mkdir()
    safe_gh = safe_bin / "gh"
    safe_gh.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    safe_gh_cmd = safe_bin / "gh.cmd"
    safe_gh_cmd.write_text("@echo off\r\nexit /b 0\r\n", encoding="utf-8")
    if os.name != "nt":
        local_gh.chmod(local_gh.stat().st_mode | stat.S_IXUSR)
        local_gh_cmd.chmod(local_gh_cmd.stat().st_mode | stat.S_IXUSR)
        safe_gh.chmod(safe_gh.stat().st_mode | stat.S_IXUSR)
        safe_gh_cmd.chmod(safe_gh_cmd.stat().st_mode | stat.S_IXUSR)

    # 1. PATH containing ONLY fake_cwd_bin -> returns None (blocks repo-local gh / gh.cmd)
    assert _resolve_gh_executable(fake_cwd_bin, env={"PATH": str(fake_cwd_bin)}) is None
    assert (
        _resolve_gh_executable(
            fake_cwd_bin,
            platform_name="posix",
            env={"PATH": str(fake_cwd_bin)},
        )
        is None
    )
    assert (
        _resolve_gh_executable(
            fake_cwd_bin,
            platform_name="nt",
            env={"PATH": str(fake_cwd_bin)},
        )
        is None
    )

    # 2. Shadowing test (POSIX): fake_cwd_bin before safe_bin -> skips repo-local gh, finds safe_gh
    assert (
        _resolve_gh_executable(
            fake_cwd_bin,
            platform_name="posix",
            env={"PATH": os.pathsep.join([str(fake_cwd_bin), str(safe_bin)])},
        )
        == str(safe_gh.resolve())
    )

    # 3. Shadowing test (platform_name="nt"): skips "", ".", '"."', and fake_cwd_bin -> finds safe_gh_cmd
    assert (
        _resolve_gh_executable(
            fake_cwd_bin,
            platform_name="nt",
            env={
                "PATH": os.pathsep.join(
                    ["", ".", '"."', str(fake_cwd_bin), str(safe_bin)]
                )
            },
        )
        == str(safe_gh_cmd.resolve())
    )
    assert (
        _resolve_gh_executable(
            fake_cwd_bin,
            platform_name="nt",
            env={"PATH": os.pathsep.join([".", '"."', ""])},
        )
        is None
    )

    # 4. Symlink inside safe_bin-like dir pointing into fake_cwd_bin -> skipped (falls through / None)
    link_bin = tmp_path / "link_bin"
    link_bin.mkdir()
    try:
        (link_bin / "gh").symlink_to(local_gh)
        (link_bin / "gh.cmd").symlink_to(local_gh_cmd)
        gh_symlinks_ok = True
    except (OSError, NotImplementedError):
        gh_symlinks_ok = False
    if gh_symlinks_ok:
        expected_safe = safe_gh_cmd if os.name == "nt" else safe_gh
        assert _resolve_gh_executable(fake_cwd_bin, env={"PATH": str(link_bin)}) is None
        assert (
            _resolve_gh_executable(
                fake_cwd_bin,
                env={"PATH": os.pathsep.join([str(link_bin), str(safe_bin)])},
            )
            == str(expected_safe.resolve())
        )
        assert (
            _resolve_gh_executable(
                fake_cwd_bin,
                platform_name="nt",
                env={"PATH": str(link_bin)},
            )
            is None
        )
        assert (
            _resolve_gh_executable(
                fake_cwd_bin,
                platform_name="nt",
                env={"PATH": os.pathsep.join([str(link_bin), str(safe_bin)])},
            )
            == str(safe_gh_cmd.resolve())
        )

    # 4. Base-branch mismatch on green PR -> WARN (ok remains True)
    mismatch_payload = json.dumps(
        {
            "number": 42,
            "state": "OPEN",
            "baseRefName": "release/next",
            "mergeStateStatus": "CLEAN",
            "statusCheckRollup": [
                {"__typename": "CheckRun", "name": "pytest", "status": "COMPLETED", "conclusion": "SUCCESS"},
            ],
        }
    )
    rep_mismatch = check_delivery(
        repo,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=lambda _cmd, _cwd: _fake_proc(0, stdout=mismatch_payload),
    )
    assert rep_mismatch.ok is True
    ci_mis = {c.name: c for c in rep_mismatch.checks}["ci_checks"]
    assert ci_mis.status == "WARN"
    assert "release/next" in ci_mis.detail

    # 5. Missing gh CLI, no open PR, invalid JSON, timeout -> WARN
    rep_no_gh = check_delivery(
        repo,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=lambda _cmd, _cwd: None,
    )
    assert rep_no_gh.ok is True
    assert {c.name: c for c in rep_no_gh.checks}["ci_checks"].status == "WARN"

    rep_no_pr = check_delivery(
        repo,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=lambda _cmd, _cwd: _fake_proc(1, stderr="no pull requests found for branch"),
    )
    assert rep_no_pr.ok is True
    ci_nopr = {c.name: c for c in rep_no_pr.checks}["ci_checks"]
    assert ci_nopr.status == "WARN"
    assert "no open PR found" in ci_nopr.detail

    rep_bad_json = check_delivery(
        repo,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=lambda _cmd, _cwd: _fake_proc(0, stdout="{not valid json"),
    )
    assert rep_bad_json.ok is True
    assert {c.name: c for c in rep_bad_json.checks}["ci_checks"].status == "WARN"

    def _raise_timeout(_cmd: object, _cwd: Path) -> None:
        raise subprocess.TimeoutExpired(cmd=["gh"], timeout=15)

    rep_timeout = check_delivery(
        repo,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=_raise_timeout,
    )
    assert rep_timeout.ok is True
    assert {c.name: c for c in rep_timeout.checks}["ci_checks"].status == "WARN"

    # 6. --skip-ci -> PASS without calling gh
    called = False

    def _should_not_run(_cmd: object, _cwd: Path) -> subprocess.CompletedProcess[str]:
        nonlocal called
        called = True
        return _fake_proc(0, stdout=green_payload)

    rep_skip = check_delivery(
        repo,
        skip_ci=True,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=_should_not_run,
    )
    assert rep_skip.ok is True
    assert called is False
    assert "skipped via --skip-ci" in {c.name: c for c in rep_skip.checks}["ci_checks"].detail

    # 7. CLI check-delivery --skip-ci --json & human output
    rc_json = main(["check-delivery", str(repo), "--skip-ci", "--home", str(home), "--json"])
    assert rc_json == 0
    cli_payload = json.loads(capsys.readouterr().out)
    assert cli_payload["ok"] is True
    assert cli_payload["delivery_mode"] == "pull-request"

    rc_human = main(["check-delivery", str(repo), "--skip-ci", "--home", str(home)])
    assert rc_human == 0
    assert "working_tree" in capsys.readouterr().out

    # 8. Dirty working tree -> FAIL
    (repo / "untracked.tmp").write_text("dirty\n", encoding="utf-8")
    rep_dirty = check_delivery(repo, skip_ci=True, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert rep_dirty.ok is False
    assert {c.name: c for c in rep_dirty.checks}["working_tree"].status == "FAIL"
    (repo / "untracked.tmp").unlink()

    # 9. Blocked staged glob (.env) -> FAIL git_hygiene
    (repo / ".env").write_text("SECRET=1\n", encoding="utf-8")
    _git(repo, "add", ".env")
    rep_blocked = check_delivery(repo, skip_ci=True, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert rep_blocked.ok is False
    assert {c.name: c for c in rep_blocked.checks}["git_hygiene"].status == "FAIL"
    _git(repo, "reset", "HEAD", "--", ".env")
    (repo / ".env").unlink()

    # 10. Default branch and detached HEAD -> FAIL branch_target
    _git(repo, "checkout", "main")
    rep_main = check_delivery(repo, skip_ci=True, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert rep_main.ok is False
    assert {c.name: c for c in rep_main.checks}["branch_target"].status == "FAIL"

    head_sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "--detach", head_sha)
    rep_detached = check_delivery(repo, skip_ci=True, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert rep_detached.ok is False
    assert {c.name: c for c in rep_detached.checks}["branch_target"].status == "FAIL"
    assert "detached HEAD" in {c.name: c for c in rep_detached.checks}["branch_target"].detail
    _git(repo, "checkout", "feat/ship")

    # 11. direct-merge skips CI check cleanly
    cfg = load_config(repo)
    cfg.git.delivery_mode = "direct-merge"
    write_config(repo, cfg)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "switch to direct-merge")
    rep_direct = check_delivery(
        repo,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=_should_not_run,
    )
    assert rep_direct.ok is True
    assert called is False
    assert "direct-merge" in {c.name: c for c in rep_direct.checks}["ci_checks"].detail

    # 12. Global Mode works cleanly; Excluded Mode and non-git fail closed
    g_repo = tmp_path / "global_repo"
    g_repo.mkdir()
    (g_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    _init_git(g_repo, default_branch="main")
    _git(g_repo, "checkout", "-b", "feat/global")
    (g_repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    _git(g_repo, "add", "-A")
    _git(g_repo, "commit", "-m", "global change")

    rep_global = check_delivery(g_repo, skip_ci=True, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert rep_global.ok is True
    assert rep_global.mode == "global"

    excl_home = tmp_path / "excl_home"
    write_user_config(user_config_path(home=excl_home), exclude_paths=[str(g_repo)])
    with pytest.raises(DeliveryError, match="excluded"):
        check_delivery(g_repo, skip_ci=True, home_dir=excl_home)

    non_git = tmp_path / "not_git"
    non_git.mkdir()
    with pytest.raises(DeliveryError, match="not a git repository"):
        check_delivery(non_git, skip_ci=True, home_dir=home)


def test_cleanup_artifacts_allowlist_dry_run_and_symlink_safety(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    repo = tmp_path / "repo"
    repo.mkdir()
    scratch = tmp_path / "scratch"
    scratch.mkdir()

    # Protected user files in repo and scratch (MUST NEVER be deleted)
    (repo / "src").mkdir()
    (repo / "src" / "main.py").write_text("print('keep')\n", encoding="utf-8")
    (repo / "docs").mkdir()
    (repo / "docs" / "notes.md").write_text("# Keep\n", encoding="utf-8")
    (scratch / "important_user_file.txt").write_text("do not touch\n", encoding="utf-8")

    # Allowlisted ephemeral artifacts inside repo (including nested dirs for POSIX dir_fd cleanup)
    pytest_cache = repo / ".pytest_cache"
    (pytest_cache / "v" / "cache" / "deep").mkdir(parents=True)
    (pytest_cache / "v" / "cache" / "lastfailed").write_text("{}", encoding="utf-8")
    (pytest_cache / "v" / "cache" / "deep" / "leaf.txt").write_text("leaf\n", encoding="utf-8")
    tmp_pytest_dir = repo / "tmp_pytest_run1"
    tmp_pytest_dir.mkdir()
    (tmp_pytest_dir / "log.txt").write_text("temp\n", encoding="utf-8")
    sk_tmp_file = repo / ".stewardkit-tmp-123"
    sk_tmp_file.write_text("temp\n", encoding="utf-8")

    # Allowlisted ephemeral artifacts inside scratch
    (scratch / "pytest_run1").mkdir()
    (scratch / "pytest_run1" / "out.txt").write_text("x\n", encoding="utf-8")
    (scratch / "handoff_pr3.md").write_text("# bundle\n", encoding="utf-8")
    (scratch / "sk_xdg_dir").mkdir()
    (scratch / "sk_xdg_dir" / "cfg").write_text("y\n", encoding="utf-8")
    (scratch / "xdg_temp").mkdir()
    (scratch / "pr3_body.md").write_text("# PR body\n", encoding="utf-8")

    # Symlink safety fixtures (target outside repo & scratch MUST survive completely intact!)
    outside_target = tmp_path / "outside_precious"
    outside_target.mkdir()
    (outside_target / "precious.txt").write_text("MUST SURVIVE\n", encoding="utf-8")

    symlinks_supported = False
    try:
        # 1. Top-level allowlisted symlink inside repo -> refused & skipped
        (repo / "pytest-of-symlink").symlink_to(outside_target)
        # 2. Top-level allowlisted symlink inside scratch -> refused & skipped
        (scratch / "sk_symlink_escape").symlink_to(outside_target)
        # 3. Nested symlink INSIDE a real allowlisted dir -> link unlinked, target untouched!
        (tmp_pytest_dir / "nested_link").symlink_to(outside_target)
        symlinks_supported = True
    except (OSError, NotImplementedError):
        symlinks_supported = False

    # Dry-run: matches everything on allowlist, deletes NOTHING
    dry_report = cleanup_artifacts(repo, scratch_dir=scratch, dry_run=True, home_dir=home)
    assert isinstance(dry_report, CleanupReport)
    assert dry_report.ok is True
    assert dry_report.dry_run is True
    assert dry_report.removed_count == 0
    assert pytest_cache.exists()
    assert tmp_pytest_dir.exists()
    assert (scratch / "handoff_pr3.md").exists()
    would_remove_names = {
        item.path.name for item in dry_report.items if item.action == "would_remove"
    }
    assert ".pytest_cache" in would_remove_names
    assert "tmp_pytest_run1" in would_remove_names
    assert ".stewardkit-tmp-123" in would_remove_names
    assert "handoff_pr3.md" in would_remove_names
    assert "pr3_body.md" in would_remove_names
    if symlinks_supported:
        skipped_names = {item.path.name for item in dry_report.items if item.action == "skipped"}
        assert "pytest-of-symlink" in skipped_names
        assert "sk_symlink_escape" in skipped_names

    # Live cleanup via CLI --json
    rc = main(
        [
            "cleanup",
            str(repo),
            "--scratch",
            str(scratch),
            "--home",
            str(home),
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["dry_run"] is False
    assert payload["removed_count"] == 8  # 3 in repo + 5 in scratch

    # Allowlisted real artifacts are gone
    assert not pytest_cache.exists()
    assert not tmp_pytest_dir.exists()
    assert not sk_tmp_file.exists()
    assert not (scratch / "pytest_run1").exists()
    assert not (scratch / "handoff_pr3.md").exists()
    assert not (scratch / "sk_xdg_dir").exists()
    assert not (scratch / "xdg_temp").exists()
    assert not (scratch / "pr3_body.md").exists()

    # Non-allowlisted files MUST remain untouched
    assert (repo / "src" / "main.py").is_file()
    assert (repo / "docs" / "notes.md").is_file()
    assert (scratch / "important_user_file.txt").is_file()

    # Top-level symlinks were refused (untouched), and outside_target is completely intact
    if symlinks_supported:
        assert (repo / "pytest-of-symlink").is_symlink()
        assert (scratch / "sk_symlink_escape").is_symlink()
        assert (outside_target / "precious.txt").read_text(encoding="utf-8") == "MUST SURVIVE\n"

    # Human table output when nothing remains
    rc_empty = main(["cleanup", str(repo), "--scratch", str(scratch), "--home", str(home)])
    assert rc_empty == 0
    out_empty = capsys.readouterr().out
    assert "cleanup" in out_empty or "skipped" in out_empty

    # Dangerous scratch roots MUST be refused (including shared temp roots & ancestors of home)
    for dangerous in (repo, tmp_path, home, Path(tmp_path.anchor), Path(tempfile.gettempdir())):
        with pytest.raises(DeliveryError, match="unsafe scratch root"):
            cleanup_artifacts(repo, scratch_dir=dangerous, home_dir=home)

    if os.name != "nt" and Path("/tmp").is_dir():
        with pytest.raises(DeliveryError, match="unsafe scratch root"):
            cleanup_artifacts(repo, scratch_dir=Path("/tmp").resolve(), home_dir=home)

    # Ancestor of home MUST be refused even when repo is outside that ancestor
    users_dir = tmp_path / "users_parent"
    nested_home = users_dir / "alice"
    nested_home.mkdir(parents=True)
    external_repo = tmp_path / "external_repo"
    external_repo.mkdir()
    with pytest.raises(DeliveryError, match="unsafe scratch root"):
        cleanup_artifacts(external_repo, scratch_dir=users_dir, home_dir=nested_home)

    # Parent traversal '..' in --scratch MUST be refused before symlink/resolve checks
    (scratch / "sub").mkdir(exist_ok=True)
    with pytest.raises(DeliveryError, match="parent traversal"):
        cleanup_artifacts(repo, scratch_dir=str(scratch / "sub" / ".."), home_dir=home)

    if symlinks_supported:
        symlink_scratch = tmp_path / "scratch_link"
        symlink_scratch.symlink_to(scratch)
        with pytest.raises(DeliveryError, match="symlink or junction scratch"):
            cleanup_artifacts(repo, scratch_dir=symlink_scratch, home_dir=home)
        with pytest.raises(DeliveryError, match="parent traversal"):
            cleanup_artifacts(repo, scratch_dir=str(symlink_scratch / "sub" / ".."), home_dir=home)
