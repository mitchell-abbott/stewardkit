"""Unit tests for `stewardkit.scaffold_ci`, `stewardkit scaffold-ci`, and `init --scaffold-ci`."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
from types import SimpleNamespace

import pytest

from stewardkit import config as config_mod
from stewardkit import scaffold_ci as scaffold_ci_mod
from stewardkit.cli import main
from stewardkit.config import (
    CONFIG_FILENAME,
    ConfigError,
    WorkflowConfig,
    assert_contained_path,
    resolve_path_strict_cycles,
)
from stewardkit.installer import init_repo
from stewardkit.scaffold_ci import (
    CI_WORKFLOW_REL,
    PINNED_CHECKOUT_ACTION,
    PINNED_SETUP_UV_ACTION,
    SYNC_NITS_WORKFLOW_REL,
    ScaffoldCIError,
    _MAX_WORKFLOW_READ_BYTES,
    _read_regular_bytes_bounded,
    _validate_nits_dir_for_workflow,
    render_sync_nits_workflow,
    scaffold_ci,
    validate_workflow_branch,
)

_PINNED_SHA_USES_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}(?:\s+#.*)?$")


def _extract_uses_values(workflow_text: str) -> list[str]:
    values: list[str] = []
    for raw_line in workflow_text.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("uses:"):
            values.append(stripped[len("uses:") :].strip())
    return values


def _extract_run_blocks(workflow_text: str) -> list[tuple[bool, str]]:
    """Return `(is_multiline, script_text)` tuples for every `run:` entry in a workflow."""
    blocks: list[tuple[bool, str]] = []
    lines = workflow_text.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        match = re.match(r"^(\s*)run:\s*(.*)$", line)
        if not match:
            idx += 1
            continue
        base_indent = len(match.group(1))
        rest = match.group(2).strip()
        if rest in {"|", "|-", "|+"}:
            idx += 1
            body_lines: list[str] = []
            body_indent: int | None = None
            while idx < len(lines):
                nxt = lines[idx]
                if not nxt.strip():
                    body_lines.append("")
                    idx += 1
                    continue
                cur_indent = len(nxt) - len(nxt.lstrip(" "))
                if cur_indent <= base_indent:
                    break
                if body_indent is None:
                    body_indent = cur_indent
                body_lines.append(nxt[body_indent:] if len(nxt) >= body_indent else nxt.lstrip())
                idx += 1
            blocks.append((True, "\n".join(body_lines) + "\n"))
        else:
            blocks.append((False, rest))
            idx += 1
    return blocks


def _assert_workflow_hardened(workflow_text: str) -> None:
    uses_vals = _extract_uses_values(workflow_text)
    assert len(uses_vals) >= 2
    for uses_val in uses_vals:
        assert _PINNED_SHA_USES_RE.fullmatch(uses_val), f"unpinned uses: {uses_val!r}"
    assert "persist-credentials: false" in workflow_text

    run_blocks = _extract_run_blocks(workflow_text)
    assert run_blocks, "expected at least one run: step"
    bash_bin = shutil.which("bash")
    for is_multiline, script in run_blocks:
        assert "${{" not in script, f"expression interpolation inside run: {script!r}"
        if is_multiline and bash_bin:
            proc = subprocess.run(
                [bash_bin, "-n"],
                input=script,
                text=True,
                capture_output=True,
                check=False,
            )
            assert proc.returncode == 0, f"bash -n failed: {proc.stderr}"

    ruby_bin = shutil.which("ruby")
    if ruby_bin:
        proc = subprocess.run(
            [ruby_bin, "-ryaml", "-e", "YAML.safe_load(STDIN.read)"],
            input=workflow_text,
            text=True,
            capture_output=True,
            check=False,
        )
        assert proc.returncode == 0, f"YAML parse failed: {proc.stderr}"


def test_scaffold_ci_default_workflow_security_and_structure(tmp_path: Path) -> None:
    strict_repo = tmp_path / "strict_repo"
    init_repo(strict_repo, profile="strict", harnesses=["claude"], default_branch="release/next")

    strict_report = scaffold_ci(strict_repo)
    assert strict_report.ok is True
    assert strict_report.base_branch == "release/next"
    assert len(strict_report.actions) == 1
    assert strict_report.actions[0].rel_path == CI_WORKFLOW_REL
    assert strict_report.actions[0].status == "created"

    strict_wf_path = strict_repo / CI_WORKFLOW_REL
    assert strict_wf_path.is_file()
    assert not (strict_repo / SYNC_NITS_WORKFLOW_REL).exists()

    strict_text = strict_wf_path.read_text(encoding="utf-8")
    _assert_workflow_hardened(strict_text)
    assert "name: StewardKit Checks" in strict_text
    assert 'branches: ["release/next"]' in strict_text
    assert "permissions:\n  contents: read\n" in strict_text
    assert "issues: write" not in strict_text
    assert (
        "cancel-in-progress: ${{ github.ref != 'refs/heads/release/next' }}" in strict_text
    )
    assert f"uses: {PINNED_CHECKOUT_ACTION}" in strict_text
    assert f"uses: {PINNED_SETUP_UV_ACTION}" in strict_text
    assert "fetch-depth: 0" not in strict_text
    assert "uvx stewardkit sync --check --json" in strict_text
    assert "uvx stewardkit doctor --allow-missing-specialists --json" in strict_text
    assert "uvx stewardkit check-tests --json" in strict_text
    assert "--doc-readers-only" not in strict_text

    # Standard profile: require_tests_doc_parity=False, check_doc_readers=True -> --doc-readers-only.
    std_repo = tmp_path / "standard_repo"
    init_repo(std_repo, profile="standard", harnesses=["claude"])

    std_report = scaffold_ci(std_repo)
    assert std_report.ok is True
    assert std_report.base_branch == "main"
    std_text = (std_repo / CI_WORKFLOW_REL).read_text(encoding="utf-8")
    _assert_workflow_hardened(std_text)
    assert 'branches: ["main"]' in std_text
    assert "uvx stewardkit check-tests --doc-readers-only --json" in std_text
    assert "run: uvx stewardkit check-tests --json" not in std_text


def test_scaffold_ci_with_check_bar_and_sync_nits_options(tmp_path: Path) -> None:
    repo = tmp_path / "full_opts_repo"
    init_repo(
        repo,
        profile="standard",
        harnesses=["claude"],
        default_branch="main",
        nits_dir="custom/nits-log",
    )

    report = scaffold_ci(
        repo,
        with_check_bar=True,
        with_sync_nits=True,
        base_branch="release/v2",
    )
    assert report.ok is True
    assert report.base_branch == "release/v2"
    assert [a.rel_path for a in report.actions] == [CI_WORKFLOW_REL, SYNC_NITS_WORKFLOW_REL]
    assert all(a.status == "created" for a in report.actions)

    ci_text = (repo / CI_WORKFLOW_REL).read_text(encoding="utf-8")
    _assert_workflow_hardened(ci_text)
    assert "fetch-depth: 0" in ci_text
    assert "PR_BASE_REF: ${{ github.event.pull_request.base.ref }}" in ci_text
    assert 'DEFAULT_BASE_REF: "release/v2"' in ci_text
    assert 'BASE_BRANCH="${PR_BASE_REF:-$DEFAULT_BASE_REF}"' in ci_text
    assert 'uvx stewardkit check-bar --base "origin/${BASE_BRANCH}" --json' in ci_text
    # Parity is off and check-bar already covers doc_readers, so no duplicate step.
    assert "--doc-readers-only" not in ci_text

    nits_text = (repo / SYNC_NITS_WORKFLOW_REL).read_text(encoding="utf-8")
    _assert_workflow_hardened(nits_text)
    assert "name: Sync Nits to Issues" in nits_text
    assert 'branches: ["release/v2"]' in nits_text
    assert 'paths: ["custom/nits-log/**"]' in nits_text
    assert "permissions:\n  contents: read\n  issues: write\n" in nits_text
    assert "group: stewardkit-sync-nits" in nits_text
    assert "cancel-in-progress: false" in nits_text
    assert "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/release/v2'" in nits_text
    assert (
        "github.event.pull_request.merged == true && "
        "github.event.pull_request.head.repo.full_name == github.repository"
    ) in nits_text
    assert "GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}" in nits_text
    assert "INPUT_BACKFILL_CLOSED: ${{ inputs.backfill_closed }}" in nits_text
    assert "INPUT_DRY_RUN: ${{ inputs.dry_run }}" in nits_text
    assert 'uvx stewardkit "${args[@]}"' in nits_text
    assert "enable-cache: false" in nits_text
    assert "enable-cache: true" not in nits_text
    assert "enable-cache: true" in ci_text

    # Disabled docs.nits_dir ("") must fail closed before writing anything.
    no_nits_repo = tmp_path / "no_nits_repo"
    init_repo(no_nits_repo, profile="standard", harnesses=["claude"], nits_dir="")
    with pytest.raises(ScaffoldCIError, match="nits_dir"):
        scaffold_ci(no_nits_repo, with_sync_nits=True)
    assert not (no_nits_repo / ".github" / "workflows").exists()


def test_scaffold_ci_idempotency_dry_run_and_force_overwrite(tmp_path: Path) -> None:
    repo = tmp_path / "idem_repo"
    init_repo(repo, profile="standard", harnesses=["claude"])

    # Dry-run creates no files or directories.
    dry = scaffold_ci(repo, with_sync_nits=True, dry_run=True)
    assert dry.dry_run is True
    assert [a.status for a in dry.actions] == ["created", "created"]
    assert not (repo / ".github" / "workflows").exists()

    # First real run creates workflows.
    first = scaffold_ci(repo, with_sync_nits=True)
    assert [a.status for a in first.actions] == ["created", "created"]
    ci_path = repo / CI_WORKFLOW_REL
    original_ci = ci_path.read_text(encoding="utf-8")

    # Second run is idempotent -> unchanged.
    second = scaffold_ci(repo, with_sync_nits=True)
    assert [a.status for a in second.actions] == ["unchanged", "unchanged"]
    assert all(a.detail == "up to date" for a in second.actions)

    # Windows CRLF checkout of unmodified workflow is also recognized as unchanged (never skipped).
    crlf_ci_bytes = original_ci.replace("\n", "\r\n").encode("utf-8")
    ci_path.write_bytes(crlf_ci_bytes)
    crlf_check = scaffold_ci(repo, with_sync_nits=True)
    assert [a.status for a in crlf_check.actions] == ["unchanged", "unchanged"]
    assert ci_path.read_bytes() == crlf_ci_bytes

    # Custom user edit without --force -> skipped without overwriting.
    custom_content = "# user customized workflow\n"
    ci_path.write_text(custom_content, encoding="utf-8")
    skipped = scaffold_ci(repo, with_sync_nits=True)
    assert skipped.actions[0].status == "skipped"
    assert "force" in skipped.actions[0].detail
    assert skipped.actions[1].status == "unchanged"
    assert ci_path.read_text(encoding="utf-8") == custom_content

    # Dry-run with --force reports updated but does not modify file.
    dry_force = scaffold_ci(repo, with_sync_nits=True, force=True, dry_run=True)
    assert dry_force.actions[0].status == "updated"
    assert ci_path.read_text(encoding="utf-8") == custom_content

    # Real run with --force overwrites cleanly.
    forced = scaffold_ci(repo, with_sync_nits=True, force=True)
    assert forced.actions[0].status == "updated"
    assert forced.actions[0].detail == "overwritten via --force"
    assert forced.actions[1].status == "unchanged"
    assert ci_path.read_text(encoding="utf-8") == original_ci


def test_scaffold_ci_validates_branch_project_mode_and_symlink_containment(tmp_path: Path) -> None:
    bad_branches = [
        "",
        "   ",
        "-leading-dash",
        "main branch",
        "main\ninjected: true",
        'main"',
        "main'",
        "${{ github.ref }}",
        "release/..evil",
        "release//double",
        "/leading-slash",
        "trailing-slash/",
        ".hidden",
        "release/.hidden",
        "trailing-dot.",
        "main.lock",
        "a.lock/b",
        "main@{0}",
    ]
    for bad in bad_branches:
        with pytest.raises(ScaffoldCIError):
            validate_workflow_branch(bad)

    # Valid branch names pass cleanly.
    assert validate_workflow_branch("main") == "main"
    assert validate_workflow_branch("release/next") == "release/next"
    assert validate_workflow_branch("release/v1.2_rc-1") == "release/v1.2_rc-1"

    # Global Mode (no .stewardkit.toml) fails closed without touching disk.
    global_repo = tmp_path / "global_only"
    global_repo.mkdir()
    with pytest.raises(ScaffoldCIError, match="Project Mode"):
        scaffold_ci(global_repo)
    assert not (global_repo / ".github").exists()

    # API-level Project Mode enforcement (SEC-L-2): explicit non-project cfg rejected.
    for non_project_mode in ("global", "excluded"):
        for dry_run_flag in (False, True):
            with pytest.raises(ScaffoldCIError, match="Project Mode"):
                scaffold_ci(
                    global_repo,
                    dry_run=dry_run_flag,
                    cfg=WorkflowConfig(mode=non_project_mode),
                )
    assert not (global_repo / ".github").exists()

    with pytest.raises(ScaffoldCIError, match="WorkflowConfig"):
        scaffold_ci(global_repo, cfg="not-a-config")  # type: ignore[arg-type]

    # Workflow path existing as a directory fails closed (runs before any symlink skip).
    repo_dir_leaf = tmp_path / "repo_dir_leaf"
    init_repo(repo_dir_leaf, harnesses=["claude"])
    (repo_dir_leaf / CI_WORKFLOW_REL).mkdir(parents=True)
    with pytest.raises(ScaffoldCIError, match="not a regular file"):
        scaffold_ci(repo_dir_leaf, force=True)

    outside = tmp_path / "outside_target"
    outside.mkdir()
    sentinel = outside / "sentinel.yml"
    sentinel.write_text("UNTOUCHED\n", encoding="utf-8")

    # 1. Symlinked .github directory rejected even under dry_run and force.
    repo_gh_link = tmp_path / "repo_gh_link"
    init_repo(repo_gh_link, harnesses=["claude"])
    gh_link = repo_gh_link / ".github"
    try:
        gh_link.symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"symlinks unavailable in this environment: {exc}")

    for dry_run_flag in (True, False):
        for force_flag in (False, True):
            with pytest.raises(ScaffoldCIError, match="symlink"):
                scaffold_ci(repo_gh_link, dry_run=dry_run_flag, force=force_flag)
    assert not (outside / "workflows").exists()

    # 2. Symlinked .github/workflows directory rejected even under dry_run and force.
    repo_wf_link = tmp_path / "repo_wf_link"
    init_repo(repo_wf_link, harnesses=["claude"])
    (repo_wf_link / ".github").mkdir(exist_ok=True)
    (repo_wf_link / ".github" / "workflows").symlink_to(outside, target_is_directory=True)
    for dry_run_flag in (True, False):
        for force_flag in (False, True):
            with pytest.raises(ScaffoldCIError, match="symlink"):
                scaffold_ci(repo_wf_link, dry_run=dry_run_flag, force=force_flag)
    assert not (outside / "stewardkit-ci.yml").exists()

    # 3. Symlinked workflow leaf file rejected even under dry_run and force.
    repo_file_link = tmp_path / "repo_file_link"
    init_repo(repo_file_link, harnesses=["claude"])
    wf_dir = repo_file_link / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    (wf_dir / "stewardkit-ci.yml").symlink_to(sentinel)
    for dry_run_flag in (True, False):
        for force_flag in (False, True):
            with pytest.raises(ScaffoldCIError, match="symlink"):
                scaffold_ci(repo_file_link, dry_run=dry_run_flag, force=force_flag)
    assert sentinel.read_text(encoding="utf-8") == "UNTOUCHED\n"


def test_init_with_scaffold_ci_and_cli_table_json_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. `stewardkit init --scaffold-ci --dry-run --json` previews without writing.
    dry_repo = tmp_path / "init_dry_repo"
    rc = main(
        [
            "init",
            str(dry_repo),
            "--harnesses",
            "claude",
            "--scaffold-ci",
            "--dry-run",
            "--json",
        ]
    )
    assert rc == 0
    dry_payload = json.loads(capsys.readouterr().out)
    assert dry_payload["ok"] is True
    assert dry_payload["dry_run"] is True
    assert CI_WORKFLOW_REL in dry_payload["scaffolded"]
    assert not dry_repo.exists()

    # 2. `stewardkit init --scaffold-ci` writes config, harness rules, and CI workflow.
    init_target = tmp_path / "init_real_repo"
    rc = main(
        [
            "init",
            str(init_target),
            "--harnesses",
            "claude",
            "--default-branch",
            "develop",
            "--scaffold-ci",
        ]
    )
    assert rc == 0
    out_init = capsys.readouterr().out
    assert CI_WORKFLOW_REL in out_init
    assert (init_target / CONFIG_FILENAME).is_file()
    ci_file = init_target / CI_WORKFLOW_REL
    assert ci_file.is_file()
    assert 'branches: ["develop"]' in ci_file.read_text(encoding="utf-8")

    # 3. `init --scaffold-ci` fails closed BEFORE writing .stewardkit.toml on oversized workflow (N2).
    oversized_init_repo = tmp_path / "init_oversized_wf_repo"
    oversized_wf = oversized_init_repo / CI_WORKFLOW_REL
    oversized_wf.parent.mkdir(parents=True)
    oversized_wf.write_bytes(b"x" * (_MAX_WORKFLOW_READ_BYTES + 1))
    with pytest.raises(ScaffoldCIError, match="unable to read existing workflow"):
        init_repo(oversized_init_repo, harnesses=["claude"], scaffold_ci=True, force=True)
    assert not (oversized_init_repo / CONFIG_FILENAME).exists()

    # 4. `stewardkit scaffold-ci` CLI human table and --json outputs + exit codes 0/1
    #    (runs before any symlink skip so Windows without symlink privilege still executes these).
    cli_repo = tmp_path / "cli_scaffold_repo"
    init_repo(cli_repo, harnesses=["claude"], default_branch="main")

    rc_table = main(["scaffold-ci", str(cli_repo), "--with-check-bar", "--with-sync-nits"])
    assert rc_table == 0
    table_out = capsys.readouterr().out
    assert "PASS" in table_out
    assert CI_WORKFLOW_REL in table_out
    assert SYNC_NITS_WORKFLOW_REL in table_out

    rc_json = main(
        [
            "scaffold-ci",
            str(cli_repo),
            "--with-check-bar",
            "--with-sync-nits",
            "--json",
        ]
    )
    assert rc_json == 0
    json_payload = json.loads(capsys.readouterr().out)
    assert json_payload["ok"] is True
    assert json_payload["repo"] == str(cli_repo.resolve())
    assert json_payload["base_branch"] == "main"
    assert json_payload["dry_run"] is False
    assert json_payload["force"] is False
    assert len(json_payload["actions"]) == 2
    assert json_payload["actions"][0]["path"] == CI_WORKFLOW_REL
    assert json_payload["actions"][0]["action"] == "unchanged"
    assert isinstance(json_payload["actions"][0]["byte_size"], int)
    assert json_payload["actions"][0]["detail"] == "up to date"

    # Error exit code 1 (JSON and human stderr) on invalid --base-branch.
    rc_bad_json = main(["scaffold-ci", str(cli_repo), "--base-branch", "bad..branch", "--json"])
    assert rc_bad_json == 1
    bad_payload = json.loads(capsys.readouterr().out)
    assert bad_payload["ok"] is False
    assert "invalid workflow base branch" in bad_payload["error"]

    rc_bad_text = main(["scaffold-ci", str(cli_repo), "--base-branch", "bad branch"])
    assert rc_bad_text == 1
    captured_bad = capsys.readouterr()
    assert "FAIL" in captured_bad.err
    assert "scaffold-ci" in captured_bad.err

    # 5. `init --scaffold-ci` fails closed BEFORE writing .stewardkit.toml on symlinked .github/workflows.
    outside = tmp_path / "outside_init"
    outside.mkdir()
    sym_repo = tmp_path / "init_symlink_repo"
    (sym_repo / ".github").mkdir(parents=True)
    try:
        (sym_repo / ".github" / "workflows").symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"symlinks unavailable in this environment: {exc}")

    rc_sym = main(["init", str(sym_repo), "--harnesses", "claude", "--scaffold-ci", "--json"])
    assert rc_sym == 1
    err_sym = json.loads(capsys.readouterr().out)
    assert err_sym["ok"] is False
    assert "symlink" in err_sym["error"].lower()
    assert not (sym_repo / CONFIG_FILENAME).exists()
    assert not (outside / "stewardkit-ci.yml").exists()


def test_scaffold_ci_validates_nits_dir_and_bounded_regular_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Strict docs.nits_dir validation (CR-1 + SEC-M-1).
    invalid_nits_dirs = [
        "/etc/nits",
        r"\\server\share\nits",
        "C:/nits",
        "C:nits",
        "foo:bar",
        ".",
        "./docs/nits",
        "docs/./nits",
        "docs//nits",
        "//",
        "docs/*",
        "docs/?",
        "docs/a+b",
        "!docs/nits",
        "docs/[a]",
        "docs/${{ github.ref }}",
        "\tdocs/nits",
        "docs/nits\x1b",
        "docs/nits\x7f",
        "docs/nits\x85",
        "docs/nits\u2028",
        "docs/nits\u2029",
    ]
    base_repo = tmp_path / "nits_validation_repo"
    base_repo.mkdir()
    for bad_dir in invalid_nits_dirs:
        bad_cfg = WorkflowConfig(mode="project")
        bad_cfg.docs.nits_dir = bad_dir
        with pytest.raises(ScaffoldCIError, match="nits_dir"):
            _validate_nits_dir_for_workflow(bad_cfg)
        with pytest.raises(ScaffoldCIError, match="nits_dir"):
            render_sync_nits_workflow(bad_cfg, base_branch="main")
        with pytest.raises(ScaffoldCIError, match="nits_dir"):
            scaffold_ci(base_repo, with_sync_nits=True, cfg=bad_cfg)
    assert not (base_repo / ".github").exists()

    valid_cases = [
        ("docs/nits", "docs/nits"),
        ("custom/nits-log", "custom/nits-log"),
        ("docs/nits/", "docs/nits"),
    ]
    for raw_dir, expected in valid_cases:
        ok_cfg = WorkflowConfig(mode="project")
        ok_cfg.docs.nits_dir = raw_dir
        assert _validate_nits_dir_for_workflow(ok_cfg) == expected
        rendered = render_sync_nits_workflow(ok_cfg, base_branch="main")
        assert f'paths: ["{expected}/**"]' in rendered

    # 2. Bounded regular-file reader rejects oversized workflows (SEC-M-2).
    big_repo = tmp_path / "oversized_wf_repo"
    init_repo(big_repo, harnesses=["claude"])
    big_wf = big_repo / CI_WORKFLOW_REL
    big_wf.parent.mkdir(parents=True, exist_ok=True)
    big_wf.write_bytes(b"a" * (_MAX_WORKFLOW_READ_BYTES + 1))

    for dry_run_flag in (True, False):
        for force_flag in (False, True):
            with pytest.raises(ScaffoldCIError, match="unable to read existing workflow"):
                scaffold_ci(big_repo, dry_run=dry_run_flag, force=force_flag)

    # Also test chunked streaming overflow when fstat reports st_size=0.
    stream_file = tmp_path / "stream_overflow.yml"
    stream_file.write_bytes(b"z" * 128)
    real_fstat = os.fstat

    def _zero_size_fstat(fd: int) -> object:
        st = real_fstat(fd)
        return SimpleNamespace(st_mode=st.st_mode, st_size=0)

    monkeypatch.setattr(scaffold_ci_mod.os, "fstat", _zero_size_fstat)
    with pytest.raises(OSError) as stream_exc:
        _read_regular_bytes_bounded(stream_file, max_bytes=64)
    assert stream_exc.value.errno == errno.EFBIG
    monkeypatch.undo()

    # 3. Cross-platform mocked os.fstat returning S_IFIFO rejected fail-closed.
    fifo_mock_repo = tmp_path / "fifo_mock_repo"
    init_repo(fifo_mock_repo, harnesses=["claude"])
    mock_wf = fifo_mock_repo / CI_WORKFLOW_REL
    mock_wf.parent.mkdir(parents=True, exist_ok=True)
    mock_wf.write_text("# placeholder\n", encoding="utf-8")

    def _fifo_fstat(_fd: int) -> object:
        return SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_size=0)

    monkeypatch.setattr(scaffold_ci_mod.os, "fstat", _fifo_fstat)
    with pytest.raises(ScaffoldCIError, match="non-regular file"):
        scaffold_ci(fifo_mock_repo, force=True)
    monkeypatch.undo()

    # 4. Real POSIX FIFO rejected immediately without blocking.
    if hasattr(os, "mkfifo"):
        fifo_repo = tmp_path / "real_fifo_repo"
        init_repo(fifo_repo, harnesses=["claude"])
        fifo_path = fifo_repo / CI_WORKFLOW_REL
        fifo_path.parent.mkdir(parents=True, exist_ok=True)
        os.mkfifo(fifo_path)

        with pytest.raises(OSError) as fifo_err:
            _read_regular_bytes_bounded(fifo_path, nofollow=True)
        assert fifo_err.value.errno == errno.EINVAL

        with pytest.raises(ScaffoldCIError, match="not a regular file"):
            scaffold_ci(fifo_repo, force=True)

    # 5. Direct O_NOFOLLOW symlink rejection on read (runs last before potential skip).
    if hasattr(os, "O_NOFOLLOW"):
        target_file = tmp_path / "real_workflow.yml"
        target_file.write_text("name: real\n", encoding="utf-8")
        link_file = tmp_path / "link_workflow.yml"
        try:
            link_file.symlink_to(target_file)
        except OSError as exc:
            pytest.skip(f"symlinks unavailable in this environment: {exc}")

        with pytest.raises(OSError) as link_err:
            _read_regular_bytes_bounded(link_file, nofollow=True)
        assert link_err.value.errno == errno.ELOOP


def test_windows_ntfs_junction_containment_and_cycle_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _FakeOsPath:
        def __init__(self, real_path: object, isjunction: object) -> None:
            self._real = real_path
            self.isjunction = isjunction

        def __getattr__(self, item: str) -> object:
            return getattr(self._real, item)

    class _FakeNtOs:
        name = "nt"

        def __init__(
            self,
            real_os: object,
            lstat_fn: object,
            path_mod: object,
            readlink_fn: object | None = None,
        ) -> None:
            self._real = real_os
            self.lstat = lstat_fn
            self.path = path_mod
            if readlink_fn is not None:
                self.readlink = readlink_fn

        def __getattr__(self, item: str) -> object:
            return getattr(self._real, item)

    real_lstat = os.lstat
    real_readlink = os.readlink
    mount_point_tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)

    # 1. Python 3.11 Windows parity: os.path.isjunction=None, st_reparse_tag=0xA0000003.
    repo_311 = tmp_path / "win311_junction_repo"
    init_repo(repo_311, harnesses=["claude"])
    wf_dir_311 = repo_311 / ".github" / "workflows"
    wf_dir_311.mkdir(parents=True)
    wf_dir_311_key = os.path.normcase(os.fspath(wf_dir_311.resolve()))

    def _lstat_reparse_junction(path: object) -> object:
        if os.path.normcase(os.fspath(path)) == wf_dir_311_key:
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=mount_point_tag)
        return real_lstat(path)  # type: ignore[arg-type]

    monkeypatch.setattr(
        config_mod,
        "os",
        _FakeNtOs(os, _lstat_reparse_junction, _FakeOsPath(os.path, None)),
    )
    with pytest.raises(ConfigError, match="symlink"):
        assert_contained_path(repo_311 / CI_WORKFLOW_REL, repo_311, allow_symlinks=False)
    with pytest.raises(ScaffoldCIError, match="junction"):
        scaffold_ci(repo_311)
    assert not (repo_311 / CI_WORKFLOW_REL).exists()
    monkeypatch.undo()

    # 2. Python 3.12+ Windows path: os.path.isjunction returns True while st_reparse_tag=0.
    def _lstat_no_reparse(path: object) -> object:
        if os.path.normcase(os.fspath(path)) == wf_dir_311_key:
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=0)
        return real_lstat(path)  # type: ignore[arg-type]

    def _isjunction_true(path: object) -> bool:
        return os.path.normcase(os.fspath(path)) == wf_dir_311_key

    monkeypatch.setattr(
        config_mod,
        "os",
        _FakeNtOs(os, _lstat_no_reparse, _FakeOsPath(os.path, _isjunction_true)),
    )
    with pytest.raises(ConfigError, match="junction"):
        assert_contained_path(repo_311 / CI_WORKFLOW_REL, repo_311, allow_symlinks=False)
    with pytest.raises(ScaffoldCIError, match="symlink"):
        scaffold_ci(repo_311)
    assert not (repo_311 / CI_WORKFLOW_REL).exists()
    monkeypatch.undo()

    # 3. resolve_path_strict_cycles recognizes st_reparse_tag junctions when isjunction is None.
    junc_dir = tmp_path / "win_junc_dir"
    junc_dir.mkdir()
    junc_dir_resolved = junc_dir.resolve()
    junc_key = os.path.normcase(os.fspath(junc_dir_resolved))

    target_dir = tmp_path / "win_junc_target"
    target_dir.mkdir()
    target_dir_resolved = target_dir.resolve()

    def _lstat_cycle_junc(path: object) -> object:
        if os.path.normcase(os.fspath(path)) == junc_key:
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=mount_point_tag)
        return real_lstat(path)  # type: ignore[arg-type]

    def _readlink_self(path: object) -> str:
        if os.path.normcase(os.fspath(path)) == junc_key:
            return os.fspath(junc_dir_resolved)
        return real_readlink(path)  # type: ignore[arg-type]

    monkeypatch.setattr(
        config_mod,
        "os",
        _FakeNtOs(os, _lstat_cycle_junc, _FakeOsPath(os.path, None), _readlink_self),
    )
    with pytest.raises(OSError) as loop_err:
        resolve_path_strict_cycles(junc_dir_resolved / "missing_leaf")
    assert loop_err.value.errno == errno.ELOOP
    monkeypatch.undo()

    def _readlink_redirect(path: object) -> str:
        if os.path.normcase(os.fspath(path)) == junc_key:
            return os.fspath(target_dir_resolved)
        return real_readlink(path)  # type: ignore[arg-type]

    monkeypatch.setattr(
        config_mod,
        "os",
        _FakeNtOs(os, _lstat_cycle_junc, _FakeOsPath(os.path, None), _readlink_redirect),
    )
    assert resolve_path_strict_cycles(junc_dir_resolved / "missing_leaf") == (
        target_dir_resolved / "missing_leaf"
    )
