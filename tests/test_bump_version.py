"""Unit tests for scripts/bump_version.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from types import ModuleType
from typing import Any

import pytest


def _load_bump_module() -> ModuleType:
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "bump_version.py"
    spec = importlib.util.spec_from_file_location("bump_version_script", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


bump_mod = _load_bump_module()


def _make_fixture_repo(
    tmp_path: Path,
    *,
    version: str = "0.6.0",
    unreleased_notes: str = "### Added\n\n- Added rolling release automation.\n",
    crlf: bool = False,
    extra_marketplace_plugin: bool = False,
) -> Path:
    """Create a synthetic stewardkit-like fixture repository inside pytest's tmp_path."""
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    eol = "\r\n" if crlf else "\n"

    def write(rel: str, lf_content: str) -> None:
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = lf_content.replace("\n", eol)
        target.write_bytes(payload.encode("utf-8"))

    major, minor, _patch = version.split(".")
    maj_min = f"{major}.{minor}"

    write(
        "pyproject.toml",
        (
            "[build-system]\n"
            'requires = ["hatchling>=1.27"]\n'
            'build-backend = "hatchling.build"\n'
            "\n"
            "[project]\n"
            "# Keep this comment intact\n"
            'name = "stewardkit"\n'
            f'version = "{version}"  # current release\n'
            'description = "Synthetic fixture repo"\n'
            'requires-python = ">=3.11"\n'
            "\n"
            "[tool.custom]\n"
            f'version = "{version}"\n'
        ),
    )

    write(
        "src/stewardkit/__init__.py",
        (
            '"""Synthetic package."""\n'
            "\n"
            "from __future__ import annotations\n"
            "\n"
            f'__version__ = "{version}"\n'
            '__all__ = ["__version__"]\n'
        ),
    )

    write(
        "plugin.json",
        json.dumps(
            {
                "name": "stewardkit",
                "displayName": "StewardKit",
                "version": version,
            },
            indent=2,
        )
        + "\n",
    )

    write(
        ".claude-plugin/plugin.json",
        json.dumps(
            {
                "name": "stewardkit",
                "version": version,
                "skills": "./skills",
            },
            indent=2,
        )
        + "\n",
    )

    plugins: list[dict[str, Any]] = [
        {"name": "stewardkit", "source": "./", "version": version}
    ]
    if extra_marketplace_plugin:
        plugins.append({"name": "stewardkit-extra", "source": "./extra", "version": version})
    write(
        ".claude-plugin/marketplace.json",
        json.dumps(
            {
                "name": "stewardkit",
                "metadata": {"description": "Synthetic", "version": version},
                "plugins": plugins,
            },
            indent=2,
        )
        + "\n",
    )

    write(
        "README.md",
        (
            "# StewardKit\n"
            "\n"
            "```yaml\n"
            "repos:\n"
            "  - repo: https://github.com/mitchell-abbott/stewardkit\n"
            f"    rev: v{version}\n"
            "    hooks:\n"
            "      - id: stewardkit-doctor\n"
            "```\n"
        ),
    )

    write(
        "SECURITY.md",
        (
            "# Security Policy\n"
            "\n"
            "## Supported Versions\n"
            "\n"
            "| Version | Supported |\n"
            "| --- | --- |\n"
            f"| `{maj_min}.x` | Yes |\n"
            f"| `< {maj_min}.0` | No |\n"
        ),
    )

    unreleased_block = f"## [Unreleased]\n\n{unreleased_notes}\n" if unreleased_notes else "## [Unreleased]\n\n"
    write(
        "CHANGELOG.md",
        (
            "# Changelog\n"
            "\n"
            f"{unreleased_block}"
            f"## [{version}] - 2026-12-09\n"
            "\n"
            "### Added\n"
            "\n"
            "- Previous release entry.\n"
            "\n"
            "## [0.5.0] - 2026-12-06\n"
            "\n"
            "### Fixed\n"
            "\n"
            "- Older release entry.\n"
        ),
    )

    write(
        "uv.lock",
        (
            "version = 1\n"
            "\n"
            "[[package]]\n"
            'name = "stewardkit"\n'
            f'version = "{version}"\n'
            'source = { editable = "." }\n'
        ),
    )

    return repo


def test_parse_semver_valid_and_invalid() -> None:
    assert bump_mod.parse_semver("0.0.0") == bump_mod.SemVer(0, 0, 0)
    assert bump_mod.parse_semver("0.6.0") == bump_mod.SemVer(0, 6, 0)
    assert bump_mod.parse_semver("12.34.56") == bump_mod.SemVer(12, 34, 56)

    for bad in (
        "01.0.0",
        "0.01.0",
        "0.0.01",
        "v1.0.0",
        "1.0",
        "1.0.0.0",
        "1.0.0-alpha.1",
        "1.0.0+build",
        "-1.0.0",
        " 1.0.0",
        "1.0.0\n",
        "",
        "abc",
    ):
        with pytest.raises(bump_mod.BumpError):
            bump_mod.parse_semver(bad)


def test_bump_patch_updates_files_and_keeps_security_minor_valid(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_fixture_repo(tmp_path, extra_marketplace_plugin=True)
    rc = bump_mod.main(
        ["--repo", str(repo), "--bump", "patch", "--date", "2026-12-10", "--no-lock", "--json"]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["old_version"] == "0.6.0"
    assert payload["new_version"] == "0.6.1"
    assert payload["date"] == "2026-12-10"
    assert payload["dry_run"] is False
    assert payload["lock_updated"] is False
    assert "SECURITY.md" not in payload["updated_files"]

    pyproject_text = (repo / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "0.6.1"  # current release' in pyproject_text
    assert "# Keep this comment intact" in pyproject_text
    assert '[tool.custom]\nversion = "0.6.0"' in pyproject_text

    assert '__version__ = "0.6.1"' in (repo / "src/stewardkit/__init__.py").read_text(
        encoding="utf-8"
    )
    assert json.loads((repo / "plugin.json").read_text(encoding="utf-8"))["version"] == "0.6.1"
    assert (
        json.loads((repo / ".claude-plugin/plugin.json").read_text(encoding="utf-8"))["version"]
        == "0.6.1"
    )
    mkt = json.loads((repo / ".claude-plugin/marketplace.json").read_text(encoding="utf-8"))
    assert mkt["metadata"]["version"] == "0.6.1"
    assert [p["version"] for p in mkt["plugins"]] == ["0.6.1", "0.6.1"]

    assert "rev: v0.6.1" in (repo / "README.md").read_text(encoding="utf-8")
    sec_text = (repo / "SECURITY.md").read_text(encoding="utf-8")
    assert "| `0.6.x` | Yes |" in sec_text
    assert "| `< 0.6.0` | No |" in sec_text

    changelog_text = (repo / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [Unreleased]\n\n## [0.6.1] - 2026-12-10\n\n### Added\n\n- Added rolling release automation.\n\n## [0.6.0] - 2026-12-09" in changelog_text

    assert bump_mod.main(["--repo", str(repo), "--check"]) == 0


def test_bump_minor_and_major_update_security_and_marketplace_plugins(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_fixture_repo(tmp_path, extra_marketplace_plugin=True)
    assert (
        bump_mod.main(
            ["--repo", str(repo), "--bump", "minor", "--date", "2026-12-10", "--no-lock"]
        )
        == 0
    )
    _ = capsys.readouterr()

    sec_after_minor = (repo / "SECURITY.md").read_text(encoding="utf-8")
    assert "| `0.7.x` | Yes |" in sec_after_minor
    assert "| `< 0.7.0` | No |" in sec_after_minor
    mkt_after_minor = json.loads(
        (repo / ".claude-plugin/marketplace.json").read_text(encoding="utf-8")
    )
    assert mkt_after_minor["metadata"]["version"] == "0.7.0"
    assert [p["version"] for p in mkt_after_minor["plugins"]] == ["0.7.0", "0.7.0"]

    # Add fresh Unreleased notes and bump major 0.7.0 -> 1.0.0
    changelog_path = repo / "CHANGELOG.md"
    changelog_path.write_text(
        changelog_path.read_text(encoding="utf-8").replace(
            "## [Unreleased]\n\n",
            "## [Unreleased]\n\n### Changed\n\n- First stable major release.\n\n",
            1,
        ),
        encoding="utf-8",
    )
    assert (
        bump_mod.main(
            ["--repo", str(repo), "--bump", "major", "--date", "2026-12-15", "--no-lock"]
        )
        == 0
    )
    sec_after_major = (repo / "SECURITY.md").read_text(encoding="utf-8")
    assert "| `1.0.x` | Yes |" in sec_after_major
    assert "| `< 1.0.0` | No |" in sec_after_major
    assert bump_mod.main(["--repo", str(repo), "--check"]) == 0


def test_explicit_version_and_non_increasing_rejection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_fixture_repo(tmp_path, version="0.6.0")

    for bad_ver in ("0.6.0", "0.5.9", "00.7.0", "v0.7.0"):
        rc = bump_mod.main(
            ["--repo", str(repo), "--version", bad_ver, "--no-lock", "--json"]
        )
        assert rc == 1
        err_payload = json.loads(capsys.readouterr().out)
        assert err_payload["ok"] is False
        assert "error" in err_payload

    assert (
        bump_mod.main(
            ["--repo", str(repo), "--version", "0.8.2", "--date", "2026-12-11", "--no-lock", "--json"]
        )
        == 0
    )
    ok_payload = json.loads(capsys.readouterr().out)
    assert ok_payload["new_version"] == "0.8.2"
    assert bump_mod.main(["--repo", str(repo), "--check"]) == 0


def test_invalid_date_rejected_before_writing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_fixture_repo(tmp_path)
    before = (repo / "pyproject.toml").read_bytes()

    for bad_date in ("2026-02-30", "2026-13-01", "2026-1-5", "not-a-date"):
        rc = bump_mod.main(
            ["--repo", str(repo), "--bump", "patch", "--date", bad_date, "--dry-run", "--json"]
        )
        assert rc == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False

    assert (repo / "pyproject.toml").read_bytes() == before


def test_empty_unreleased_rejected_unless_allow_empty_changelog(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_fixture_repo(tmp_path, unreleased_notes="")
    before_pyproject = (repo / "pyproject.toml").read_bytes()

    rc_fail = bump_mod.main(
        ["--repo", str(repo), "--bump", "patch", "--date", "2026-12-10", "--no-lock", "--json"]
    )
    assert rc_fail == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False
    assert (repo / "pyproject.toml").read_bytes() == before_pyproject

    rc_ok = bump_mod.main(
        [
            "--repo",
            str(repo),
            "--bump",
            "patch",
            "--date",
            "2026-12-10",
            "--no-lock",
            "--allow-empty-changelog",
            "--json",
        ]
    )
    assert rc_ok == 0
    assert json.loads(capsys.readouterr().out)["new_version"] == "0.6.1"
    changelog_text = (repo / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [Unreleased]\n\n## [0.6.1] - 2026-12-10\n\n## [0.6.0] - 2026-12-09" in changelog_text


def test_duplicate_changelog_version_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_fixture_repo(tmp_path, version="0.6.0")
    changelog_path = repo / "CHANGELOG.md"
    changelog_path.write_text(
        changelog_path.read_text(encoding="utf-8") + "\n## [0.7.0] - 2026-12-01\n\n- Pre-existing.\n",
        encoding="utf-8",
    )
    before_pyproject = (repo / "pyproject.toml").read_bytes()

    rc = bump_mod.main(
        ["--repo", str(repo), "--bump", "minor", "--date", "2026-12-10", "--no-lock", "--json"]
    )
    assert rc == 1
    err = json.loads(capsys.readouterr().out)
    assert err["ok"] is False
    assert "0.7.0" in err["error"]
    assert (repo / "pyproject.toml").read_bytes() == before_pyproject


def test_dry_run_validates_without_modifying_files_or_running_uv_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _make_fixture_repo(tmp_path)
    managed = [
        "pyproject.toml",
        "src/stewardkit/__init__.py",
        "plugin.json",
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
        "README.md",
        "SECURITY.md",
        "CHANGELOG.md",
        "uv.lock",
    ]
    snapshots = {rel: (repo / rel).read_bytes() for rel in managed}

    def fail_if_called(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("uv lock must not be invoked during --dry-run")

    monkeypatch.setattr(bump_mod, "_run_uv_lock", fail_if_called)

    rc = bump_mod.main(
        ["--repo", str(repo), "--bump", "minor", "--date", "2026-12-10", "--dry-run", "--json"]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["dry_run"] is True
    assert payload["lock_updated"] is False
    assert payload["new_version"] == "0.7.0"

    for rel, original in snapshots.items():
        assert (repo / rel).read_bytes() == original


def test_check_passes_and_detects_drift_across_all_managed_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_fixture_repo(tmp_path, extra_marketplace_plugin=True)
    assert bump_mod.main(["--repo", str(repo), "--check", "--json"]) == 0
    ok_data = json.loads(capsys.readouterr().out)
    assert ok_data["ok"] is True
    assert ok_data["version"] == "0.6.0"

    mutations: list[tuple[str, str, str]] = [
        ("src/stewardkit/__init__.py", '__version__ = "0.6.0"', '__version__ = "0.5.9"'),
        ("plugin.json", '"version": "0.6.0"', '"version": "0.5.9"'),
        (".claude-plugin/plugin.json", '"version": "0.6.0"', '"version": "0.5.9"'),
        (".claude-plugin/marketplace.json", '"version": "0.6.0"', '"version": "0.5.9"'),
        ("README.md", "rev: v0.6.0", "rev: v0.5.9"),
        ("SECURITY.md", "| `0.6.x` | Yes |", "| `0.5.x` | Yes |"),
        ("SECURITY.md", "| `< 0.6.0` | No |", "| `< 0.5.0` | No |"),
    ]

    for rel, old_sub, new_sub in mutations:
        target = repo / rel
        original = target.read_bytes()
        try:
            target.write_text(
                target.read_text(encoding="utf-8").replace(old_sub, new_sub, 1),
                encoding="utf-8",
            )
            rc = bump_mod.main(["--repo", str(repo), "--check", "--json"])
            assert rc == 1
            out = json.loads(capsys.readouterr().out)
            assert out["ok"] is False
            assert any(rel in item for item in out["mismatches"])
        finally:
            target.write_bytes(original)


def test_extract_notes_returns_trimmed_body_and_rejects_missing_or_empty(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_fixture_repo(tmp_path, version="0.6.0")

    rc_mid = bump_mod.main(["--repo", str(repo), "--extract-notes", "0.6.0"])
    assert rc_mid == 0
    assert capsys.readouterr().out == "### Added\n\n- Previous release entry.\n"

    rc_eof = bump_mod.main(["--repo", str(repo), "--extract-notes", "0.5.0", "--json"])
    assert rc_eof == 0
    eof_payload = json.loads(capsys.readouterr().out)
    assert eof_payload == {
        "ok": True,
        "version": "0.5.0",
        "notes": "### Fixed\n\n- Older release entry.",
    }

    # Missing section and invalid SemVer
    assert bump_mod.main(["--repo", str(repo), "--extract-notes", "9.9.9"]) == 1
    _ = capsys.readouterr()
    assert bump_mod.main(["--repo", str(repo), "--extract-notes", "01.0.0"]) == 1
    _ = capsys.readouterr()

    # Empty section rejected
    changelog = repo / "CHANGELOG.md"
    changelog.write_text(
        changelog.read_text(encoding="utf-8").replace(
            "## [0.6.0] - 2026-12-09",
            "## [0.6.1] - 2026-12-10\n\n## [0.6.0] - 2026-12-09",
            1,
        ),
        encoding="utf-8",
    )
    assert bump_mod.main(["--repo", str(repo), "--extract-notes", "0.6.1"]) == 1


def test_crlf_line_endings_preserved_across_all_files(tmp_path: Path) -> None:
    repo = _make_fixture_repo(tmp_path, crlf=True)
    rc = bump_mod.main(
        ["--repo", str(repo), "--bump", "minor", "--date", "2026-12-10", "--no-lock"]
    )
    assert rc == 0

    for rel in (
        "pyproject.toml",
        "src/stewardkit/__init__.py",
        "plugin.json",
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
        "README.md",
        "SECURITY.md",
        "CHANGELOG.md",
    ):
        raw = (repo / rel).read_bytes()
        assert b"\r\n" in raw, f"{rel} lost CRLF line endings"
        assert b"\n" not in raw.replace(b"\r\n", b""), f"{rel} contains bare LF"

    changelog_bytes = (repo / "CHANGELOG.md").read_bytes()
    assert b"## [0.7.0] - 2026-12-10\r\n" in changelog_bytes


def test_atomic_prevalidation_leaves_all_files_untouched_on_malformed_json_or_missing_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _make_fixture_repo(tmp_path)
    # Case A: malformed JSON in a late-ordered file leaves earlier files untouched
    (repo / ".claude-plugin/plugin.json").write_text("{broken json", encoding="utf-8")
    before = {
        rel: (repo / rel).read_bytes()
        for rel in (
            "pyproject.toml",
            "src/stewardkit/__init__.py",
            "plugin.json",
            "README.md",
            "SECURITY.md",
            "CHANGELOG.md",
        )
    }

    rc_json = bump_mod.main(
        ["--repo", str(repo), "--bump", "patch", "--date", "2026-12-10", "--no-lock", "--json"]
    )
    assert rc_json == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False
    for rel, expected_bytes in before.items():
        assert (repo / rel).read_bytes() == expected_bytes

    # Case B: missing required file leaves all other files untouched
    repo2 = _make_fixture_repo(tmp_path / "case_b")
    (repo2 / "SECURITY.md").unlink()
    before2 = {
        rel: (repo2 / rel).read_bytes()
        for rel in (
            "pyproject.toml",
            "src/stewardkit/__init__.py",
            "plugin.json",
            ".claude-plugin/plugin.json",
            ".claude-plugin/marketplace.json",
            "README.md",
            "CHANGELOG.md",
        )
    }
    rc_missing = bump_mod.main(
        ["--repo", str(repo2), "--bump", "patch", "--date", "2026-12-10", "--no-lock"]
    )
    assert rc_missing == 1
    for rel, expected_bytes in before2.items():
        assert (repo2 / rel).read_bytes() == expected_bytes


def test_pyproject_surgical_update_ignores_other_sections_comments_and_multiline_strings(
    tmp_path: Path,
) -> None:
    repo = _make_fixture_repo(tmp_path, version="0.6.0")
    (repo / "pyproject.toml").write_text(
        (
            "[project]\n"
            'name = "stewardkit"\n'
            'description = """\n'
            'version = "0.6.0"\n'
            '"""\n'
            '# version = "0.6.0"\n'
            'version = "0.6.0"\n'
            "\n"
            "[project.urls]\n"
            'version = "0.6.0"\n'
        ),
        encoding="utf-8",
    )

    assert (
        bump_mod.main(
            ["--repo", str(repo), "--bump", "patch", "--date", "2026-12-10", "--no-lock"]
        )
        == 0
    )
    updated = (repo / "pyproject.toml").read_text(encoding="utf-8")
    assert 'description = """\nversion = "0.6.0"\n"""' in updated
    assert '# version = "0.6.0"' in updated
    assert '\nversion = "0.6.1"\n' in updated
    assert '[project.urls]\nversion = "0.6.0"' in updated


def test_uv_lock_invocation_and_verification(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _make_fixture_repo(tmp_path, version="0.6.0")

    def fake_uv_lock_ok(
        cmd: list[str], *, cwd: str, capture_output: bool, text: bool, check: bool
    ) -> subprocess.CompletedProcess[str]:
        assert cmd == ["uv", "lock"]
        lock_path = Path(cwd) / "uv.lock"
        lock_path.write_text(
            lock_path.read_text(encoding="utf-8").replace('version = "0.6.0"', 'version = "0.6.1"'),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(bump_mod.subprocess, "run", fake_uv_lock_ok)
    rc_ok = bump_mod.main(
        ["--repo", str(repo), "--bump", "patch", "--date", "2026-12-10", "--json"]
    )
    assert rc_ok == 0
    ok_data = json.loads(capsys.readouterr().out)
    assert ok_data["lock_updated"] is True
    assert "uv.lock" in ok_data["updated_files"]

    # Stale uv.lock after uv lock command fails verification
    repo_stale = _make_fixture_repo(tmp_path / "stale", version="0.6.0")

    def fake_uv_lock_noop(
        cmd: list[str], *, cwd: str, capture_output: bool, text: bool, check: bool
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(bump_mod.subprocess, "run", fake_uv_lock_noop)
    rc_stale = bump_mod.main(
        ["--repo", str(repo_stale), "--bump", "patch", "--date", "2026-12-10", "--json"]
    )
    assert rc_stale == 1
    stale_err = json.loads(capsys.readouterr().out)
    assert stale_err["ok"] is False
    assert "uv.lock" in stale_err["error"]

    # Failing uv lock subprocess exits 1 cleanly
    repo_fail = _make_fixture_repo(tmp_path / "fail", version="0.6.0")

    def fake_uv_lock_fail(
        cmd: list[str], *, cwd: str, capture_output: bool, text: bool, check: bool
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 2, stdout="", stderr="lock resolution failed")

    monkeypatch.setattr(bump_mod.subprocess, "run", fake_uv_lock_fail)
    rc_fail = bump_mod.main(
        ["--repo", str(repo_fail), "--bump", "patch", "--date", "2026-12-10", "--json"]
    )
    assert rc_fail == 1
    fail_err = json.loads(capsys.readouterr().out)
    assert fail_err["ok"] is False
    assert "lock resolution failed" in fail_err["error"]


def test_rollback_restores_all_files_on_mid_write_or_lock_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    managed = (
        "pyproject.toml",
        "src/stewardkit/__init__.py",
        "plugin.json",
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
        "README.md",
        "SECURITY.md",
        "CHANGELOG.md",
        "uv.lock",
    )

    # 1. Mid-loop OSError on the 3rd file write rolls back previously written files
    repo_mid = _make_fixture_repo(tmp_path / "mid_write", version="0.6.0")
    before_mid = {rel: (repo_mid / rel).read_bytes() for rel in managed}
    real_write_text = bump_mod.atomic_write_text
    calls = {"n": 0}

    def flaky_write_text(path: Path, content: str) -> None:
        calls["n"] += 1
        if calls["n"] == 3:
            raise OSError("simulated disk full on 3rd file")
        real_write_text(path, content)

    monkeypatch.setattr(bump_mod, "atomic_write_text", flaky_write_text)
    with pytest.raises(OSError, match="simulated disk full"):
        bump_mod.bump_version(
            repo_mid,
            bump_part="minor",
            release_date="2026-12-10",
            no_lock=True,
        )
    monkeypatch.setattr(bump_mod, "atomic_write_text", real_write_text)
    for rel, expected_bytes in before_mid.items():
        assert (repo_mid / rel).read_bytes() == expected_bytes, f"{rel} was not rolled back"

    # 2. _run_uv_lock failure (after mutating uv.lock) rolls back all 8 text files AND uv.lock
    repo_lock_err = _make_fixture_repo(tmp_path / "lock_err", version="0.6.0")
    before_lock_err = {rel: (repo_lock_err / rel).read_bytes() for rel in managed}

    def fake_lock_corrupt_and_fail(
        cmd: list[str], *, cwd: str, capture_output: bool, text: bool, check: bool
    ) -> subprocess.CompletedProcess[str]:
        (Path(cwd) / "uv.lock").write_bytes(b"partially mutated lock")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="uv lock crashed")

    monkeypatch.setattr(bump_mod.subprocess, "run", fake_lock_corrupt_and_fail)
    with pytest.raises(bump_mod.BumpError, match="uv lock crashed"):
        bump_mod.bump_version(repo_lock_err, bump_part="minor", release_date="2026-12-10")
    for rel, expected_bytes in before_lock_err.items():
        assert (repo_lock_err / rel).read_bytes() == expected_bytes, (
            f"{rel} was not rolled back after uv lock failure"
        )

    # 3. Stale uv.lock (verify_uv_lock_version failure) rolls back all 8 text files AND uv.lock
    repo_stale = _make_fixture_repo(tmp_path / "lock_stale", version="0.6.0")
    before_stale = {rel: (repo_stale / rel).read_bytes() for rel in managed}

    def fake_lock_stale(
        cmd: list[str], *, cwd: str, capture_output: bool, text: bool, check: bool
    ) -> subprocess.CompletedProcess[str]:
        # Simulate uv writing unrelated changes without bumping stewardkit
        lock_path = Path(cwd) / "uv.lock"
        lock_path.write_text(
            lock_path.read_text(encoding="utf-8") + "# stale extra comment\n",
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(bump_mod.subprocess, "run", fake_lock_stale)
    with pytest.raises(bump_mod.BumpError, match="uv.lock"):
        bump_mod.bump_version(repo_stale, bump_part="minor", release_date="2026-12-10")
    for rel, expected_bytes in before_stale.items():
        assert (repo_stale / rel).read_bytes() == expected_bytes, (
            f"{rel} was not rolled back after stale uv.lock verification failure"
        )

    # 4. Absent uv.lock created by failing uv lock is unlinked on rollback
    repo_no_lock_file = _make_fixture_repo(tmp_path / "no_lock_initially", version="0.6.0")
    (repo_no_lock_file / "uv.lock").unlink()
    before_no_lock = {
        rel: (repo_no_lock_file / rel).read_bytes() for rel in managed if rel != "uv.lock"
    }

    def fake_lock_creates_then_fails(
        cmd: list[str], *, cwd: str, capture_output: bool, text: bool, check: bool
    ) -> subprocess.CompletedProcess[str]:
        (Path(cwd) / "uv.lock").write_bytes(b"brand new partial lock")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="failed after creating lock")

    monkeypatch.setattr(bump_mod.subprocess, "run", fake_lock_creates_then_fails)
    with pytest.raises(bump_mod.BumpError, match="failed after creating lock"):
        bump_mod.bump_version(repo_no_lock_file, bump_part="minor", release_date="2026-12-10")
    assert not (repo_no_lock_file / "uv.lock").exists()
    for rel, expected_bytes in before_no_lock.items():
        assert (repo_no_lock_file / rel).read_bytes() == expected_bytes


def test_verify_uv_lock_only_bumped_stewardkit_blocks_third_party_drift_and_rolls_back(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_lock = (
        "version = 1\n"
        "revision = 5\n"
        'requires-python = ">=3.11"\n'
        "\n"
        "[[package]]\n"
        'name = "pytest"\n'
        'version = "9.2.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        'sdist = { url = "https://example.invalid/pytest.tar.gz", hash = "sha256:aaaa" }\n'
        "\n"
        "[[package]]\n"
        'name = "stewardkit"\n'
        'version = "0.6.0"\n'
        'source = { editable = "." }\n'
    )
    clean_after = base_lock.replace('version = "0.6.0"', 'version = "0.6.1"', 1)

    # Clean stewardkit-only bump passes
    bump_mod.verify_uv_lock_only_bumped_stewardkit(base_lock, clean_after, "0.6.0", "0.6.1")

    # Top-level lock metadata drift fails
    with pytest.raises(bump_mod.BumpError, match="revision"):
        bump_mod.verify_uv_lock_only_bumped_stewardkit(
            base_lock,
            clean_after.replace("revision = 5", "revision = 6", 1),
            "0.6.0",
            "0.6.1",
        )

    # Stewardkit own entry changing non-version field fails
    with pytest.raises(bump_mod.BumpError, match="stewardkit"):
        bump_mod.verify_uv_lock_only_bumped_stewardkit(
            base_lock,
            clean_after + 'dependencies = [{ name = "pytest" }]\n',
            "0.6.0",
            "0.6.1",
        )

    # Third-party hash mutation fails naming package
    with pytest.raises(bump_mod.BumpError, match="pytest"):
        bump_mod.verify_uv_lock_only_bumped_stewardkit(
            base_lock,
            clean_after.replace("sha256:aaaa", "sha256:bbbb", 1),
            "0.6.0",
            "0.6.1",
        )

    # Injected third-party package fails naming package
    injected_after = (
        clean_after
        + '\n[[package]]\nname = "evil-pkg"\nversion = "1.0.0"\n'
        + 'source = { registry = "https://pypi.org/simple" }\n'
    )
    with pytest.raises(bump_mod.BumpError, match="evil-pkg"):
        bump_mod.verify_uv_lock_only_bumped_stewardkit(base_lock, injected_after, "0.6.0", "0.6.1")

    # End-to-end bump_version rolls back all 8 text files + uv.lock on third-party drift
    managed = (
        "pyproject.toml",
        "src/stewardkit/__init__.py",
        "plugin.json",
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
        "README.md",
        "SECURITY.md",
        "CHANGELOG.md",
        "uv.lock",
    )
    for label, drifted_lock, expected_match in (
        ("hash_drift", clean_after.replace("sha256:aaaa", "sha256:evil", 1), "pytest"),
        ("injected_pkg", injected_after, "evil-pkg"),
    ):
        repo = _make_fixture_repo(tmp_path / label, version="0.6.0")
        (repo / "uv.lock").write_text(base_lock, encoding="utf-8")
        snapshots = {rel: (repo / rel).read_bytes() for rel in managed}

        def fake_uv_lock_drift(
            cmd: list[str],
            *,
            cwd: str,
            capture_output: bool,
            text: bool,
            check: bool,
            _payload: str = drifted_lock,
        ) -> subprocess.CompletedProcess[str]:
            (Path(cwd) / "uv.lock").write_text(_payload, encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(bump_mod.subprocess, "run", fake_uv_lock_drift)
        with pytest.raises(bump_mod.BumpError, match=expected_match):
            bump_mod.bump_version(repo, bump_part="patch", release_date="2026-12-10")

        for rel, expected_bytes in snapshots.items():
            assert (repo / rel).read_bytes() == expected_bytes, (
                f"{label}: {rel} was not rolled back after uv.lock third-party drift"
            )


def test_symlinked_files_and_parent_dirs_rejected_across_all_modes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_plugin = outside / "plugin.json"
    outside_plugin.write_text('{"name": "stewardkit", "version": "0.6.0"}\n', encoding="utf-8")

    # 1. Path traversal / absolute / Windows drive-or-colon paths rejected by containment helper
    repo_base = _make_fixture_repo(tmp_path / "escape", version="0.6.0")
    for bad_rel in (
        "../outside/plugin.json",
        "/etc/passwd",
        "src/../../outside/plugin.json",
        "C:plugin.json",
        "\\plugin.json",
        "./C:plugin.json",
        "sub/C:/outside",
    ):
        with pytest.raises(bump_mod.BumpError):
            bump_mod._assert_contained_repo_file(repo_base, bad_rel)

    # 2. Symlinked target file rejected by --check and bump_version without modifying any file
    repo_file_link = _make_fixture_repo(tmp_path / "file_link", version="0.6.0")
    (repo_file_link / "plugin.json").unlink()
    (repo_file_link / "plugin.json").symlink_to(outside_plugin)
    before_pyproject = (repo_file_link / "pyproject.toml").read_bytes()
    before_outside = outside_plugin.read_bytes()

    with pytest.raises(bump_mod.BumpError, match="symlink"):
        bump_mod.check_versions(repo_file_link)
    assert bump_mod.main(["--repo", str(repo_file_link), "--check"]) == 1

    with pytest.raises(bump_mod.BumpError, match="symlink"):
        bump_mod.bump_version(
            repo_file_link, bump_part="patch", release_date="2026-12-10", no_lock=True
        )
    assert (repo_file_link / "pyproject.toml").read_bytes() == before_pyproject
    assert outside_plugin.read_bytes() == before_outside

    # 3. Symlinked CHANGELOG.md rejected by --extract-notes and bump_version
    repo_changelog_link = _make_fixture_repo(tmp_path / "changelog_link", version="0.6.0")
    outside_changelog = outside / "CHANGELOG.md"
    outside_changelog.write_bytes((repo_changelog_link / "CHANGELOG.md").read_bytes())
    (repo_changelog_link / "CHANGELOG.md").unlink()
    (repo_changelog_link / "CHANGELOG.md").symlink_to(outside_changelog)

    with pytest.raises(bump_mod.BumpError, match="symlink"):
        bump_mod.extract_release_notes(repo_changelog_link, "0.6.0")
    assert bump_mod.main(["--repo", str(repo_changelog_link), "--extract-notes", "0.6.0"]) == 1
    with pytest.raises(bump_mod.BumpError, match="symlink"):
        bump_mod.bump_version(
            repo_changelog_link, bump_part="patch", release_date="2026-12-10", no_lock=True
        )

    # 4. Symlinked parent directory (.claude-plugin -> outside dir) rejected before any write
    repo_dir_link = _make_fixture_repo(tmp_path / "dir_link", version="0.6.0")
    outside_claude = outside / "claude_plugin_dir"
    outside_claude.mkdir()
    for fname in ("plugin.json", "marketplace.json"):
        (outside_claude / fname).write_bytes(
            (repo_dir_link / ".claude-plugin" / fname).read_bytes()
        )
        (repo_dir_link / ".claude-plugin" / fname).unlink()
    (repo_dir_link / ".claude-plugin").rmdir()
    (repo_dir_link / ".claude-plugin").symlink_to(outside_claude, target_is_directory=True)
    before_dir_pyproject = (repo_dir_link / "pyproject.toml").read_bytes()
    before_out_claude_plugin = (outside_claude / "plugin.json").read_bytes()

    with pytest.raises(bump_mod.BumpError, match="symlink"):
        bump_mod.check_versions(repo_dir_link)
    with pytest.raises(bump_mod.BumpError, match="symlink"):
        bump_mod.bump_version(
            repo_dir_link, bump_part="patch", release_date="2026-12-10", no_lock=True
        )
    assert (repo_dir_link / "pyproject.toml").read_bytes() == before_dir_pyproject
    assert (outside_claude / "plugin.json").read_bytes() == before_out_claude_plugin

    # 5. Dangling symlink on uv.lock rejected when locking is enabled
    repo_dangling_lock = _make_fixture_repo(tmp_path / "dangling_lock", version="0.6.0")
    (repo_dangling_lock / "uv.lock").unlink()
    (repo_dangling_lock / "uv.lock").symlink_to(outside / "nonexistent.lock")
    before_dangling_pyproject = (repo_dangling_lock / "pyproject.toml").read_bytes()

    with pytest.raises(bump_mod.BumpError, match="symlink"):
        bump_mod.bump_version(
            repo_dangling_lock, bump_part="patch", release_date="2026-12-10", no_lock=False
        )
    assert (repo_dangling_lock / "pyproject.toml").read_bytes() == before_dangling_pyproject

    # 6. Cyclic symlink --repo returns clean exit 1 JSON error instead of unhandled traceback
    cyclic_a = tmp_path / "cyclic_a"
    cyclic_b = tmp_path / "cyclic_b"
    cyclic_a.symlink_to(cyclic_b)
    cyclic_b.symlink_to(cyclic_a)
    _ = capsys.readouterr()
    rc_cyclic = bump_mod.main(["--repo", str(cyclic_a), "--check", "--json"])
    assert rc_cyclic == 1
    cyclic_payload = json.loads(capsys.readouterr().out)
    assert cyclic_payload["ok"] is False
    assert "error" in cyclic_payload


