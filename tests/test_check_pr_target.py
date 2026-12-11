"""Unit tests for scripts/check_pr_target.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
from types import ModuleType

import pytest


def _load_target_module() -> ModuleType:
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "check_pr_target.py"
    spec = importlib.util.spec_from_file_location("check_pr_target_script", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


target_mod = _load_target_module()


def test_is_non_releasable_path_classification() -> None:
    non_releasable_cases = (
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        ".github/dependabot.yml",
        "scripts/bump_version.py",
        "scripts/check_pr_target.py",
        "docs/nits/dx.md",
        "docs/nits/archive/dx.md",
        "docs/findings.md",
        "docs/findings/feat-rolling-release.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "LICENSE",
        ".gitignore",
        ".gitattributes",
        r".\scripts\bump_version.py",
        "/docs/nits/cli.md",
        "./.github/workflows/ci.yml",
    )
    for path in non_releasable_cases:
        assert target_mod.is_non_releasable_path(path) is True, f"Expected non-releasable: {path}"

    releasable_cases = (
        "README.md",
        "src/stewardkit/cli.py",
        "skills/steward-sweep/SKILL.md",
        "rules/AGENTS.md",
        "plugin.json",
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
        "pyproject.toml",
        "uv.lock",
        ".pre-commit-hooks.yaml",
        ".stewardkit.toml",
        "tests/test_bump_version.py",
        "docs/intent.md",
        "docs/how-it-works.md",
        "docs/configuration.md",
        "docs/tests.md",
        "docs/tests/cli.md",
        "CHANGELOG.md",
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        ".github/copilot-instructions.md",
        ".github/instructions/stewardkit.instructions.md",
        ".github/./copilot-instructions.md",
        ".github/./instructions/stewardkit.instructions.md",
        ".github/copilot-instructions.md/",
        ".",
        "brand_new_top_level.txt",
        "docs/findings_extra.md",
        "subdir/CONTRIBUTING.md",
        ".github/../src/stewardkit/cli.py",
    )
    for path in releasable_cases:
        assert target_mod.is_non_releasable_path(path) is False, f"Expected releasable: {path}"


def test_main_allows_same_repo_release_next_and_blocks_fork_spoofing() -> None:
    # Same-repo release/next -> main is allowed only while Draft (case-insensitive trimmed repo match)
    ok_draft_res = target_mod.evaluate_pr_target(
        base_ref="main",
        head_ref="release/next",
        base_repo="  mitchell-abbott/stewardkit  ",
        head_repo=" Mitchell-Abbott/StewardKit ",
        files=["src/stewardkit/cli.py", "CHANGELOG.md"],
        is_draft=True,
    )
    assert ok_draft_res.ok is True
    assert "Draft" in ok_draft_res.reason
    assert ".github/workflows/release.yml" in ok_draft_res.reason

    # Non-draft same-repo release/next -> main is hard-blocked (default is_draft=False),
    # even when allow-main or hotfix override labels are present
    for override_labels in ((), ("allow-main",), ("hotfix",), ("Allow-Main", "HOTFIX")):
        blocked_ready = target_mod.evaluate_pr_target(
            base_ref="main",
            head_ref="release/next",
            base_repo="mitchell-abbott/stewardkit",
            head_repo="Mitchell-Abbott/StewardKit",
            labels=override_labels,
            files=["src/stewardkit/cli.py", "CHANGELOG.md"],
        )
        assert blocked_ready.ok is False
        assert "non-draft" in blocked_ready.reason
        joined_rem = " ".join(blocked_ready.remediation)
        assert "Draft" in joined_rem
        assert ".github/workflows/release.yml" in joined_rem

    # Fork spoofing head_ref == release/next is blocked even when Draft
    for draft_flag in (False, True):
        fork_res = target_mod.evaluate_pr_target(
            base_ref="main",
            head_ref="release/next",
            base_repo="mitchell-abbott/stewardkit",
            head_repo="attacker/stewardkit",
            files=["src/stewardkit/cli.py"],
            is_draft=draft_flag,
        )
        assert fork_res.ok is False
        assert fork_res.releasable_files == ["src/stewardkit/cli.py"]

    # Deleted fork (empty or whitespace-only head_repo/base_repo) with head_ref == release/next
    # is blocked even when Draft
    for base_r, head_r in (
        ("mitchell-abbott/stewardkit", ""),
        ("mitchell-abbott/stewardkit", "   "),
        ("   ", "   "),
    ):
        for draft_flag in (False, True):
            deleted_fork_res = target_mod.evaluate_pr_target(
                base_ref="main",
                head_ref="release/next",
                base_repo=base_r,
                head_repo=head_r,
                files=["src/stewardkit/cli.py"],
                is_draft=draft_flag,
            )
            assert deleted_fork_res.ok is False


def test_main_blocks_releasable_files_including_readme_without_override() -> None:
    blocked_readme = target_mod.evaluate_pr_target(
        base_ref="main",
        head_ref="docs/update-readme",
        base_repo="mitchell-abbott/stewardkit",
        head_repo="mitchell-abbott/stewardkit",
        files=["README.md", "scripts/bump_version.py"],
    )
    assert blocked_readme.ok is False
    assert blocked_readme.releasable_files == ["README.md"]
    assert blocked_readme.non_releasable_files == ["scripts/bump_version.py"]
    joined_remediation = " ".join(blocked_readme.remediation)
    assert "release/next" in joined_remediation
    assert "allow-main" in joined_remediation
    assert "hotfix" in joined_remediation

    allowed_maint = target_mod.evaluate_pr_target(
        base_ref="main",
        head_ref="chore/ci-tweak",
        base_repo="mitchell-abbott/stewardkit",
        head_repo="mitchell-abbott/stewardkit",
        files=[".github/workflows/ci.yml", "scripts/check_pr_target.py", "docs/nits/dx.md"],
    )
    assert allowed_maint.ok is True
    assert allowed_maint.releasable_files == []


def test_main_allows_override_labels_case_insensitively(
    capsys: pytest.CaptureFixture[str],
) -> None:
    for labels_json in (
        '["allow-main"]',
        '["HOTFIX"]',
        '[{"name": "Allow-Main"}]',
    ):
        rc = target_mod.main(
            [
                "--base-ref",
                "main",
                "--head-ref",
                "fix/urgent",
                "--base-repo",
                "mitchell-abbott/stewardkit",
                "--head-repo",
                "mitchell-abbott/stewardkit",
                "--labels-json",
                labels_json,
                "--file",
                "README.md",
                "--json",
            ]
        )
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is True


def test_release_next_requires_releasable_file_or_override_or_empty() -> None:
    # Mixed releasable + non-releasable passes on release/next
    mixed = target_mod.evaluate_pr_target(
        base_ref="release/next",
        head_ref="feat/new-cmd",
        base_repo="mitchell-abbott/stewardkit",
        head_repo="mitchell-abbott/stewardkit",
        files=["src/stewardkit/cli.py", ".github/workflows/ci.yml"],
    )
    assert mixed.ok is True

    # Zero files passes on release/next
    empty = target_mod.evaluate_pr_target(
        base_ref="release/next",
        head_ref="feat/empty",
        base_repo="mitchell-abbott/stewardkit",
        head_repo="mitchell-abbott/stewardkit",
        files=[],
    )
    assert empty.ok is True

    # Only non-releasable files fails on release/next
    non_rel_only = target_mod.evaluate_pr_target(
        base_ref="release/next",
        head_ref="chore/ci-only",
        base_repo="mitchell-abbott/stewardkit",
        head_repo="mitchell-abbott/stewardkit",
        files=[".github/workflows/ci.yml", "CONTRIBUTING.md"],
    )
    assert non_rel_only.ok is False
    assert non_rel_only.non_releasable_files == [".github/workflows/ci.yml", "CONTRIBUTING.md"]
    joined_rem = " ".join(non_rel_only.remediation)
    assert "main" in joined_rem
    assert "sync-release.yml" in joined_rem
    assert "rebases 'release/next' onto 'main'" in joined_rem
    assert "allow-release" in joined_rem

    # allow-release override passes case-insensitively
    overridden = target_mod.evaluate_pr_target(
        base_ref="release/next",
        head_ref="chore/ci-only",
        base_repo="mitchell-abbott/stewardkit",
        head_repo="mitchell-abbott/stewardkit",
        labels=["Allow-Release"],
        files=[".github/workflows/ci.yml"],
    )
    assert overridden.ok is True


def test_copilot_instructions_releasable_while_workflows_non_releasable() -> None:
    for copilot_path in (
        ".github/copilot-instructions.md",
        ".github/instructions/stewardkit.instructions.md",
    ):
        to_main = target_mod.evaluate_pr_target(
            base_ref="main",
            head_ref="feat/copilot-shim",
            base_repo="mitchell-abbott/stewardkit",
            head_repo="mitchell-abbott/stewardkit",
            files=[copilot_path],
        )
        assert to_main.ok is False
        assert to_main.releasable_files == [copilot_path]

        to_release = target_mod.evaluate_pr_target(
            base_ref="release/next",
            head_ref="feat/copilot-shim",
            base_repo="mitchell-abbott/stewardkit",
            head_repo="mitchell-abbott/stewardkit",
            files=[copilot_path],
        )
        assert to_release.ok is True

    wf_to_main = target_mod.evaluate_pr_target(
        base_ref="main",
        head_ref="chore/wf",
        base_repo="mitchell-abbott/stewardkit",
        head_repo="mitchell-abbott/stewardkit",
        files=[".github/workflows/ci.yml"],
    )
    assert wf_to_main.ok is True

    wf_to_release = target_mod.evaluate_pr_target(
        base_ref="release/next",
        head_ref="chore/wf",
        base_repo="mitchell-abbott/stewardkit",
        head_repo="mitchell-abbott/stewardkit",
        files=[".github/workflows/ci.yml"],
    )
    assert wf_to_release.ok is False


def test_renamed_releasable_previous_filename_caught(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    files_json = tmp_path / "pr_files.json"
    files_json.write_text(
        json.dumps(
            [
                {
                    "filename": "scripts/moved_helper.py",
                    "previous_filename": "src/stewardkit/moved_helper.py",
                }
            ]
        ),
        encoding="utf-8",
    )

    rc = target_mod.main(
        [
            "--base-ref",
            "main",
            "--head-ref",
            "refactor/move-helper",
            "--base-repo",
            "mitchell-abbott/stewardkit",
            "--head-repo",
            "mitchell-abbott/stewardkit",
            "--files-json-file",
            str(files_json),
            "--json",
        ]
    )
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["releasable_files"] == ["src/stewardkit/moved_helper.py"]
    assert payload["non_releasable_files"] == ["scripts/moved_helper.py"]


def test_files_json_file_supports_strings_objects_and_paginated_slurp(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. Plain string array
    str_file = tmp_path / "strings.json"
    str_file.write_text(json.dumps(["scripts/bump_version.py"]), encoding="utf-8")
    rc1 = target_mod.main(
        [
            "--base-ref",
            "main",
            "--head-ref",
            "chore/scripts",
            "--base-repo",
            "mitchell-abbott/stewardkit",
            "--files-json-file",
            str(str_file),
            "--json",
        ]
    )
    assert rc1 == 0
    p1 = json.loads(capsys.readouterr().out)
    assert set(p1.keys()) == {
        "ok",
        "base_ref",
        "head_ref",
        "reason",
        "releasable_files",
        "non_releasable_files",
        "remediation",
    }
    assert p1["ok"] is True

    # 2. Paginated `gh api --paginate --slurp` nested arrays + repeatable --file
    slurp_file = tmp_path / "slurp.json"
    slurp_file.write_text(
        json.dumps(
            [
                [{"filename": ".github/workflows/ci.yml"}],
                [{"filename": "brand_new_unknown_file.xyz"}],
            ]
        ),
        encoding="utf-8",
    )
    rc2 = target_mod.main(
        [
            "--base-ref",
            "main",
            "--head-ref",
            "feat/new",
            "--base-repo",
            "mitchell-abbott/stewardkit",
            "--files-json-file",
            str(slurp_file),
            "--file",
            "docs/nits/dx.md",
            "--json",
        ]
    )
    assert rc2 == 1
    p2 = json.loads(capsys.readouterr().out)
    assert p2["ok"] is False
    assert p2["releasable_files"] == ["brand_new_unknown_file.xyz"]
    assert p2["non_releasable_files"] == [".github/workflows/ci.yml", "docs/nits/dx.md"]


def test_non_guarded_base_branch_always_passes() -> None:
    for files in (["src/stewardkit/cli.py"], [".github/workflows/ci.yml"]):
        res = target_mod.evaluate_pr_target(
            base_ref="feat/epic-branch",
            head_ref="feat/subtask",
            base_repo="mitchell-abbott/stewardkit",
            head_repo="mitchell-abbott/stewardkit",
            files=files,
        )
        assert res.ok is True


def test_invalid_cli_json_inputs_exit_cleanly(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc_labels = target_mod.main(
        [
            "--base-ref",
            "main",
            "--head-ref",
            "feat/x",
            "--base-repo",
            "mitchell-abbott/stewardkit",
            "--labels-json",
            "{not-an-array}",
            "--json",
        ]
    )
    assert rc_labels == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False

    rc_missing = target_mod.main(
        [
            "--base-ref",
            "main",
            "--head-ref",
            "feat/x",
            "--base-repo",
            "mitchell-abbott/stewardkit",
            "--files-json-file",
            str(tmp_path / "does_not_exist.json"),
            "--json",
        ]
    )
    assert rc_missing == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False

    bad_files = tmp_path / "bad.json"
    bad_files.write_text("not json", encoding="utf-8")
    rc_bad = target_mod.main(
        [
            "--base-ref",
            "main",
            "--head-ref",
            "feat/x",
            "--base-repo",
            "mitchell-abbott/stewardkit",
            "--files-json-file",
            str(bad_files),
            "--json",
        ]
    )
    assert rc_bad == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False

    # Invalid --is-draft value exits non-zero cleanly with structured JSON error payload
    for bad_draft in ("maybe", "", "   "):
        rc_bad_draft = target_mod.main(
            [
                "--base-ref",
                "main",
                "--head-ref",
                "release/next",
                "--base-repo",
                "mitchell-abbott/stewardkit",
                "--head-repo",
                "mitchell-abbott/stewardkit",
                f"--is-draft={bad_draft}",
                "--json",
            ]
        )
        assert rc_bad_draft == 1
        err_payload = json.loads(capsys.readouterr().out)
        assert err_payload["ok"] is False
        assert "--is-draft" in err_payload["error"]

    # Valid --is-draft=true / --is-draft=false values work via CLI (case-insensitive, trimmed)
    rc_draft_true = target_mod.main(
        [
            "--base-ref",
            "main",
            "--head-ref",
            "release/next",
            "--base-repo",
            "mitchell-abbott/stewardkit",
            "--head-repo",
            "mitchell-abbott/stewardkit",
            "--is-draft= TRUE ",
            "--file",
            "src/stewardkit/cli.py",
            "--json",
        ]
    )
    assert rc_draft_true == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    rc_draft_false = target_mod.main(
        [
            "--base-ref",
            "main",
            "--head-ref",
            "release/next",
            "--base-repo",
            "mitchell-abbott/stewardkit",
            "--head-repo",
            "mitchell-abbott/stewardkit",
            "--is-draft=false",
            "--labels-json",
            '["allow-main"]',
            "--file",
            "src/stewardkit/cli.py",
            "--json",
        ]
    )
    assert rc_draft_false == 1
    payload_false = json.loads(capsys.readouterr().out)
    assert payload_false["ok"] is False
    assert ".github/workflows/release.yml" in " ".join(payload_false["remediation"])
