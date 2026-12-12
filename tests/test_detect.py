"""Unit tests for `stewardkit init --detect` read-only repository discovery."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import pytest

from stewardkit.cli import main
from stewardkit.config import CONFIG_FILENAME, LOCAL_CONFIG_FILENAME
from stewardkit.detect import DetectError, RepoDetectionReport, detect_repo_onboarding
from stewardkit.markers import END_MARKER, START_MARKER


def _git(repo: Path, *args: str, env: dict[str, str] | None = None) -> str:
    merged_env = dict(os.environ)
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=merged_env,
    )
    return proc.stdout.strip()


def _snapshot_tree(root: Path) -> dict[str, tuple[str, int]]:
    snap: dict[str, tuple[str, int]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        base = Path(dirpath)
        for name in sorted(filenames):
            p = base / name
            rel = p.relative_to(root).as_posix()
            st = os.lstat(p)
            kind = "symlink" if p.is_symlink() else "file"
            snap[rel] = (kind, int(st.st_size))
    return snap


def test_init_detect_discovers_git_harnesses_languages_and_recommends_flags(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Sandboxed home with 2 installed harnesses and 1 specialist skill
    home = tmp_path / "home"
    (home / ".gemini" / "config").mkdir(parents=True)
    (home / ".claude" / "skills").mkdir(parents=True)
    skill_dir = home / ".gemini" / "config" / "skills" / "engineering-backend-architect"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: agency-backend-architect\ndescription: Backend architecture\n---\n# Skill\n",
        encoding="utf-8",
    )

    repo = tmp_path / "polyglot_repo"
    repo.mkdir()

    # Existing rule files: AGENTS.md (with managed markers) and GEMINI.md (plain user rules)
    agents_content = f"# Team Rules\n\n{START_MARKER}\nmanaged\n{END_MARKER}\n"
    gemini_content = "# Gemini Project Instructions\n"
    (repo / "AGENTS.md").write_text(agents_content, encoding="utf-8")
    (repo / "GEMINI.md").write_text(gemini_content, encoding="utf-8")
    (repo / "README.md").write_text("# Polyglot Repo\n", encoding="utf-8")
    (repo / ".gitignore").write_text("__pycache__/\n", encoding="utf-8")
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")

    # Multi-language tests: Python, Go, Rust, TypeScript
    (repo / "tests").mkdir()
    (repo / "tests" / "test_core.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (repo / "pkg" / "math").mkdir(parents=True)
    (repo / "pkg" / "math" / "math_test.go").write_text(
        "package math\nfunc TestAdd(t *testing.T) {}\n", encoding="utf-8"
    )
    (repo / "crates" / "engine" / "tests").mkdir(parents=True)
    (repo / "crates" / "engine" / "tests" / "engine_test.rs").write_text(
        "#[test]\nfn it_works() {}\n", encoding="utf-8"
    )
    (repo / "web" / "src").mkdir(parents=True)
    (repo / "web" / "src" / "app.test.ts").write_text(
        "test('renders', () => {});\n", encoding="utf-8"
    )

    # Symlink safety fixtures pointing outside repo (must NEVER be followed)
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_rule = outside / "secret_claude.md"
    outside_rule.write_text("# OUTSIDE SECRET\n", encoding="utf-8")
    outside_tests = outside / "outside_tests"
    outside_tests.mkdir()
    (outside_tests / "test_escape.py").write_text("def test_escape():\n    pass\n", encoding="utf-8")
    try:
        (repo / "CLAUDE.md").symlink_to(outside_rule)
        (repo / "linked_tests").symlink_to(outside_tests)
    except (OSError, NotImplementedError):
        pass

    # Initialize git with non-main default branch 'master' and 2 distinct authors
    subprocess.run(["git", "init", "-b", "master", str(repo)], check=True, capture_output=True)
    _git(repo, "config", "commit.gpgsign", "false")
    _git(repo, "add", "-A")
    _git(
        repo,
        "commit",
        "-m",
        "initial commit by alice",
        env={
            "GIT_AUTHOR_NAME": "Alice",
            "GIT_AUTHOR_EMAIL": "alice@example.com",
            "GIT_COMMITTER_NAME": "Alice",
            "GIT_COMMITTER_EMAIL": "alice@example.com",
        },
    )
    (repo / "README.md").write_text("# Polyglot Repo\n\nUpdated.\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(
        repo,
        "commit",
        "-m",
        "docs update by bob",
        env={
            "GIT_AUTHOR_NAME": "Bob",
            "GIT_AUTHOR_EMAIL": "bob@example.com",
            "GIT_COMMITTER_NAME": "Bob",
            "GIT_COMMITTER_EMAIL": "bob@example.com",
        },
    )

    before_snap = _snapshot_tree(repo)
    report = detect_repo_onboarding(repo, home_dir=home)
    after_snap = _snapshot_tree(repo)

    # Purely read-only: zero files created or modified
    assert before_snap == after_snap
    assert not (repo / CONFIG_FILENAME).exists()

    assert isinstance(report, RepoDetectionReport)
    assert report.is_git_repo is True
    assert report.default_branch == "master"
    assert report.commit_count == 2
    assert report.author_count == 2
    assert report.has_workflows is True
    assert report.has_codeowners is False
    assert report.team_detected is True
    assert report.has_stewardkit_config is False
    assert report.has_local_config is False
    assert report.has_readme is True
    assert report.gitignore_has_local_config is False
    assert report.existing_docs == {
        "intent": False,
        "how_it_works": False,
        "tests": False,
        "findings": False,
        "nits_dir": False,
    }

    # Rule files: AGENTS.md (markers=True), GEMINI.md (markers=False); symlinked CLAUDE.md skipped!
    rules_by_path = {rf.path: rf for rf in report.existing_rule_files}
    assert set(rules_by_path) == {"AGENTS.md", "GEMINI.md"}
    assert rules_by_path["AGENTS.md"].has_managed_markers is True
    assert rules_by_path["AGENTS.md"].bytes == len(agents_content.encode("utf-8"))
    assert rules_by_path["GEMINI.md"].has_managed_markers is False
    assert rules_by_path["GEMINI.md"].bytes == len(gemini_content.encode("utf-8"))

    # Harnesses & skills
    assert "antigravity" in report.installed_harnesses
    assert "claude" in report.installed_harnesses
    assert report.specialist_skill_count == 1

    # Universal test discovery (symlinked linked_tests/test_escape.py was NOT traversed!)
    assert report.detected_test_files == 4
    assert set(report.detected_languages) == {"Python", "JS/TS/TSX", "Go", "Rust"}
    assert set(report.detected_test_roots) == {"crates/engine/tests", "pkg", "tests", "web"}
    assert "linked_tests" not in report.detected_test_roots
    assert report.scan_truncated is False

    # Recommendations
    assert report.recommended_profile == "standard"
    assert report.recommended_team is True
    assert report.recommended_antigravity_file == "GEMINI.md"
    assert report.recommended_default_branch == "master"
    assert "--team" in report.recommended_flags
    assert "--update-gitattributes" in report.recommended_flags
    assert "--antigravity-file" in report.recommended_flags
    assert "GEMINI.md" in report.recommended_flags
    assert "--default-branch" in report.recommended_flags
    assert "master" in report.recommended_flags
    assert "--test-roots" in report.recommended_flags
    assert "--update-gitignore" in report.recommended_flags
    assert "--scaffold-docs" in report.recommended_flags
    assert report.recommended_command.startswith("stewardkit init ")

    # CLI --detect --json & human output remain purely read-only
    rc_json = main(["init", str(repo), "--detect", "--home", str(home), "--json"])
    assert rc_json == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["detect"] is True
    assert payload["team_detected"] is True
    assert payload["detected_test_files"] == 4
    assert payload["recommended_antigravity_file"] == "GEMINI.md"
    assert _snapshot_tree(repo) == before_snap

    rc_human = main(["init", str(repo), "--detect", "--home", str(home)])
    assert rc_human == 0
    human_out = capsys.readouterr().out
    assert "recommended" in human_out
    assert "stewardkit init" in human_out
    assert _snapshot_tree(repo) == before_snap

    # When .gitignore already includes .stewardkit.local.toml, --update-gitignore is omitted
    (repo / ".gitignore").write_text(f"__pycache__/\n{LOCAL_CONFIG_FILENAME}\n", encoding="utf-8")
    report_gi = detect_repo_onboarding(repo, home_dir=home)
    assert report_gi.gitignore_has_local_config is True
    assert "--update-gitignore" not in report_gi.recommended_flags

    # Reject combining --detect with mutating flags
    for bad_argv in (
        ["init", str(repo), "--detect", "--force"],
        ["init", str(repo), "--detect", "--team"],
        ["init", str(repo), "--detect", "--profile", "standard"],
        ["init", str(repo), "--detect", "--dry-run"],
        ["init", str(repo), "--detect", "--scaffold-docs"],
        ["init", str(repo), "--detect", "--update-gitignore"],
        ["init", str(repo), "--home", str(home)],
    ):
        assert main(bad_argv) == 1
        err = capsys.readouterr().err
        assert "FAIL" in err

    # Non-existent repo raises DetectError
    with pytest.raises(DetectError, match="does not exist"):
        detect_repo_onboarding(tmp_path / "does_not_exist", home_dir=home)
