"""Unit tests for `stewardkit doctor` diagnostics."""

from __future__ import annotations

from collections import namedtuple
import json
from pathlib import Path
import subprocess
import sys
import pytest

from stewardkit.cli import main
from stewardkit.config import (
    CONFIG_FILENAME,
    DEFAULT_BLOCKED_STAGED_GLOBS,
    DEFAULT_SPECIALIST_CATALOG,
    LOCAL_CONFIG_FILENAME,
    ConfigError,
    load_config,
    user_config_path,
    write_config,
    write_user_config,
)
from stewardkit.doctor import (
    _matches_blocked_staged_glob,
    has_failures,
    matches_blocked_staged_glob,
    run_doctor,
    validate_kit_manifests,
)
from stewardkit.harnesses import ANTIGRAVITY_MAX_RULE_BYTES
from stewardkit.installer import MANAGED_SKILL_NAMES, init_repo, install_global
from stewardkit.test_parity import SUPPORTED_LANGUAGE_SUMMARY

_DiskUsage = namedtuple("_DiskUsage", ["total", "used", "free"])


def _healthy_kit(root: Path) -> Path:
    kit = root / "kit"
    kit.mkdir(parents=True)
    (kit / "plugin.json").write_text(
        json.dumps(
            {
                "name": "stewardkit",
                "description": "Workflow kit plugin",
                "suggestedPrompts": ["Prompt 1", "Prompt 2", "Prompt 3"],
            }
        ),
        encoding="utf-8",
    )
    (kit / ".claude-plugin").mkdir()
    (kit / ".claude-plugin" / "plugin.json").write_text(
        json.dumps({"name": "stewardkit", "version": "0.1.0", "skills": "./skills"}),
        encoding="utf-8",
    )
    (kit / "rules").mkdir()
    (kit / "rules" / "AGENTS.md").write_text("# Workflow Rules\nKeep clean.\n", encoding="utf-8")
    for skill in MANAGED_SKILL_NAMES:
        sdir = kit / "skills" / skill
        sdir.mkdir(parents=True)
        (sdir / "SKILL.md").write_text(
            f"---\nname: {skill}\ndescription: Description for {skill}\n---\n\n# {skill}\n",
            encoding="utf-8",
        )
    return kit


def _init_git_repo(repo: Path, branch: str = "feat/demo", default_branch: str = "main") -> None:
    subprocess.run(
        ["git", "init", "-b", default_branch, str(repo)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "test@example.com"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Test User"],
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "initial"],
        check=True,
        capture_output=True,
    )
    if branch != default_branch:
        subprocess.run(
            ["git", "-C", str(repo), "checkout", "-b", branch],
            check=True,
            capture_output=True,
        )


def _add_user_specialist(home: Path) -> None:
    spec = home / ".gemini/config/skills/engineering-backend-architect"
    spec.mkdir(parents=True, exist_ok=True)
    (spec / "SKILL.md").write_text(
        "---\nname: engineering-backend-architect\ndescription: Backend specialist\n---\n",
        encoding="utf-8",
    )


def _setup_healthy_repo(
    tmp_path: Path,
    *,
    with_specialist: bool = True,
    require_tests_doc_parity: bool = True,
) -> tuple[Path, Path, Path]:
    kit = _healthy_kit(tmp_path)
    home = tmp_path / "home"
    install_global(kit_root=kit, home_dir=home, mode="symlink", install_all=True)
    if with_specialist:
        _add_user_specialist(home)

    repo = tmp_path / "repo"
    init_repo(repo, require_tests_doc_parity=require_tests_doc_parity)
    (repo / "tests").mkdir()
    (repo / "docs").mkdir()
    (repo / "tests" / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (repo / "docs" / "tests.md").write_text(
        "# Tests\n\n## Core\n\n### tests/test_ok.py\n\n- test_ok: Always ok.\n",
        encoding="utf-8",
    )
    _init_git_repo(repo, branch="feat/demo")
    return kit, home, repo


def test_doctor_passes_healthy_repo_and_global_install(tmp_path: Path) -> None:
    kit, home, repo = _setup_healthy_repo(tmp_path)
    results = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
        python_version_info=(3, 12, 0),
    )
    assert not has_failures(results)
    by_name = {r.name: r.status for r in results}
    assert by_name == {
        "python_version": "PASS",
        "disk_space": "PASS",
        "kit_manifests": "PASS",
        "global_install": "PASS",
        "specialists": "PASS",
        "user_config": "PASS",
        "local_config": "PASS",
        "repo_sync": "PASS",
        "git_hygiene": "PASS",
        "tests_parity": "PASS",
        "nits_hygiene": "PASS",
    }
    names_order = [r.name for r in results]
    assert names_order.index("user_config") + 1 == names_order.index("local_config")
    user_res = next(r for r in results if r.name == "user_config")
    assert user_res.detail.startswith("no user config (")
    local_res = next(r for r in results if r.name == "local_config")
    assert local_res.detail == f"no {LOCAL_CONFIG_FILENAME} overrides"
    manifest = next(r for r in results if r.name == "kit_manifests")
    assert "4 skill(s)" in manifest.detail
    global_res = next(r for r in results if r.name == "global_install")
    for harness_id in (
        "opencode",
        "pi",
        "qwen",
        "deepseek",
        "goose",
        "hermes",
        "cursor",
        "windsurf",
        "gemini",
        "cline",
        "roo",
        "amp",
        "kiro",
        "factory",
    ):
        assert harness_id in global_res.detail


def test_doctor_fails_on_invalid_plugin_json_keys_or_too_many_suggested_prompts(
    tmp_path: Path,
) -> None:
    kit, home, repo = _setup_healthy_repo(tmp_path)
    (kit / "plugin.json").write_text(
        json.dumps(
            {
                "name": "stewardkit",
                "description": "Test",
                "bogusKey": True,
                "suggestedPrompts": ["1", "2", "3", "4"],
            }
        ),
        encoding="utf-8",
    )
    results = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    manifest = next(r for r in results if r.name == "kit_manifests")
    assert manifest.status == "FAIL"
    assert "bogusKey" in manifest.detail
    assert "suggestedPrompts" in manifest.detail


def test_doctor_fails_on_frontmatter_in_rules_agents_md_or_skill_name_mismatch(
    tmp_path: Path,
) -> None:
    kit, home, repo = _setup_healthy_repo(tmp_path)
    (kit / "rules" / "AGENTS.md").write_text(
        "---\ntrigger: always_on\n---\n# Bad frontmatter\n",
        encoding="utf-8",
    )
    skill_md = kit / "skills" / MANAGED_SKILL_NAMES[0] / "SKILL.md"
    skill_md.write_text("---\nname: wrong-name\ndescription: x\n---\n", encoding="utf-8")

    results = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    manifest = next(r for r in results if r.name == "kit_manifests")
    assert manifest.status == "FAIL"
    assert "frontmatter" in manifest.detail
    assert "wrong-name" in manifest.detail


def test_doctor_fails_on_broken_global_symlink_low_disk_or_old_python(tmp_path: Path) -> None:
    kit, home, repo = _setup_healthy_repo(tmp_path)
    broken = home / ".claude/skills" / MANAGED_SKILL_NAMES[0]
    broken.unlink()
    broken.symlink_to(tmp_path / "does-not-exist")

    results = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 98 * 1024**3, 2 * 1024**3),
        python_version_info=(3, 10, 9),
    )
    by_name = {r.name: r.status for r in results}
    assert by_name["python_version"] == "FAIL"
    assert by_name["disk_space"] == "FAIL"
    assert by_name["global_install"] == "FAIL"


def test_doctor_fails_when_env_or_db_is_staged_and_warns_dirty_main(tmp_path: Path) -> None:
    kit, home, repo = _setup_healthy_repo(tmp_path)
    subprocess.run(["git", "-C", str(repo), "checkout", "main"], check=True, capture_output=True)
    (repo / "scratch.txt").write_text("dirty on main\n", encoding="utf-8")

    warn_results = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    git_warn = next(r for r in warn_results if r.name == "git_hygiene")
    assert git_warn.status == "WARN"

    (repo / ".env").write_text("SECRET=123\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-f", ".env"], check=True, capture_output=True)
    fail_results = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    git_fail = next(r for r in fail_results if r.name == "git_hygiene")
    assert git_fail.status == "FAIL"
    assert ".env" in git_fail.detail


def test_doctor_fails_on_repo_sync_drift_or_tests_parity_mismatch(tmp_path: Path) -> None:
    kit, home, repo = _setup_healthy_repo(tmp_path)
    (repo / "CLAUDE.md").write_text("drifted\n", encoding="utf-8")
    (repo / "tests" / "test_ok.py").write_text(
        "def test_ok(): pass\ndef test_extra_undocumented(): pass\n",
        encoding="utf-8",
    )

    results = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    by_name = {r.name: r.status for r in results}
    assert by_name["repo_sync"] == "FAIL"
    assert by_name["tests_parity"] == "FAIL"


def test_doctor_disk_space_honors_zero_disable_custom_threshold_and_disk_check_path(
    tmp_path: Path,
) -> None:
    kit, home, repo = _setup_healthy_repo(tmp_path)
    cfg = load_config(repo)

    # 1. min_free_disk_gb = 0 disables the check cleanly
    cfg.hygiene.min_free_disk_gb = 0.0
    write_config(repo, cfg)
    disabled = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(10 * 1024**3, 10 * 1024**3, 0),
    )
    disk_disabled = next(r for r in disabled if r.name == "disk_space")
    assert disk_disabled.status == "PASS"
    assert "disabled" in disk_disabled.detail

    # 2. Relative in-repo disk_check_path in shared config passes cleanly
    in_repo_dir = repo / "data"
    in_repo_dir.mkdir()
    cfg.hygiene.min_free_disk_gb = 5.0
    cfg.hygiene.disk_check_path = "data"
    write_config(repo, cfg)
    seen_paths: list[Path] = []

    def _capture(p: Path) -> _DiskUsage:
        seen_paths.append(p)
        return _DiskUsage(100 * 1024**3, 94 * 1024**3, 6 * 1024**3)

    passed_rel = run_doctor(repo_root=repo, home_dir=home, kit_root=kit, disk_usage_fn=_capture)
    assert next(r for r in passed_rel if r.name == "disk_space").status == "PASS"
    assert seen_paths == [in_repo_dir.resolve()]

    # 3. External disk_check_path in shared .stewardkit.toml returns WARN without probing host
    custom_vol = tmp_path / "custom-vol"
    custom_vol.mkdir()
    for shared_external in (str(custom_vol), "../custom-vol", str(tmp_path / "missing-mount")):
        cfg.hygiene.disk_check_path = shared_external
        write_config(repo, cfg)
        seen_paths.clear()
        warn_res = run_doctor(repo_root=repo, home_dir=home, kit_root=kit, disk_usage_fn=_capture)
        disk_warn = next(r for r in warn_res if r.name == "disk_space")
        assert disk_warn.status == "WARN"
        assert LOCAL_CONFIG_FILENAME in disk_warn.detail
        assert seen_paths == []

    # 4. External disk_check_path in .stewardkit.local.toml is honored (PASS existing, FAIL missing)
    cfg.hygiene.disk_check_path = ""
    write_config(repo, cfg)
    local_file = repo / LOCAL_CONFIG_FILENAME
    local_file.write_text(
        f'[stewardkit.hygiene]\ndisk_check_path = {json.dumps(str(custom_vol))}\n',
        encoding="utf-8",
    )
    seen_paths.clear()
    passed_local = run_doctor(repo_root=repo, home_dir=home, kit_root=kit, disk_usage_fn=_capture)
    assert next(r for r in passed_local if r.name == "disk_space").status == "PASS"
    assert seen_paths == [custom_vol]

    missing_mount = tmp_path / "missing-mount"
    local_file.write_text(
        f'[stewardkit.hygiene]\ndisk_check_path = {json.dumps(str(missing_mount))}\n',
        encoding="utf-8",
    )
    missing_res = run_doctor(repo_root=repo, home_dir=home, kit_root=kit)
    disk_missing = next(r for r in missing_res if r.name == "disk_space")
    assert disk_missing.status == "FAIL"
    assert "does not exist" in disk_missing.detail

    # 5. OSError from disk_usage_fn returns FAIL cleanly instead of crashing
    local_file.unlink()

    def _boom(_p: Path) -> _DiskUsage:
        raise OSError("device not ready")

    oserr_res = run_doctor(repo_root=repo, home_dir=home, kit_root=kit, disk_usage_fn=_boom)
    disk_oserr = next(r for r in oserr_res if r.name == "disk_space")
    assert disk_oserr.status == "FAIL"
    assert "device not ready" in disk_oserr.detail


def test_doctor_honors_custom_git_branch_blocked_globs_and_disabled_tests_parity(
    tmp_path: Path,
) -> None:
    kit, home, repo = _setup_healthy_repo(tmp_path)
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "trunk"], check=True, capture_output=True)

    cfg = load_config(repo)
    cfg.git.default_branch = "trunk"
    cfg.git.blocked_staged_globs = ["secrets/*", "*.secret"]
    cfg.bar.require_tests_doc_parity = False
    write_config(repo, cfg)

    # Undocumented test is skipped cleanly when require_tests_doc_parity = false
    (repo / "tests" / "test_ok.py").write_text(
        "def test_ok(): pass\ndef test_undocumented(): pass\n",
        encoding="utf-8",
    )

    # Dirty on configured default_branch ("trunk") warns
    res_warn = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    assert next(r for r in res_warn if r.name == "git_hygiene").status == "WARN"
    assert next(r for r in res_warn if r.name == "tests_parity").status == "PASS"

    # Staging a file matching custom blocked_staged_globs fails git_hygiene
    (repo / "secrets").mkdir()
    (repo / "secrets" / "token.txt").write_text("abc\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(repo), "add", "-f", "secrets/token.txt"],
        check=True,
        capture_output=True,
    )
    res_fail = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    git_fail = next(r for r in res_fail if r.name == "git_hygiene")
    assert git_fail.status == "FAIL"
    assert "secrets/token.txt" in git_fail.detail


def test_doctor_specialists_check_warns_with_catalog_or_passes_when_disabled_or_installed(
    tmp_path: Path,
) -> None:
    kit, home, repo = _setup_healthy_repo(tmp_path, with_specialist=False)

    # No user specialists + default non-empty catalog -> advisory WARN (never FAIL)
    res_warn = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    spec_warn = next(r for r in res_warn if r.name == "specialists")
    assert spec_warn.status == "WARN"
    assert DEFAULT_SPECIALIST_CATALOG in spec_warn.detail
    assert not has_failures(res_warn)

    # Empty recommended_specialist_catalog -> PASS cleanly even with no user specialists
    cfg = load_config(repo)
    cfg.recommended_specialist_catalog = ""
    write_config(repo, cfg)
    res_disabled = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    spec_disabled = next(r for r in res_disabled if r.name == "specialists")
    assert spec_disabled.status == "PASS"

    # Once a non-stewardkit user specialist exists -> PASS even with default catalog enabled
    cfg.recommended_specialist_catalog = DEFAULT_SPECIALIST_CATALOG
    write_config(repo, cfg)
    _add_user_specialist(home)
    res_found = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    spec_found = next(r for r in res_found if r.name == "specialists")
    assert spec_found.status == "PASS"
    assert "1 user-level specialist skill" in spec_found.detail


def test_doctor_validates_claude_plugin_skills_and_exact_24000_byte_rules_cap(
    tmp_path: Path,
) -> None:
    kit = _healthy_kit(tmp_path)
    assert validate_kit_manifests(kit) == []

    # List of existing relative skill paths is accepted
    claude_json = kit / ".claude-plugin" / "plugin.json"
    claude_json.write_text(
        json.dumps({"name": "stewardkit", "skills": ["./skills"]}),
        encoding="utf-8",
    )
    assert validate_kit_manifests(kit) == []

    # Missing, empty, nonexistent, escaping, or cyclic-symlink skills paths are rejected
    loop_a = kit / "loop_skills_a"
    loop_b = kit / "loop_skills_b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)
    for bad_payload, fragment in [
        ({"name": "stewardkit"}, "missing 'skills'"),
        ({"name": "stewardkit", "skills": ""}, "non-empty string"),
        ({"name": "stewardkit", "skills": []}, "non-empty string"),
        ({"name": "stewardkit", "skills": "./missing-dir"}, "does not exist"),
        ({"name": "stewardkit", "skills": "../outside"}, "escapes kit root"),
        ({"name": "stewardkit", "skills": "./loop_skills_a"}, "cannot be resolved"),
    ]:
        claude_json.write_text(json.dumps(bad_payload), encoding="utf-8")
        errs = validate_kit_manifests(kit)
        assert any(fragment in e for e in errs), (bad_payload, errs)
    loop_a.unlink()
    loop_b.unlink()

    # Restore valid Claude manifest and check exact 24,000-byte rules/AGENTS.md boundary
    claude_json.write_text(
        json.dumps({"name": "stewardkit", "skills": "./skills"}),
        encoding="utf-8",
    )
    rules_md = kit / "rules" / "AGENTS.md"
    rules_md.write_bytes(b"x" * ANTIGRAVITY_MAX_RULE_BYTES)
    assert validate_kit_manifests(kit) == []

    rules_md.write_bytes(b"x" * (ANTIGRAVITY_MAX_RULE_BYTES + 1))
    size_errs = validate_kit_manifests(kit)
    assert any("24,000 bytes" in e for e in size_errs)


def test_doctor_allows_staged_git_rm_of_blocked_file(tmp_path: Path) -> None:
    kit, home, repo = _setup_healthy_repo(tmp_path)
    # Force-commit an accidentally tracked .env file, then stage its deletion with `git rm`
    (repo / ".env").write_text("SECRET=123\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-f", ".env"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "track env"],
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "-C", str(repo), "rm", ".env"], check=True, capture_output=True)

    res_rm = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    assert next(r for r in res_rm if r.name == "git_hygiene").status == "PASS"

    # Re-adding .env as a staged addition must still FAIL
    (repo / ".env").write_text("SECRET=456\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-f", ".env"], check=True, capture_output=True)
    res_add = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    assert next(r for r in res_add if r.name == "git_hygiene").status == "FAIL"


def test_doctor_rejects_negative_nan_and_inf_min_free_disk_gb_override(tmp_path: Path) -> None:
    kit, home, repo = _setup_healthy_repo(tmp_path)
    for bad_val in (-5.0, float("nan"), float("inf")):
        results = run_doctor(
            repo_root=repo,
            home_dir=home,
            kit_root=kit,
            min_free_gb=bad_val,
            disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
        )
        disk = next(r for r in results if r.name == "disk_space")
        assert disk.status == "FAIL"
        assert "invalid min_free_disk_gb override" in disk.detail

    assert (
        main(
            [
                "doctor",
                str(repo),
                "--home",
                str(home),
                "--kit-root",
                str(kit),
                "--min-free-disk-gb",
                "-5",
            ]
        )
        == 1
    )
    assert (
        main(
            [
                "doctor",
                str(repo),
                "--home",
                str(home),
                "--kit-root",
                str(kit),
                "--min-free-disk-gb",
                "nan",
            ]
        )
        == 1
    )


@pytest.mark.parametrize(
    ("harness_id", "skills_rel"),
    [
        ("opencode", ".config/opencode/skills"),
        ("pi", ".pi/agent/skills"),
        ("qwen", ".qwen/skills"),
        ("deepseek", ".dsh/skills"),
        ("goose", ".config/goose/skills"),
        ("hermes", ".hermes/skills"),
        ("cursor", ".cursor/skills"),
        ("windsurf", ".codeium/windsurf/skills"),
        ("gemini", ".gemini/skills"),
        ("cline", ".cline/skills"),
        ("roo", ".roo/skills"),
        ("amp", ".config/amp/skills"),
        ("kiro", ".kiro/skills"),
        ("factory", ".factory/skills"),
    ],
)
def test_doctor_detects_extended_harnesses_global_install_and_user_specialists(
    tmp_path: Path,
    harness_id: str,
    skills_rel: str,
) -> None:
    kit = _healthy_kit(tmp_path)
    home = tmp_path / "home"
    if harness_id == "windsurf":
        (home / ".windsurf").mkdir(parents=True)
    install_global(kit_root=kit, home_dir=home, harnesses=[harness_id], mode="symlink")

    spec_dir = home / skills_rel / f"my-{harness_id}-specialist"
    spec_dir.mkdir(parents=True)
    (spec_dir / "SKILL.md").write_text(
        f"---\nname: my-{harness_id}-specialist\ndescription: Custom {harness_id} specialist\n---\n",
        encoding="utf-8",
    )
    if harness_id == "windsurf":
        alt_spec = home / ".windsurf/skills/my-windsurf-alt-specialist"
        alt_spec.mkdir(parents=True)
        (alt_spec / "SKILL.md").write_text(
            "---\nname: my-windsurf-alt-specialist\ndescription: Alt-root Windsurf specialist\n---\n",
            encoding="utf-8",
        )
    if harness_id == "hermes":
        # Hermes also organizes skills 2 levels deep (`<category>/<skill>/SKILL.md`),
        # while hidden directories and managed `steward-*` skills must be ignored.
        nested_spec = home / skills_rel / "research" / "arxiv"
        nested_spec.mkdir(parents=True)
        (nested_spec / "SKILL.md").write_text(
            "---\nname: arxiv\ndescription: Nested research skill\n---\n",
            encoding="utf-8",
        )
        hidden_spec = home / skills_rel / ".git" / "hidden-skill"
        hidden_spec.mkdir(parents=True)
        (hidden_spec / "SKILL.md").write_text(
            "---\nname: hidden-skill\ndescription: Ignored hidden dir\n---\n",
            encoding="utf-8",
        )
        managed_nested = home / skills_rel / "research" / MANAGED_SKILL_NAMES[0]
        managed_nested.mkdir(parents=True)
        (managed_nested / "SKILL.md").write_text(
            f"---\nname: {MANAGED_SKILL_NAMES[0]}\ndescription: Ignored managed skill\n---\n",
            encoding="utf-8",
        )
        # Broken and cyclic symlink category dirs must be safely ignored by _discover_specialist_skills
        (home / skills_rel / "broken-category").symlink_to(
            tmp_path / "missing-category-target", target_is_directory=True
        )
        cyc_cat_a = home / skills_rel / "cyclic-cat-a"
        cyc_cat_b = home / skills_rel / "cyclic-cat-b"
        cyc_cat_a.symlink_to(cyc_cat_b, target_is_directory=True)
        cyc_cat_b.symlink_to(cyc_cat_a, target_is_directory=True)

    repo = tmp_path / "repo"
    init_repo(repo, harnesses=[harness_id])
    (repo / "tests").mkdir()
    (repo / "docs").mkdir()
    (repo / "tests" / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (repo / "docs" / "tests.md").write_text(
        "# Tests\n\n## Core\n\n### tests/test_ok.py\n\n- test_ok: Always ok.\n",
        encoding="utf-8",
    )
    _init_git_repo(repo, branch=f"feat/{harness_id}")

    res_ok = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    assert not has_failures(res_ok)
    global_res = next(r for r in res_ok if r.name == "global_install")
    assert global_res.status == "PASS"
    assert harness_id in global_res.detail
    spec_res = next(r for r in res_ok if r.name == "specialists")
    assert spec_res.status == "PASS"
    assert harness_id in spec_res.detail
    if harness_id in {"hermes", "windsurf"}:
        assert "found 2 user-level specialist skill(s)" in spec_res.detail

    # Broken symlink under harness global skills dir (and alt dir for Windsurf) must fail global_install
    if harness_id == "windsurf":
        alt_broken = home / ".windsurf/skills" / MANAGED_SKILL_NAMES[0]
        alt_target = alt_broken.resolve()
        alt_broken.unlink()
        alt_broken.symlink_to(tmp_path / "missing-alt-skill")
        res_alt_broken = run_doctor(
            repo_root=repo,
            home_dir=home,
            kit_root=kit,
            disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
        )
        assert next(r for r in res_alt_broken if r.name == "global_install").status == "FAIL"
        alt_broken.unlink()
        alt_broken.symlink_to(alt_target)

    broken = home / skills_rel / MANAGED_SKILL_NAMES[0]
    broken.unlink()
    broken.symlink_to(tmp_path / "missing-skill")
    res_broken = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    assert next(r for r in res_broken if r.name == "global_install").status == "FAIL"


def test_doctor_local_config_reports_active_overrides_failures_and_blocks_staging(
    tmp_path: Path,
) -> None:
    kit, home, repo = _setup_healthy_repo(tmp_path)
    local_file = repo / LOCAL_CONFIG_FILENAME

    # 1. Valid local overrides are reported clearly, applied to doctor checks, and leave repo_sync clean
    local_file.write_text(
        "[stewardkit]\n"
        'orchestration_mode = "single-agent"\n'
        "[stewardkit.docs]\n"
        'timezone = "America/Chicago"\n'
        "[stewardkit.hygiene]\n"
        "min_free_disk_gb = 0.0\n",
        encoding="utf-8",
    )
    res_active = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(10 * 1024**3, 10 * 1024**3, 0),
    )
    assert not has_failures(res_active)
    local_check = next(r for r in res_active if r.name == "local_config")
    assert local_check.status == "PASS"
    assert (
        local_check.detail
        == f"active overrides in {LOCAL_CONFIG_FILENAME}: "
        "orchestration_mode, docs.timezone, hygiene.min_free_disk_gb"
    )
    assert next(r for r in res_active if r.name == "disk_space").status == "PASS"
    assert next(r for r in res_active if r.name == "repo_sync").status == "PASS"

    # 2. Staging .stewardkit.local.toml fails git_hygiene via default blocked_staged_globs
    subprocess.run(
        ["git", "-C", str(repo), "add", "-f", LOCAL_CONFIG_FILENAME],
        check=True,
        capture_output=True,
    )
    res_staged = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    git_res = next(r for r in res_staged if r.name == "git_hygiene")
    assert git_res.status == "FAIL"
    assert LOCAL_CONFIG_FILENAME in git_res.detail
    subprocess.run(
        ["git", "-C", str(repo), "reset", "HEAD", "--", LOCAL_CONFIG_FILENAME],
        check=True,
        capture_output=True,
    )

    # 3. Locked key in .stewardkit.local.toml fails local_config while repo_sync stays PASS
    local_file.write_text('[stewardkit]\nprofile = "light"\n', encoding="utf-8")
    res_bad = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    assert has_failures(res_bad)
    bad_local = next(r for r in res_bad if r.name == "local_config")
    assert bad_local.status == "FAIL"
    assert "locked" in bad_local.detail
    assert next(r for r in res_bad if r.name == "repo_sync").status == "PASS"


def test_doctor_tests_parity_disabled_by_default_and_warns_on_unsupported_languages(
    tmp_path: Path,
) -> None:
    kit = _healthy_kit(tmp_path)
    home = tmp_path / "home"
    install_global(kit_root=kit, home_dir=home, mode="symlink", install_all=True)
    _add_user_specialist(home)

    # 1. Default "standard" profile (require_tests_doc_parity = false) passes even without docs/tests.md
    std_repo = tmp_path / "std_repo"
    init_repo(std_repo)
    _init_git_repo(std_repo, branch="feat/std")
    res_std = run_doctor(
        repo_root=std_repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    assert not has_failures(res_std)
    parity_std = next(r for r in res_std if r.name == "tests_parity")
    assert parity_std.status == "PASS"
    assert parity_std.detail == "disabled by config (bar.require_tests_doc_parity = false)"

    # 2. Strict profile with unsupported-language tests (discovered == 0) emits advisory WARN
    poly_repo = tmp_path / "poly_repo"
    init_repo(poly_repo, profile="strict", scaffold_docs=True)
    (poly_repo / "tests").mkdir()
    (poly_repo / "tests" / "UserSpec.hs").write_text("module UserSpec where\n", encoding="utf-8")
    (poly_repo / "tests" / "auth_test.clj").write_text("(ns auth-test)\n", encoding="utf-8")
    _init_git_repo(poly_repo, branch="feat/poly")

    res_poly = run_doctor(
        repo_root=poly_repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    assert not has_failures(res_poly)
    parity_poly = next(r for r in res_poly if r.name == "tests_parity")
    assert parity_poly.status == "WARN"
    assert SUPPORTED_LANGUAGE_SUMMARY in parity_poly.detail
    assert "bar.require_tests_doc_parity = false" in parity_poly.detail

    # 3. Missing docs/tests.md with unsupported-language tests under strict profile also hints cleanly
    (poly_repo / "docs" / "tests.md").unlink()
    res_poly_missing = run_doctor(
        repo_root=poly_repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    parity_missing = next(r for r in res_poly_missing if r.name == "tests_parity")
    assert parity_missing.status == "WARN"
    assert SUPPORTED_LANGUAGE_SUMMARY in parity_missing.detail
    assert "bar.require_tests_doc_parity = false" in parity_missing.detail


def test_doctor_local_config_when_shared_config_missing_or_broken(
    tmp_path: Path,
) -> None:
    kit = _healthy_kit(tmp_path)
    home = tmp_path / "home"
    install_global(kit_root=kit, home_dir=home, mode="symlink", install_all=True)

    # Case A: .stewardkit.toml absent, valid .stewardkit.local.toml present -> overrides are genuinely active
    uninit_repo = tmp_path / "uninit_repo"
    uninit_repo.mkdir()
    (uninit_repo / "README.md").write_text("# Uninit\n", encoding="utf-8")
    _init_git_repo(uninit_repo, branch="feat/uninit")
    (uninit_repo / LOCAL_CONFIG_FILENAME).write_text(
        "[stewardkit]\n"
        'recommended_specialist_catalog = ""\n'
        "[stewardkit.hygiene]\n"
        "min_free_disk_gb = 0.0\n",
        encoding="utf-8",
    )

    res_missing = run_doctor(
        repo_root=uninit_repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(10 * 1024**3, 10 * 1024**3, 0),
    )
    assert not has_failures(res_missing)
    local_missing = next(r for r in res_missing if r.name == "local_config")
    assert local_missing.status == "PASS"
    assert (
        local_missing.detail
        == f"active overrides in {LOCAL_CONFIG_FILENAME}: "
        "recommended_specialist_catalog, hygiene.min_free_disk_gb"
    )
    assert next(r for r in res_missing if r.name == "disk_space").status == "PASS"
    assert next(r for r in res_missing if r.name == "specialists").status == "PASS"
    sync_missing = next(r for r in res_missing if r.name == "repo_sync")
    assert sync_missing.status == "PASS"
    assert "global mode" in sync_missing.detail
    parity_missing = next(r for r in res_missing if r.name == "tests_parity")
    assert parity_missing.status == "PASS"
    assert "global mode" in parity_missing.detail

    # Case B: .stewardkit.toml exists and is broken, valid .stewardkit.local.toml present -> reported inactive
    broken_repo = tmp_path / "broken_repo"
    broken_repo.mkdir()
    (broken_repo / "README.md").write_text("# Broken\n", encoding="utf-8")
    _init_git_repo(broken_repo, branch="feat/broken")
    (broken_repo / CONFIG_FILENAME).write_text(
        '[stewardkit]\norchestration_mode = "invalid-mode"\n',
        encoding="utf-8",
    )
    (broken_repo / LOCAL_CONFIG_FILENAME).write_text(
        "[stewardkit.hygiene]\nmin_free_disk_gb = 0.0\n",
        encoding="utf-8",
    )

    res_broken = run_doctor(
        repo_root=broken_repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(10 * 1024**3, 10 * 1024**3, 0),
    )
    assert has_failures(res_broken)
    assert next(r for r in res_broken if r.name == "repo_sync").status == "FAIL"
    local_broken = next(r for r in res_broken if r.name == "local_config")
    assert local_broken.status == "PASS"
    assert (
        local_broken.detail
        == f"valid overrides in {LOCAL_CONFIG_FILENAME} "
        f"(inactive until {CONFIG_FILENAME} is valid): hygiene.min_free_disk_gb"
    )
    # Inactive local override must NOT disable the default disk_space threshold
    assert next(r for r in res_broken if r.name == "disk_space").status == "FAIL"


def test_doctor_ignores_third_party_plugin_json_and_handles_symlinked_repo_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kit, home, repo = _setup_healthy_repo(tmp_path)

    # Third-party repo has its own plugin.json + skills/ directory (e.g. Grafana panel plugin)
    (repo / "plugin.json").write_text(
        json.dumps({"name": "grafana-panel", "type": "panel", "id": "acme-panel"}),
        encoding="utf-8",
    )
    (repo / "skills").mkdir()
    (repo / "skills" / "custom.txt").write_text("unrelated\n", encoding="utf-8")

    # Without explicit kit_root, doctor must NOT treat repo as stewardkit root
    res_third_party = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=None,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    assert not has_failures(res_third_party)
    manifest = next(r for r in res_third_party if r.name == "kit_manifests")
    assert manifest.status == "PASS"
    assert str(kit.resolve()) in manifest.detail

    # Symlinked AGENTS.md and symlinked docs/tests.md turn into clean FAIL checks (never crash)
    outside = tmp_path / "outside.md"
    outside.write_text("# Outside\n", encoding="utf-8")
    (repo / "AGENTS.md").unlink()
    (repo / "AGENTS.md").symlink_to(outside)
    (repo / "docs" / "tests.md").unlink()
    (repo / "docs" / "tests.md").symlink_to(outside)

    res_sym = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    assert next(r for r in res_sym if r.name == "repo_sync").status == "FAIL"
    assert next(r for r in res_sym if r.name == "tests_parity").status == "FAIL"

    # Symlinked (or Windows junction) docs/nits/archive turns into clean nits_hygiene FAIL
    nits_dir = repo / "docs" / "nits"
    nits_dir.mkdir(parents=True, exist_ok=True)
    outside_archive = tmp_path / "outside_archive"
    outside_archive.mkdir()
    archive_link = nits_dir / "archive"
    archive_link.symlink_to(outside_archive, target_is_directory=True)

    res_arch_sym = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    hyg_arch_sym = next(r for r in res_arch_sym if r.name == "nits_hygiene")
    assert hyg_arch_sym.status == "FAIL"
    assert "symlink" in hyg_arch_sym.detail

    # Also verify simulated Windows junction on docs/nits/archive triggers FAIL via _is_symlink_or_junction
    archive_link.unlink()
    archive_link.mkdir()
    real_is_sym_or_junc = __import__("stewardkit.config", fromlist=["_is_symlink_or_junction"])._is_symlink_or_junction

    def _fake_junction(p: Path) -> bool:
        if p == archive_link:
            return True
        return real_is_sym_or_junc(p)

    monkeypatch.setattr("stewardkit.doctor._is_symlink_or_junction", _fake_junction)
    monkeypatch.setattr("stewardkit.config._is_symlink_or_junction", _fake_junction)
    res_arch_junc = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    hyg_arch_junc = next(r for r in res_arch_junc if r.name == "nits_hygiene")
    assert hyg_arch_junc.status == "FAIL"
    assert "symlink" in hyg_arch_junc.detail


def test_doctor_global_install_warns_on_partial_skills_or_incomplete_antigravity_plugin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kit = _healthy_kit(tmp_path)
    repo = tmp_path / "repo"
    init_repo(repo)
    _init_git_repo(repo, branch="feat/partial")

    # 1. Partial skills install (only 2 of 4 skills for claude) -> WARN listing missing skills
    home_partial = tmp_path / "home_partial"
    install_global(kit_root=kit, home_dir=home_partial, harnesses=["claude"], mode="copy")
    for drop in ("steward-sweep", "steward-intent-bar"):
        for child in sorted((home_partial / ".claude/skills" / drop).rglob("*"), reverse=True):
            child.unlink()
        (home_partial / ".claude/skills" / drop).rmdir()

    res_partial = run_doctor(
        repo_root=repo,
        home_dir=home_partial,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    g_partial = next(r for r in res_partial if r.name == "global_install")
    assert g_partial.status == "WARN"
    assert "steward-sweep" in g_partial.detail
    assert "steward-intent-bar" in g_partial.detail

    # 2. Incomplete Antigravity plugin (missing plugin.json and one skill) -> WARN
    home_ag = tmp_path / "home_ag"
    install_global(kit_root=kit, home_dir=home_ag, harnesses=["antigravity"], mode="copy")
    ag_dir = home_ag / ".gemini/config/plugins/stewardkit"
    (ag_dir / "plugin.json").unlink()
    (ag_dir / "skills" / "steward-init" / "SKILL.md").unlink()

    res_ag = run_doctor(
        repo_root=repo,
        home_dir=home_ag,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    g_ag = next(r for r in res_ag if r.name == "global_install")
    assert g_ag.status == "WARN"
    assert "plugin.json" in g_ag.detail
    assert "steward-init" in g_ag.detail

    # 3. OS-native config env var (APPDATA on Windows, XDG_CONFIG_HOME on POSIX)
    #    inside home_xdg agrees between install_global and doctor
    home_xdg = tmp_path / "home_xdg"
    xdg_dir = home_xdg / "custom_xdg"
    env_var = "APPDATA" if sys.platform == "win32" else "XDG_CONFIG_HOME"
    monkeypatch.setenv(env_var, str(xdg_dir))
    install_global(kit_root=kit, home_dir=home_xdg, harnesses=["opencode", "goose"], mode="copy")
    spec_dir = xdg_dir / "opencode" / "skills" / "my-xdg-specialist"
    spec_dir.mkdir(parents=True)
    (spec_dir / "SKILL.md").write_text(
        "---\nname: my-xdg-specialist\ndescription: XDG specialist\n---\n",
        encoding="utf-8",
    )

    res_xdg = run_doctor(
        repo_root=repo,
        home_dir=home_xdg,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    g_xdg = next(r for r in res_xdg if r.name == "global_install")
    assert g_xdg.status == "PASS"
    assert "opencode" in g_xdg.detail and "goose" in g_xdg.detail
    s_xdg = next(r for r in res_xdg if r.name == "specialists")
    assert s_xdg.status == "PASS"
    assert "opencode" in s_xdg.detail


def test_doctor_git_hygiene_supports_monorepo_subdir_and_flags_tracked_or_unignored_local_config(
    tmp_path: Path,
) -> None:
    kit = _healthy_kit(tmp_path)
    home = tmp_path / "home"
    install_global(kit_root=kit, home_dir=home, mode="symlink", install_all=True)
    _add_user_specialist(home)

    # Monorepo with git root at parent and stewardkit initialized in packages/app
    mono = tmp_path / "monorepo"
    app = mono / "packages" / "app"
    app.mkdir(parents=True)
    init_repo(app)
    _init_git_repo(mono, branch="feat/subpkg")

    res_sub = run_doctor(
        repo_root=app,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    assert not has_failures(res_sub)
    git_sub = next(r for r in res_sub if r.name == "git_hygiene")
    assert git_sub.status == "PASS"
    assert "feat/subpkg" in git_sub.detail

    # Untracked .stewardkit.local.toml that is NOT in .gitignore -> WARN
    local_cfg = app / LOCAL_CONFIG_FILENAME
    local_cfg.write_text("[stewardkit.hygiene]\nmin_free_disk_gb = 0.0\n", encoding="utf-8")
    res_unignored = run_doctor(
        repo_root=app,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    git_warn = next(r for r in res_unignored if r.name == "git_hygiene")
    assert git_warn.status == "WARN"
    assert ".gitignore" in git_warn.detail

    # Committing .stewardkit.local.toml into HEAD -> FAIL
    subprocess.run(
        ["git", "-C", str(mono), "add", "-f", "packages/app/.stewardkit.local.toml"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(mono), "commit", "-m", "accidentally track local config"],
        check=True,
        capture_output=True,
    )
    res_tracked = run_doctor(
        repo_root=app,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    git_tracked = next(r for r in res_tracked if r.name == "git_hygiene")
    assert git_tracked.status == "FAIL"
    assert "tracked" in git_tracked.detail

    # Untracking via `git rm --cached` + adding to .gitignore restores PASS
    subprocess.run(
        ["git", "-C", str(mono), "rm", "--cached", "packages/app/.stewardkit.local.toml"],
        check=True,
        capture_output=True,
    )
    (mono / ".gitignore").write_text(f"{LOCAL_CONFIG_FILENAME}\n", encoding="utf-8")
    res_fixed = run_doctor(
        repo_root=app,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    assert next(r for r in res_fixed if r.name == "git_hygiene").status == "PASS"


def test_doctor_warns_on_newer_schema_version_and_supports_tests_doc_directory(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    kit, home, repo = _setup_healthy_repo(tmp_path)

    # 1. Newer schema_version = 2 with unknown future keys emits advisory WARN without failing
    cfg_path = repo / CONFIG_FILENAME
    cfg_path.write_text(
        cfg_path.read_text(encoding="utf-8").replace("schema_version = 1", "schema_version = 2")
        + '\n[stewardkit.future_feature]\nenabled = true\n',
        encoding="utf-8",
    )
    res_future = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    assert not has_failures(res_future)
    sv_check = next(r for r in res_future if r.name == "schema_version")
    assert sv_check.status == "WARN"
    assert "schema_version = 2" in sv_check.detail
    assert "future_feature" in sv_check.detail

    assert main(["config", str(repo), "--json"]) == 0
    cfg_json = json.loads(capsys.readouterr().out)
    assert cfg_json["config"]["schema_version"] == 2
    assert len(cfg_json["warnings"]) >= 2

    # 2. docs.tests pointing to a multi-file directory passes tests_parity in doctor
    dir_repo = tmp_path / "dir_tests_repo"
    init_repo(dir_repo, require_tests_doc_parity=True, docs_tests="docs/tests")
    (dir_repo / "tests").mkdir()
    (dir_repo / "tests" / "test_alpha.py").write_text("def test_alpha():\n    assert True\n", encoding="utf-8")
    (dir_repo / "tests" / "test_beta.py").write_text("def test_beta():\n    assert True\n", encoding="utf-8")
    (dir_repo / "docs" / "tests").mkdir(parents=True)
    (dir_repo / "docs" / "tests" / "README.md").write_text("# Index\n", encoding="utf-8")
    (dir_repo / "docs" / "tests" / "alpha.md").write_text(
        "# Alpha\n\n### tests/test_alpha.py\n\n- test_alpha: Alpha test.\n",
        encoding="utf-8",
    )
    (dir_repo / "docs" / "tests" / "beta.md").write_text(
        "# Beta\n\n### tests/test_beta.py\n\n- test_beta: Beta test.\n",
        encoding="utf-8",
    )
    _init_git_repo(dir_repo, branch="feat/dir-tests")

    res_dir = run_doctor(
        repo_root=dir_repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    assert not has_failures(res_dir)
    parity = next(r for r in res_dir if r.name == "tests_parity")
    assert parity.status == "PASS"
    assert "2 test(s)" in parity.detail


def test_doctor_global_and_excluded_modes_user_config_disk_trust_and_isolation(
    tmp_path: Path,
) -> None:
    kit = _healthy_kit(tmp_path)
    home = tmp_path / "home"
    install_global(kit_root=kit, home_dir=home, mode="symlink", install_all=True)
    _add_user_specialist(home)

    custom_mount = tmp_path / "trusted_mount"
    custom_mount.mkdir()
    excluded_dir = tmp_path / "excluded_sandbox"
    excluded_dir.mkdir()
    scratch_dir = tmp_path / "scratch_folder"
    scratch_dir.mkdir()

    uc_file = user_config_path(home=home)
    write_user_config(
        uc_file,
        profile="strict",
        blocked_staged_globs=["*.secret"],
        min_free_disk_gb=5.0,
        disk_check_path=str(custom_mount),
        exclude_paths=[str(excluded_dir)],
    )

    seen_paths: list[Path] = []

    def _capture(p: Path) -> _DiskUsage:
        seen_paths.append(p)
        return _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3)

    # 1. Global mode on a non-git scratch folder: trusts user disk_check_path, clean PASS on git/sync/parity
    res_scratch = run_doctor(
        repo_root=scratch_dir,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=_capture,
    )
    assert not has_failures(res_scratch)
    assert seen_paths == [custom_mount]
    uc_check = next(r for r in res_scratch if r.name == "user_config")
    assert uc_check.status == "PASS"
    assert f"loaded {uc_file} (mode: global)" == uc_check.detail
    git_scratch = next(r for r in res_scratch if r.name == "git_hygiene")
    assert git_scratch.status == "PASS"
    assert "scratch folder" in git_scratch.detail
    assert next(r for r in res_scratch if r.name == "repo_sync").status == "PASS"
    assert "global mode" in next(r for r in res_scratch if r.name == "repo_sync").detail
    assert next(r for r in res_scratch if r.name == "tests_parity").status == "PASS"
    assert "global mode" in next(r for r in res_scratch if r.name == "tests_parity").detail

    # 2. Global mode in a git repo on `master`: enforces user blocked_staged_globs & warns dirty master
    git_global = tmp_path / "git_global"
    git_global.mkdir()
    (git_global / "app.py").write_text("print(1)\n", encoding="utf-8")
    _init_git_repo(git_global, branch="master", default_branch="master")
    (git_global / "dirty.txt").write_text("dirty\n", encoding="utf-8")
    res_dirty = run_doctor(
        repo_root=git_global,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=_capture,
    )
    git_dirty = next(r for r in res_dirty if r.name == "git_hygiene")
    assert git_dirty.status == "WARN"
    assert "master" in git_dirty.detail

    (git_global / "api.secret").write_text("top-secret\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(git_global), "add", "-f", "api.secret"],
        check=True,
        capture_output=True,
    )
    res_blocked = run_doctor(
        repo_root=git_global,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=_capture,
    )
    git_blocked = next(r for r in res_blocked if r.name == "git_hygiene")
    assert git_blocked.status == "FAIL"
    assert "api.secret" in git_blocked.detail

    # 3. Excluded mode cleanly skips repo_sync, git_hygiene, and tests_parity
    res_excl = run_doctor(
        repo_root=excluded_dir,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=_capture,
    )
    assert not has_failures(res_excl)
    uc_excl = next(r for r in res_excl if r.name == "user_config")
    assert uc_excl.status == "PASS"
    assert f"loaded {uc_file} (mode: excluded)" == uc_excl.detail
    for skipped_name in ("repo_sync", "git_hygiene", "tests_parity"):
        chk = next(r for r in res_excl if r.name == skipped_name)
        assert chk.status == "PASS"
        assert "excluded by user config" in chk.detail

    # 4. Invalid user config reports FAIL on user_config while project-mode repo_sync stays PASS
    proj_repo = tmp_path / "proj_repo"
    init_repo(proj_repo)
    _init_git_repo(proj_repo, branch="feat/ok")
    uc_file.write_text("invalid = [toml", encoding="utf-8")
    res_bad_uc = run_doctor(
        repo_root=proj_repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=_capture,
    )
    assert has_failures(res_bad_uc)
    assert next(r for r in res_bad_uc if r.name == "user_config").status == "FAIL"
    assert next(r for r in res_bad_uc if r.name == "repo_sync").status == "PASS"


def test_doctor_fails_closed_on_nonexistent_file_and_dangling_symlink_repo(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    missing_dir = tmp_path / "nonexistent-typo"
    regular_file = tmp_path / "not_a_dir.txt"
    regular_file.write_text("hello\n", encoding="utf-8")
    dangling = tmp_path / "dangling_repo_link"
    dangling.symlink_to(tmp_path / "missing_target_dir")

    # 1. Direct Python API fails closed with ConfigError for all three invalid repo targets
    with pytest.raises(ConfigError, match="does not exist"):
        run_doctor(repo_root=missing_dir, home_dir=home)
    with pytest.raises(ConfigError, match="not a directory"):
        run_doctor(repo_root=regular_file, home_dir=home)
    with pytest.raises(ConfigError, match="does not exist"):
        run_doctor(repo_root=dangling, home_dir=home)

    # 2. CLI `stewardkit doctor <path> --json` exits 1 with valid JSON {"ok": false, "error": ...}
    for bad_target in (missing_dir, dangling):
        capsys.readouterr()
        assert main(["doctor", str(bad_target), "--home", str(home), "--json"]) == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False
        assert isinstance(payload["error"], str) and "does not exist" in payload["error"]


def test_doctor_validate_kit_manifests_handles_non_utf8_and_unreadable_files_without_aborting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    kit, home, repo = _setup_healthy_repo(tmp_path)

    # Corrupt plugin.json, .claude-plugin/plugin.json, and one SKILL.md with invalid UTF-8 bytes
    (kit / "plugin.json").write_bytes(b"\xff\xfe{bad")
    (kit / ".claude-plugin" / "plugin.json").write_bytes(b"\xff\xfe{bad")
    bad_skill = kit / "skills" / MANAGED_SKILL_NAMES[0] / "SKILL.md"
    bad_skill.write_bytes(b"\xff\xfe---\nname: x\n---\n")

    # Simulate unreadable rules/AGENTS.md via PermissionError (cross-platform, works even as root)
    rules_path = (kit / "rules" / "AGENTS.md").resolve()
    real_read_bytes = Path.read_bytes

    def _fail_rules_read_bytes(self: Path) -> bytes:
        if self.resolve() == rules_path:
            raise PermissionError("simulated permission denied")
        return real_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", _fail_rules_read_bytes)

    errors = validate_kit_manifests(kit)
    assert any("invalid plugin.json" in e for e in errors)
    assert any("invalid .claude-plugin/plugin.json" in e for e in errors)
    assert any("unreadable rules/AGENTS.md" in e for e in errors)
    assert any(f"skills/{MANAGED_SKILL_NAMES[0]}/SKILL.md" in e for e in errors)

    results = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    manifest = next(r for r in results if r.name == "kit_manifests")
    assert manifest.status == "FAIL"
    assert "invalid plugin.json" in manifest.detail
    assert "unreadable rules/AGENTS.md" in manifest.detail

    capsys.readouterr()
    rc = main(
        [
            "doctor",
            str(repo),
            "--home",
            str(home),
            "--kit-root",
            str(kit),
            "--min-free-disk-gb",
            "0",
            "--json",
        ]
    )
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    manifest_check = next(c for c in payload["checks"] if c["name"] == "kit_manifests")
    assert manifest_check["status"] == "FAIL"


def test_doctor_codex_partial_halves_across_agents_and_codex_roots_reports_warn(
    tmp_path: Path,
) -> None:
    kit = _healthy_kit(tmp_path)
    home = tmp_path / "home"
    agents_skills = home / ".agents" / "skills"
    codex_skills = home / ".codex" / "skills"
    agents_skills.mkdir(parents=True)
    codex_skills.mkdir(parents=True)

    # Split the 4 bundled skills across ~/.agents/skills (first 2) and ~/.codex/skills (last 2)
    first_half = MANAGED_SKILL_NAMES[:2]
    second_half = MANAGED_SKILL_NAMES[2:]
    for name in first_half:
        (agents_skills / name).symlink_to(kit / "skills" / name, target_is_directory=True)
    for name in second_half:
        (codex_skills / name).symlink_to(kit / "skills" / name, target_is_directory=True)

    repo = tmp_path / "repo"
    init_repo(repo, harnesses=["codex"])
    _init_git_repo(repo, branch="feat/codex-split")

    res_split = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    global_split = next(r for r in res_split if r.name == "global_install")
    assert global_split.status == "WARN"
    assert "partial install for codex" in global_split.detail

    # Completing all 4 skills inside ~/.agents/skills satisfies per-root completeness
    for name in second_half:
        (agents_skills / name).symlink_to(kit / "skills" / name, target_is_directory=True)

    res_complete = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3),
    )
    global_complete = next(r for r in res_complete if r.name == "global_install")
    assert global_complete.status == "PASS"
    assert "codex" in global_complete.detail


def test_blocked_staged_globs_negation_order_and_nested_paths() -> None:
    assert _matches_blocked_staged_glob is matches_blocked_staged_glob

    # 1. Default globs block .env and real env variants across root, nested POSIX, and Windows paths
    for blocked_path in (
        ".env",
        ".env.local",
        ".env.production",
        ".ENV.LOCAL",
        "apps/web/.env",
        "apps/web/.env.local",
        "apps/web/.env.production",
        "apps\\web\\.env.local",
    ):
        assert matches_blocked_staged_glob(blocked_path, DEFAULT_BLOCKED_STAGED_GLOBS) is True, (
            blocked_path
        )

    # 2. Default globs allow .env.example (case-insensitive, root and nested POSIX/Windows paths)
    for allowed_path in (
        ".env.example",
        ".ENV.EXAMPLE",
        "apps/web/.env.example",
        "apps\\web\\.env.example",
    ):
        assert matches_blocked_staged_glob(allowed_path, DEFAULT_BLOCKED_STAGED_GLOBS) is False, (
            allowed_path
        )

    # 3. Re-blocking after negation follows last-match-wins semantics
    reblock_exact = [".env.*", "!.env.example", ".env.example"]
    assert matches_blocked_staged_glob(".env.example", reblock_exact) is True
    assert matches_blocked_staged_glob("apps/web/.env.example", reblock_exact) is True

    reblock_glob = [".env.*", "!.env.example", ".env.*"]
    assert matches_blocked_staged_glob(".env.example", reblock_glob) is True
    assert matches_blocked_staged_glob("apps/web/.env.example", reblock_glob) is True

    reblock_scoped = [".env.*", "!.env.example", "apps/prod/.env.example"]
    assert matches_blocked_staged_glob(".env.example", reblock_scoped) is False
    assert matches_blocked_staged_glob("apps/web/.env.example", reblock_scoped) is False
    assert matches_blocked_staged_glob("apps/prod/.env.example", reblock_scoped) is True

    negate_before_block = ["!.env.example", ".env.*"]
    assert matches_blocked_staged_glob(".env.example", negate_before_block) is True

    # 4. Path-scoped negation allows only the matching subpath
    scoped_negation = [".env.*", "!apps/web/.env.example"]
    assert matches_blocked_staged_glob("apps/web/.env.example", scoped_negation) is False
    assert matches_blocked_staged_glob("apps/api/.env.example", scoped_negation) is True
    assert matches_blocked_staged_glob(".env.example", scoped_negation) is True

    # 5. Root-anchored negation allows only the repo-root file, not nested copies
    root_anchored = [".env.*", "!/.env.example"]
    assert matches_blocked_staged_glob(".env.example", root_anchored) is False
    assert matches_blocked_staged_glob("./.env.example", root_anchored) is False
    assert matches_blocked_staged_glob("apps/web/.env.example", root_anchored) is True

    # 6. Negation on an unmatched path stays unblocked
    assert matches_blocked_staged_glob(".env.example", ["!.env.example"]) is False
    assert matches_blocked_staged_glob("README.md", ["!.env.example"]) is False

    # 7. Segment boundaries prevent wildcard negation safety bypasses across `/`
    assert matches_blocked_staged_glob("apps/prod/.env.example", [".env.*", "!/*.example"]) is True
    assert matches_blocked_staged_glob("dev-ops/prod/live.pem", ["*.pem", "!/dev-*.pem"]) is True
    assert (
        matches_blocked_staged_glob("apps/dev/prod/secret.key", ["*.key", "!apps/dev/*.key"])
        is True
    )
    assert matches_blocked_staged_glob("apps/dev/mock.key", ["*.key", "!apps/dev/*.key"]) is False
    assert (
        matches_blocked_staged_glob("apps/dev/prod/mock.key", ["*.key", "!apps/dev/**/*.key"])
        is False
    )
    assert (
        matches_blocked_staged_glob("apps/dev/mock.key", ["*.key", "!apps/dev/**/*.key"]) is False
    )

    # 8. False-positive regressions: root-anchored wildcard and directory names matching `.env.*`
    assert matches_blocked_staged_glob("tests/fixtures/mock.key", ["/*.key"]) is False
    assert (
        matches_blocked_staged_glob(".env.templates/README.md", DEFAULT_BLOCKED_STAGED_GLOBS)
        is False
    )

    # 9. Leading `./`, `/./`, directory-trailing `/`, and trailing `/**` semantics
    assert matches_blocked_staged_glob(".env", ["./.env"]) is True
    assert matches_blocked_staged_glob("./.env", ["./.env"]) is True
    assert matches_blocked_staged_glob("/./.env", ["/.env"]) is True
    assert matches_blocked_staged_glob("apps/web/.env", ["./.env"]) is False
    assert matches_blocked_staged_glob(".env.example", [".env.*", "!./.env.example"]) is False
    assert matches_blocked_staged_glob("apps/prod/.env.example", [".env.*", "!./.env.example"]) is True
    assert matches_blocked_staged_glob("secrets/token.txt", ["secrets/"]) is True
    assert matches_blocked_staged_glob("apps/secrets/nested/token.txt", ["secrets/"]) is True
    assert matches_blocked_staged_glob("secrets", ["secrets/"]) is False
    assert matches_blocked_staged_glob("apps/secrets/token.txt", ["/secrets/"]) is False
    assert matches_blocked_staged_glob("secrets/nested/token.txt", ["/secrets/"]) is True
    assert matches_blocked_staged_glob("a", ["a/**"]) is False
    assert matches_blocked_staged_glob("a/b", ["a/**"]) is True

    # 10. Directory-only rules never match 1-segment root files; trailing `/.` and interior `/` anchor cleanly
    assert matches_blocked_staged_glob(".env", [".env", "!**/"]) is True
    assert matches_blocked_staged_glob(".env", [".env", "!/**/"]) is True
    assert matches_blocked_staged_glob("README.md", ["**/"]) is False
    assert matches_blocked_staged_glob("README.md", ["/**/"]) is False
    assert matches_blocked_staged_glob("apps/web/.env", [".env", "!**/"]) is False
    assert matches_blocked_staged_glob("prod/dev/secret.key", ["*.key", "!dev/./"]) is True
    assert matches_blocked_staged_glob("dev/mock.key", ["*.key", "!dev/./"]) is False
    assert matches_blocked_staged_glob("apps/prod/.env", [".env", "!.env/."]) is True
    assert matches_blocked_staged_glob(".env", [".env", "!.env/."]) is True
    assert matches_blocked_staged_glob(".env/mock.key", ["*.key", "!.env/."]) is False
    assert matches_blocked_staged_glob("a/foo.", ["a/foo."]) is True
    assert matches_blocked_staged_glob("a/foo./bar", ["a/foo."]) is False
    assert matches_blocked_staged_glob("apps/secrets/token.txt", ["secrets///"]) is True


def test_doctor_git_hygiene_allows_env_example_and_honors_negation_rules(tmp_path: Path) -> None:
    kit, home, repo = _setup_healthy_repo(tmp_path)
    disk_ok = lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3)

    # 1. With default config, staging root and nested .env.example passes git_hygiene
    (repo / ".env.example").write_text("API_URL=https://example.com\n", encoding="utf-8")
    (repo / "apps" / "web").mkdir(parents=True)
    (repo / "apps" / "web" / ".env.example").write_text("NEXT_PUBLIC_APP=demo\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(repo), "add", "-f", ".env.example", "apps/web/.env.example"],
        check=True,
        capture_output=True,
    )
    res_allowed = run_doctor(repo_root=repo, home_dir=home, kit_root=kit, disk_usage_fn=disk_ok)
    assert next(r for r in res_allowed if r.name == "git_hygiene").status == "PASS"

    # 2. Staging real .env files fails git_hygiene naming the offending path
    for bad_rel in (".env", ".env.local", ".env.production", "apps/web/.env.local"):
        bad_file = repo / bad_rel
        bad_file.parent.mkdir(parents=True, exist_ok=True)
        bad_file.write_text("SECRET=value\n", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(repo), "add", "-f", bad_rel],
            check=True,
            capture_output=True,
        )
        res_bad = run_doctor(repo_root=repo, home_dir=home, kit_root=kit, disk_usage_fn=disk_ok)
        git_bad = next(r for r in res_bad if r.name == "git_hygiene")
        assert git_bad.status == "FAIL", bad_rel
        assert bad_rel in git_bad.detail
        subprocess.run(
            ["git", "-C", str(repo), "reset", "HEAD", "--", bad_rel],
            check=True,
            capture_output=True,
        )
        bad_file.unlink()

    # 3. Custom ordered negation + scoped re-block honors last-match-wins end-to-end
    cfg = load_config(repo, home_dir=home)
    cfg.git.blocked_staged_globs = [".env.*", "!.env.example", "apps/prod/.env.example"]
    write_config(repo, cfg)
    res_custom_ok = run_doctor(repo_root=repo, home_dir=home, kit_root=kit, disk_usage_fn=disk_ok)
    assert next(r for r in res_custom_ok if r.name == "git_hygiene").status == "PASS"

    (repo / "apps" / "prod").mkdir(parents=True)
    (repo / "apps" / "prod" / ".env.example").write_text("PROD_KEY=placeholder\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(repo), "add", "-f", "apps/prod/.env.example"],
        check=True,
        capture_output=True,
    )
    res_custom_fail = run_doctor(repo_root=repo, home_dir=home, kit_root=kit, disk_usage_fn=disk_ok)
    git_custom_fail = next(r for r in res_custom_fail if r.name == "git_hygiene")
    assert git_custom_fail.status == "FAIL"
    assert "apps/prod/.env.example" in git_custom_fail.detail


def test_doctor_specialists_fails_when_required_and_allows_ci_flag(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    kit = _healthy_kit(tmp_path)
    home = tmp_path / "home"
    install_global(kit_root=kit, home_dir=home, mode="symlink", install_all=True)
    disk_ok = lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3)

    repo = tmp_path / "strict_repo"
    init_repo(repo, profile="strict", require_tests_doc_parity=False)
    _init_git_repo(repo, branch="feat/strict-spec")

    # 1. Strict profile (require_specialist_skills = true) with 0 specialists -> FAIL + catalog hint
    res_fail = run_doctor(repo_root=repo, home_dir=home, kit_root=kit, disk_usage_fn=disk_ok)
    assert has_failures(res_fail)
    spec_fail = next(r for r in res_fail if r.name == "specialists")
    assert spec_fail.status == "FAIL"
    assert "require_specialist_skills = true" in spec_fail.detail
    assert DEFAULT_SPECIALIST_CATALOG in spec_fail.detail

    # CLI exits 1 without --allow-missing-specialists
    capsys.readouterr()
    assert (
        main(
            [
                "doctor",
                str(repo),
                "--home",
                str(home),
                "--kit-root",
                str(kit),
                "--min-free-disk-gb",
                "0",
                "--json",
            ]
        )
        == 1
    )
    cli_fail = json.loads(capsys.readouterr().out)
    assert cli_fail["ok"] is False
    assert next(c for c in cli_fail["checks"] if c["name"] == "specialists")["status"] == "FAIL"

    # 2. Empty recommended_specialist_catalog still FAILs when require_specialist_skills = true
    cfg = load_config(repo, include_user=False)
    cfg.recommended_specialist_catalog = ""
    write_config(repo, cfg)
    res_fail_nocat = run_doctor(repo_root=repo, home_dir=home, kit_root=kit, disk_usage_fn=disk_ok)
    spec_nocat = next(r for r in res_fail_nocat if r.name == "specialists")
    assert spec_nocat.status == "FAIL"
    assert "require_specialist_skills = true" in spec_nocat.detail
    assert DEFAULT_SPECIALIST_CATALOG not in spec_nocat.detail

    # Restore default catalog for CI flag test
    cfg.recommended_specialist_catalog = DEFAULT_SPECIALIST_CATALOG
    write_config(repo, cfg)

    # 3. allow_missing_specialists=True / --allow-missing-specialists downgrades FAIL -> WARN and exits 0
    res_ci = run_doctor(
        repo_root=repo,
        home_dir=home,
        kit_root=kit,
        disk_usage_fn=disk_ok,
        allow_missing_specialists=True,
    )
    assert not has_failures(res_ci)
    spec_ci = next(r for r in res_ci if r.name == "specialists")
    assert spec_ci.status == "WARN"
    assert "--allow-missing-specialists" in spec_ci.detail

    capsys.readouterr()
    assert (
        main(
            [
                "doctor",
                str(repo),
                "--home",
                str(home),
                "--kit-root",
                str(kit),
                "--min-free-disk-gb",
                "0",
                "--allow-missing-specialists",
                "--json",
            ]
        )
        == 0
    )
    cli_ci = json.loads(capsys.readouterr().out)
    assert cli_ci["ok"] is True
    assert next(c for c in cli_ci["checks"] if c["name"] == "specialists")["status"] == "WARN"

    # 4. Excluded mode with strict user config and 0 specialists skips cleanly with PASS
    excl_dir = tmp_path / "excluded_dir"
    excl_dir.mkdir()
    uc_file = user_config_path(home=home)
    write_user_config(uc_file, profile="strict", exclude_paths=[str(excl_dir)])
    res_excl = run_doctor(repo_root=excl_dir, home_dir=home, kit_root=kit, disk_usage_fn=disk_ok)
    assert not has_failures(res_excl)
    spec_excl = next(r for r in res_excl if r.name == "specialists")
    assert spec_excl.status == "PASS"
    assert "excluded by user config" in spec_excl.detail

    # 5. Installing a user-level specialist skill turns strict specialists check into PASS
    _add_user_specialist(home)
    res_pass = run_doctor(repo_root=repo, home_dir=home, kit_root=kit, disk_usage_fn=disk_ok)
    assert not has_failures(res_pass)
    spec_pass = next(r for r in res_pass if r.name == "specialists")
    assert spec_pass.status == "PASS"
    assert "1 user-level specialist skill" in spec_pass.detail
