"""Unit tests for global multi-harness installation and safe uninstall."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import sys
import pytest

import stewardkit.cli as cli_mod
from stewardkit.cli import main
from stewardkit.config import ConfigError
from stewardkit.doctor import has_failures, run_doctor
import stewardkit.installer as installer_mod
from stewardkit.installer import (
    MANAGED_SKILL_NAMES,
    _is_kit_root,
    _tree_snapshot,
    find_kit_root,
    init_repo,
    install_global,
)
from stewardkit.markers import START_MARKER


def _make_fake_kit(root: Path) -> Path:
    kit = root / "fake-kit"
    kit.mkdir(parents=True)
    (kit / "plugin.json").write_text(
        json.dumps({"name": "stewardkit", "description": "Test kit"}),
        encoding="utf-8",
    )
    (kit / ".claude-plugin").mkdir()
    (kit / ".claude-plugin" / "plugin.json").write_text(
        json.dumps({"name": "stewardkit", "skills": "./skills"}),
        encoding="utf-8",
    )
    (kit / "rules").mkdir()
    (kit / "rules" / "AGENTS.md").write_text("# Global Rules\n", encoding="utf-8")
    for skill in MANAGED_SKILL_NAMES:
        sdir = kit / "skills" / skill
        sdir.mkdir(parents=True)
        (sdir / "SKILL.md").write_text(
            f"---\nname: {skill}\ndescription: Skill {skill}\n---\n\n# {skill}\n",
            encoding="utf-8",
        )
    # Extra junk that copy mode should ignore
    (kit / ".git").mkdir()
    (kit / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (kit / "skills" / MANAGED_SKILL_NAMES[0] / "__pycache__").mkdir()
    (kit / "skills" / MANAGED_SKILL_NAMES[0] / "__pycache__" / "a.pyc").write_bytes(b"\x00")
    return kit


def test_install_global_symlink_mode_installs_all_supported_harnesses_and_never_touches_config_json(
    tmp_path: Path,
) -> None:
    kit = _make_fake_kit(tmp_path)
    home = tmp_path / "home"
    cfg_json = home / ".gemini" / "config" / "config.json"
    cfg_json.parent.mkdir(parents=True)
    original_cfg = '{"theme": "dark", "plugins": []}\n'
    cfg_json.write_text(original_cfg, encoding="utf-8")

    actions = install_global(kit_root=kit, home_dir=home, mode="symlink", install_all=True)
    assert all(a.action == "symlink" for a in actions)

    plugin_link = home / ".gemini/config/plugins/stewardkit"
    assert plugin_link.is_symlink()
    assert plugin_link.resolve() == kit.resolve()

    assert "steward-init" in MANAGED_SKILL_NAMES
    assert len(MANAGED_SKILL_NAMES) == 4
    for rel_dir in (
        ".claude/skills",
        ".agents/skills",
        ".copilot/skills",
        ".junie/skills",
        ".config/opencode/skills",
        ".pi/agent/skills",
        ".qwen/skills",
        ".dsh/skills",
        ".config/goose/skills",
        ".hermes/skills",
        ".cursor/skills",
        ".codeium/windsurf/skills",
        ".gemini/skills",
        ".cline/skills",
        ".roo/skills",
        ".config/amp/skills",
        ".kiro/skills",
        ".factory/skills",
    ):
        for skill in MANAGED_SKILL_NAMES:
            target = home / rel_dir / skill
            assert target.is_symlink()
            assert target.resolve() == (kit / "skills" / skill).resolve()

    # Second run is completely idempotent
    second = install_global(kit_root=kit, home_dir=home, mode="symlink", install_all=True)
    assert all(a.action == "unchanged" for a in second)

    # Antigravity config.json is never touched
    assert cfg_json.read_text(encoding="utf-8") == original_cfg


def test_install_global_copy_mode_is_idempotent_and_excludes_git_and_pycache(
    tmp_path: Path,
) -> None:
    kit = _make_fake_kit(tmp_path)
    home = tmp_path / "home"

    first = install_global(
        kit_root=kit,
        home_dir=home,
        harnesses=["antigravity", "claude"],
        mode="copy",
    )
    assert all(a.action == "copy" for a in first)

    copied_plugin = home / ".gemini/config/plugins/stewardkit"
    assert copied_plugin.is_dir() and not copied_plugin.is_symlink()
    assert not (copied_plugin / ".git").exists()
    assert not (copied_plugin / "skills" / MANAGED_SKILL_NAMES[0] / "__pycache__").exists()

    second = install_global(
        kit_root=kit,
        home_dir=home,
        harnesses=["antigravity", "claude"],
        mode="copy",
    )
    assert all(a.action == "unchanged" for a in second)


def test_install_global_codex_also_links_dot_codex_skills_when_dir_exists(tmp_path: Path) -> None:
    kit = _make_fake_kit(tmp_path)
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)

    install_global(kit_root=kit, home_dir=home, harnesses=["codex"], mode="symlink")

    for skill in MANAGED_SKILL_NAMES:
        assert (home / ".agents/skills" / skill).is_symlink()
        assert (home / ".codex/skills" / skill).is_symlink()


def test_install_global_with_global_rules_upserts_managed_blocks_preserving_user_rules(
    tmp_path: Path,
) -> None:
    kit = _make_fake_kit(tmp_path)
    home = tmp_path / "home"
    claude_global = home / ".claude/CLAUDE.md"
    claude_global.parent.mkdir(parents=True)
    claude_global.write_text("# My Personal Claude Preferences\n", encoding="utf-8")

    hermes_soul = home / ".hermes/SOUL.md"
    hermes_soul.parent.mkdir(parents=True)
    original_soul = "# Persona\n\nSpeak with calm, concise curiosity.\n"
    hermes_soul.write_text(original_soul, encoding="utf-8")

    install_global(
        kit_root=kit,
        home_dir=home,
        harnesses=[
            "claude",
            "codex",
            "junie",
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
        ],
        with_global_rules=True,
    )

    claude_text = claude_global.read_text(encoding="utf-8")
    assert claude_text.startswith("# My Personal Claude Preferences\n\n")
    assert START_MARKER in claude_text
    for rel_rules in (
        ".codex/AGENTS.md",
        ".junie/AGENTS.md",
        ".config/opencode/AGENTS.md",
        ".pi/agent/AGENTS.md",
        ".qwen/QWEN.md",
        ".dsh/AGENTS.md",
        ".config/goose/AGENTS.md",
        ".hermes/SOUL.md",
        ".codeium/windsurf/memories/global_rules.md",
        ".gemini/GEMINI.md",
        ".roo/rules/stewardkit.md",
        ".config/amp/AGENTS.md",
        ".kiro/steering/stewardkit.md",
        ".factory/AGENTS.md",
    ):
        assert START_MARKER in (home / rel_rules).read_text(encoding="utf-8")
    # Cursor and Cline have no managed global rules file
    assert list((home / ".cursor").iterdir()) == [home / ".cursor" / "skills"]
    assert list((home / ".cline").iterdir()) == [home / ".cline" / "skills"]

    # Hermes SOUL.md preserves user persona/voice prose outside managed markers and strips only managed block on uninstall
    soul_after_install = hermes_soul.read_text(encoding="utf-8")
    assert soul_after_install.startswith(original_soul + "\n" + START_MARKER)
    install_global(kit_root=kit, home_dir=home, harnesses=["hermes"], uninstall=True)
    assert hermes_soul.read_text(encoding="utf-8") == original_soul


def test_install_global_uninstall_removes_only_managed_plugin_and_workflow_skills(
    tmp_path: Path,
) -> None:
    kit = _make_fake_kit(tmp_path)
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    (home / ".windsurf").mkdir(parents=True)

    # Pre-existing user skills and another Antigravity plugin that must NEVER be deleted
    other_plugin = home / ".gemini/config/plugins/my-other-plugin"
    other_plugin.mkdir(parents=True)
    (other_plugin / "plugin.json").write_text('{"name": "other"}', encoding="utf-8")

    skill_dirs = (
        ".claude/skills",
        ".agents/skills",
        ".codex/skills",
        ".copilot/skills",
        ".junie/skills",
        ".config/opencode/skills",
        ".pi/agent/skills",
        ".qwen/skills",
        ".dsh/skills",
        ".config/goose/skills",
        ".hermes/skills",
        ".cursor/skills",
        ".codeium/windsurf/skills",
        ".windsurf/skills",
        ".gemini/skills",
        ".cline/skills",
        ".roo/skills",
        ".config/amp/skills",
        ".kiro/skills",
        ".factory/skills",
    )
    user_skills = [home / rel_dir / "my-custom-skill" for rel_dir in skill_dirs]
    for usp in user_skills:
        usp.mkdir(parents=True)
        (usp / "SKILL.md").write_text("---\nname: my-custom-skill\n---\n", encoding="utf-8")

    install_global(kit_root=kit, home_dir=home, mode="symlink", install_all=True)
    actions = install_global(kit_root=kit, home_dir=home, uninstall=True)
    assert any(a.action == "remove" for a in actions)

    assert not (home / ".gemini/config/plugins/stewardkit").exists()
    assert other_plugin.is_dir()

    for rel_dir in skill_dirs:
        for skill in MANAGED_SKILL_NAMES:
            assert not (home / rel_dir / skill).exists()
            assert not (home / rel_dir / skill).is_symlink()
    for usp in user_skills:
        assert (usp / "SKILL.md").is_file()


def test_install_global_dry_run_makes_zero_changes_and_cli_exit_code_zero(tmp_path: Path) -> None:
    kit = _make_fake_kit(tmp_path)
    home = tmp_path / "home"
    home.mkdir()

    rc = main(
        [
            "install-global",
            "--kit-root",
            str(kit),
            "--home",
            str(home),
            "--all",
            "--dry-run",
        ]
    )
    assert rc == 0
    assert list(home.iterdir()) == []


def test_install_global_and_uninstall_dynamically_discover_additional_kit_skills(
    tmp_path: Path,
) -> None:
    kit = _make_fake_kit(tmp_path)
    extra = kit / "skills" / "steward-extra-custom"
    extra.mkdir()
    (extra / "SKILL.md").write_text(
        "---\nname: steward-extra-custom\ndescription: Dynamically added skill\n---\n",
        encoding="utf-8",
    )
    home = tmp_path / "home"

    install_global(kit_root=kit, home_dir=home, harnesses=["claude", "copilot"], mode="symlink")
    assert (home / ".claude/skills/steward-extra-custom").is_symlink()
    assert (home / ".copilot/skills/steward-extra-custom").is_symlink()

    install_global(kit_root=kit, home_dir=home, harnesses=["claude", "copilot"], uninstall=True)
    assert not (home / ".claude/skills/steward-extra-custom").exists()
    assert not (home / ".copilot/skills/steward-extra-custom").exists()


def test_install_global_extended_harnesses_copy_mode_and_crlf_global_rules_preservation(
    tmp_path: Path,
) -> None:
    kit = _make_fake_kit(tmp_path)
    home = tmp_path / "home"
    extended = {
        "opencode": (".config/opencode/skills", ".config/opencode/AGENTS.md"),
        "pi": (".pi/agent/skills", ".pi/agent/AGENTS.md"),
        "qwen": (".qwen/skills", ".qwen/QWEN.md"),
        "deepseek": (".dsh/skills", ".dsh/AGENTS.md"),
        "goose": (".config/goose/skills", ".config/goose/AGENTS.md"),
        "hermes": (".hermes/skills", ".hermes/SOUL.md"),
        "windsurf": (
            ".codeium/windsurf/skills",
            ".codeium/windsurf/memories/global_rules.md",
        ),
        "gemini": (".gemini/skills", ".gemini/GEMINI.md"),
        "roo": (".roo/skills", ".roo/rules/stewardkit.md"),
        "amp": (".config/amp/skills", ".config/amp/AGENTS.md"),
        "kiro": (".kiro/skills", ".kiro/steering/stewardkit.md"),
        "factory": (".factory/skills", ".factory/AGENTS.md"),
    }
    no_rules_harnesses = {
        "cursor": ".cursor/skills",
        "cline": ".cline/skills",
    }
    crlf_prefix = b"# Personal Rules\r\nKeep CRLF intact.\r\n\r\n"
    for _h, (_sdir, rules_rel) in extended.items():
        rpath = home / rules_rel
        rpath.parent.mkdir(parents=True, exist_ok=True)
        rpath.write_bytes(crlf_prefix)

    all_copy_harnesses = [*extended, *no_rules_harnesses]
    first = install_global(
        kit_root=kit,
        home_dir=home,
        harnesses=all_copy_harnesses,
        mode="copy",
        with_global_rules=True,
    )
    assert any(a.action == "copy" for a in first)
    snapshots: dict[str, bytes] = {}
    for h, (skills_rel, rules_rel) in extended.items():
        for skill in MANAGED_SKILL_NAMES:
            copied = home / skills_rel / skill
            assert copied.is_dir() and not copied.is_symlink()
            assert (copied / "SKILL.md").is_file()
        raw_after = (home / rules_rel).read_bytes()
        assert raw_after.startswith(crlf_prefix + START_MARKER.encode("utf-8"))
        snapshots[h] = raw_after
    for skills_rel in no_rules_harnesses.values():
        for skill in MANAGED_SKILL_NAMES:
            copied = home / skills_rel / skill
            assert copied.is_dir() and not copied.is_symlink()
            assert (copied / "SKILL.md").is_file()

    second = install_global(
        kit_root=kit,
        home_dir=home,
        harnesses=all_copy_harnesses,
        mode="copy",
        with_global_rules=True,
    )
    assert all(a.action == "unchanged" for a in second)
    for h, (_skills_rel, rules_rel) in extended.items():
        assert (home / rules_rel).read_bytes() == snapshots[h]


def test_install_global_refuses_self_destructive_symlink_without_deleting_source(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    in_place_kit = home / ".gemini/config/plugins/stewardkit"
    in_place_kit.parent.mkdir(parents=True)
    built = _make_fake_kit(tmp_path)
    built.rename(in_place_kit)

    with pytest.raises(ValueError, match="refusing to install"):
        install_global(
            kit_root=in_place_kit,
            home_dir=home,
            harnesses=["antigravity"],
            mode="symlink",
        )

    assert in_place_kit.is_dir() and not in_place_kit.is_symlink()
    assert (in_place_kit / "plugin.json").is_file()
    assert (in_place_kit / "skills" / MANAGED_SKILL_NAMES[0] / "SKILL.md").is_file()


def test_cli_install_global_uninstall_works_without_local_kit_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kit = _make_fake_kit(tmp_path)
    home = tmp_path / "home"
    install_global(kit_root=kit, home_dir=home, mode="copy", install_all=True)
    custom = home / ".config/opencode/skills/my-own-skill"
    custom.mkdir(parents=True)
    (custom / "SKILL.md").write_text("---\nname: my-own-skill\n---\n", encoding="utf-8")

    # Remove the Antigravity plugin dir first so neither find_kit_root() nor the plugin dir exists
    plugin_dir = home / ".gemini/config/plugins/stewardkit"
    assert plugin_dir.is_dir()

    def _missing_kit_root() -> Path:
        raise FileNotFoundError("no local kit checkout")

    monkeypatch.setattr(cli_mod, "find_kit_root", _missing_kit_root)

    rc = main(["install-global", "--uninstall", "--home", str(home)])
    assert rc == 0
    assert not plugin_dir.exists()
    for skill in MANAGED_SKILL_NAMES:
        assert not (home / ".claude/skills" / skill).exists()
        assert not (home / ".config/opencode/skills" / skill).exists()
    assert (custom / "SKILL.md").is_file()

    # Also succeeds cleanly when plugin_dir is already absent (pure fallback path)
    rc_again = main(["install-global", "--uninstall", "--home", str(home)])
    assert rc_again == 0


def test_find_kit_root_resolves_bundled_kit_data_and_rejects_third_party_plugin_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Third-party repo with plugin.json + skills/ is rejected by _is_kit_root
    third_party = tmp_path / "grafana-plugin"
    (third_party / "skills").mkdir(parents=True)
    (third_party / "plugin.json").write_text(
        json.dumps({"name": "grafana-panel", "type": "panel"}),
        encoding="utf-8",
    )
    assert not _is_kit_root(third_party)

    # Incomplete kit root missing rules/AGENTS.md is also rejected
    incomplete = _make_fake_kit(tmp_path / "inc")
    (incomplete / "rules" / "AGENTS.md").unlink()
    assert not _is_kit_root(incomplete)

    # Simulate wheel installation where stewardkit/_kit_data holds bundled assets
    fake_pkg = tmp_path / "site-packages" / "stewardkit"
    fake_pkg.mkdir(parents=True)
    fake_installer_py = fake_pkg / "installer.py"
    fake_installer_py.write_text("# stub\n", encoding="utf-8")
    bundled = fake_pkg / "_kit_data"
    _make_fake_kit(tmp_path / "src_kit").rename(bundled)
    assert _is_kit_root(bundled)

    monkeypatch.delenv("STEWARDKIT_ROOT", raising=False)
    monkeypatch.setattr(installer_mod, "__file__", str(fake_installer_py))
    monkeypatch.chdir(third_party)

    assert find_kit_root() == bundled.resolve()
    assert find_kit_root(third_party) == bundled.resolve()


def test_install_global_auto_mode_windows_copy_posix_fallback_and_non_destructive_rollback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kit = _make_fake_kit(tmp_path)

    # 1. On Windows (win32), mode="auto" selects copy without attempting symlink_to
    win_home = tmp_path / "win_home"
    monkeypatch.setattr(installer_mod.sys, "platform", "win32")

    def _fail_symlink(self: Path, target: Path, target_is_directory: bool = False) -> None:
        raise OSError(1314, "A required privilege is not held by the client")

    monkeypatch.setattr(Path, "symlink_to", _fail_symlink)
    win_actions = install_global(
        kit_root=kit,
        home_dir=win_home,
        harnesses=["claude"],
        mode="auto",
    )
    assert all(a.action == "copy" for a in win_actions)
    assert (win_home / ".claude/skills" / MANAGED_SKILL_NAMES[0] / "SKILL.md").is_file()

    # 2. Explicit mode="symlink" on Windows raises a clear actionable error explaining Developer Mode / --mode copy
    with pytest.raises(OSError, match="Developer Mode") as exc_info:
        install_global(
            kit_root=kit,
            home_dir=tmp_path / "win_sym_home",
            harnesses=["claude"],
            mode="symlink",
        )
    assert "--mode copy" in str(exc_info.value)

    # 3. On POSIX, mode="auto" falls back gracefully to copy when symlink_to raises OSError (and is idempotent)
    posix_home = tmp_path / "posix_home"
    monkeypatch.setattr(installer_mod.sys, "platform", "linux")
    fb_first = install_global(
        kit_root=kit,
        home_dir=posix_home,
        harnesses=["claude"],
        mode="auto",
    )
    assert all(a.action == "copy" for a in fb_first)
    fb_second = install_global(
        kit_root=kit,
        home_dir=posix_home,
        harnesses=["claude"],
        mode="auto",
    )
    assert all(a.action == "unchanged" for a in fb_second)

    # Restore real platform and symlink_to for rollback tests
    monkeypatch.undo()
    assert sys.platform == installer_mod.sys.platform

    # 4. Non-destructive rollback: copytree failure leaves existing target untouched
    rb_home = tmp_path / "rb_home"
    existing_target = rb_home / ".claude/skills" / MANAGED_SKILL_NAMES[0]
    existing_target.mkdir(parents=True)
    sentinel = existing_target / "KEEP_ME.txt"
    sentinel.write_text("original-v1\n", encoding="utf-8")

    def _boom_copytree(*_args: object, **_kwargs: object) -> None:
        raise OSError("simulated disk full")

    monkeypatch.setattr(shutil, "copytree", _boom_copytree)
    with pytest.raises(OSError, match="simulated disk full"):
        install_global(kit_root=kit, home_dir=rb_home, harnesses=["claude"], mode="copy")
    assert sentinel.read_text(encoding="utf-8") == "original-v1\n"
    assert [p.name for p in existing_target.parent.iterdir()] == [MANAGED_SKILL_NAMES[0]]
    monkeypatch.undo()

    # 5. Non-destructive rollback: os.replace failure on second step restores backup cleanly
    real_replace = os.replace
    calls = {"count": 0}

    def _fail_second_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        calls["count"] += 1
        if calls["count"] == 2:
            raise OSError("simulated swap failure")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", _fail_second_replace)
    with pytest.raises(OSError, match="simulated swap failure"):
        install_global(kit_root=kit, home_dir=rb_home, harnesses=["claude"], mode="copy")
    assert sentinel.read_text(encoding="utf-8") == "original-v1\n"
    assert [p.name for p in existing_target.parent.iterdir()] == [MANAGED_SKILL_NAMES[0]]


def test_install_global_uninstall_strips_global_rules_blocks_and_deletes_empty_files(
    tmp_path: Path,
) -> None:
    kit = _make_fake_kit(tmp_path)
    home = tmp_path / "home"

    # Claude has user rules + managed block (should update and keep user rules + POSIX mode)
    claude_rules = home / ".claude/CLAUDE.md"
    claude_rules.parent.mkdir(parents=True)
    claude_rules.write_text("# My Personal Claude Rules\nKeep intact.\n", encoding="utf-8")
    if os.name != "nt":
        os.chmod(claude_rules, 0o640)

    # Junie has ONLY user rules without managed block (should skip untouched)
    junie_rules = home / ".junie/AGENTS.md"
    junie_rules.parent.mkdir(parents=True)
    junie_rules.write_text("# Pure User Junie Rules\n", encoding="utf-8")

    # Install skills + global rules for claude & codex (codex will contain ONLY managed block)
    install_global(
        kit_root=kit,
        home_dir=home,
        harnesses=["claude", "codex"],
        mode="symlink",
        with_global_rules=True,
    )
    codex_rules = home / ".codex/AGENTS.md"
    assert codex_rules.is_file()
    assert START_MARKER in claude_rules.read_text(encoding="utf-8")
    assert START_MARKER in codex_rules.read_text(encoding="utf-8")

    # Dry-run uninstall plans actions without mutating disk
    dry_actions = install_global(
        kit_root=kit,
        home_dir=home,
        harnesses=["claude", "codex", "junie"],
        uninstall=True,
        dry_run=True,
    )
    dry_by_target = {a.target: a.action for a in dry_actions}
    assert dry_by_target[claude_rules] == "updated"
    assert dry_by_target[codex_rules] == "removed"
    assert dry_by_target[junie_rules] == "skip"
    assert codex_rules.is_file()
    assert START_MARKER in claude_rules.read_text(encoding="utf-8")

    # Real uninstall (WITHOUT --with-global-rules) cleans global rules accurately
    actions = install_global(
        kit_root=kit,
        home_dir=home,
        harnesses=["claude", "codex", "junie"],
        uninstall=True,
    )
    by_target = {a.target: a.action for a in actions}
    assert by_target[claude_rules] == "updated"
    assert by_target[codex_rules] == "removed"
    assert by_target[junie_rules] == "skip"

    assert not codex_rules.exists()
    assert claude_rules.read_text(encoding="utf-8") == "# My Personal Claude Rules\nKeep intact.\n"
    if os.name != "nt":
        assert stat.S_IMODE(claude_rules.lstat().st_mode) == 0o640
    assert junie_rules.read_text(encoding="utf-8") == "# Pure User Junie Rules\n"

    # Non-UTF-8 global rules file raises clean ConfigError on upsert and uninstall
    bad_rules = home / ".qwen/QWEN.md"
    bad_rules.parent.mkdir(parents=True)
    bad_rules.write_bytes(b"\xff\xfeinvalid")
    with pytest.raises(ConfigError, match="QWEN.md"):
        install_global(
            kit_root=kit,
            home_dir=home,
            harnesses=["qwen"],
            with_global_rules=True,
        )
    with pytest.raises(ConfigError, match="QWEN.md"):
        install_global(kit_root=kit, home_dir=home, harnesses=["qwen"], uninstall=True)


def test_install_global_antigravity_copy_mode_uses_strict_allowlist(tmp_path: Path) -> None:
    kit = _make_fake_kit(tmp_path)
    # Plant repo files that must NEVER leak into the copied Antigravity plugin dir
    (kit / ".env").write_text("API_KEY=secret\n", encoding="utf-8")
    (kit / ".stewardkit.local.toml").write_text("[stewardkit]\n", encoding="utf-8")
    (kit / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    for rel_dir, rel_file in (
        (".idea", "workspace.xml"),
        ("tests", "test_internal.py"),
        ("docs", "intent.md"),
        ("src", "module.py"),
        ("dist", "pkg.whl"),
    ):
        d = kit / rel_dir
        d.mkdir(parents=True)
        (d / rel_file).write_text("junk\n", encoding="utf-8")

    home = tmp_path / "home"
    first = install_global(kit_root=kit, home_dir=home, harnesses=["antigravity"], mode="copy")
    assert [a.action for a in first] == ["copy"]

    copied = home / ".gemini/config/plugins/stewardkit"
    assert (copied / "plugin.json").is_file()
    assert (copied / ".claude-plugin" / "plugin.json").is_file()
    assert (copied / "rules" / "AGENTS.md").is_file()
    for skill in MANAGED_SKILL_NAMES:
        assert (copied / "skills" / skill / "SKILL.md").is_file()

    for forbidden in (".env", ".stewardkit.local.toml", "uv.lock", ".idea", "tests", "docs", "src", "dist"):
        assert not (copied / forbidden).exists()

    # Second copy run is strictly idempotent despite extra non-allowlisted files in kit
    second = install_global(kit_root=kit, home_dir=home, harnesses=["antigravity"], mode="copy")
    assert [a.action for a in second] == ["unchanged"]


def _norm_readlink(target: str) -> str:
    """Strip leading Windows `\\\\?\\` extended-path prefix when comparing `os.readlink()` results."""
    if target.startswith("\\\\?\\UNC\\"):
        return "\\\\" + target[8:]
    if target.startswith("\\\\?\\") and len(target) >= 6 and target[5] == ":":
        return target[4:]
    return target


def _norm_snap_symlink(entry: tuple[str, str, str | bytes]) -> tuple[str, str, str | bytes]:
    kind, rel, val = entry
    if kind == "symlink" and isinstance(val, str):
        return (kind, rel, _norm_readlink(val))
    return entry


def test_tree_snapshot_handles_live_and_dangling_symlinks_safely(tmp_path: Path) -> None:
    root = tmp_path / "tree"
    sub = root / "sub"
    sub.mkdir(parents=True)
    real_file = sub / "hello.txt"
    real_file.write_text("hi\n", encoding="utf-8", newline="\n")

    target_dir = tmp_path / "external_dir"
    target_dir.mkdir()
    (target_dir / "nested.txt").write_text("ext\n", encoding="utf-8", newline="\n")

    live_link = root / "live_link"
    live_link.symlink_to(real_file)
    dangling_link = root / "dangling_link"
    dangling_link.symlink_to(tmp_path / "does_not_exist")
    dir_link = root / "dir_link"
    dir_link.symlink_to(target_dir)

    snap = _tree_snapshot(root)
    assert snap["sub/hello.txt"] == ("file", "sub/hello.txt", b"hi\n")
    assert _norm_snap_symlink(snap["live_link"]) == ("symlink", "live_link", str(real_file))
    assert _norm_snap_symlink(snap["dangling_link"]) == (
        "symlink",
        "dangling_link",
        str(tmp_path / "does_not_exist"),
    )
    assert _norm_snap_symlink(snap["dir_link"]) == ("symlink", "dir_link", str(target_dir))
    assert "dir_link/nested.txt" not in snap

    # Changing a dangling symlink target changes the snapshot
    dangling_link.unlink()
    dangling_link.symlink_to(tmp_path / "different_missing")
    assert _tree_snapshot(root) != snap


def test_install_global_refuses_symlinked_global_rules_on_upsert_and_skips_on_uninstall(
    tmp_path: Path,
) -> None:
    kit = _make_fake_kit(tmp_path)
    home = tmp_path / "home"
    dotfiles = tmp_path / "dotfiles"
    dotfiles.mkdir()

    # Live symlink pointing to an external dotfile (even containing a managed block)
    live_target = dotfiles / "CLAUDE.md"
    live_original = f"# Managed in Dotfiles\n\n{START_MARKER}\nold\n<!-- stewardkit:end -->\n"
    live_target.write_text(live_original, encoding="utf-8")
    claude_rules = home / ".claude" / "CLAUDE.md"
    claude_rules.parent.mkdir(parents=True)
    claude_rules.symlink_to(live_target)

    # Dangling symlink pointing to a non-existent dotfile
    dangling_target = dotfiles / "missing_codex.md"
    codex_rules = home / ".codex" / "AGENTS.md"
    codex_rules.parent.mkdir(parents=True)
    codex_rules.symlink_to(dangling_target)

    # Cyclic symlink loop
    junie_rules = home / ".junie" / "AGENTS.md"
    junie_other = home / ".junie" / "AGENTS_loop.md"
    junie_rules.parent.mkdir(parents=True)
    junie_rules.symlink_to(junie_other)
    junie_other.symlink_to(junie_rules)

    # Explicit Hermes SOUL.md symlink pointing to an external dotfile
    soul_target = dotfiles / "SOUL.md"
    soul_original = f"# External Persona\n\n{START_MARKER}\nold\n<!-- stewardkit:end -->\n"
    soul_target.write_text(soul_original, encoding="utf-8")
    hermes_rules = home / ".hermes" / "SOUL.md"
    hermes_rules.parent.mkdir(parents=True)
    hermes_rules.symlink_to(soul_target)

    # 1. --with-global-rules (real and dry-run) refuses live, dangling, cyclic, and Hermes SOUL.md symlinks
    for harness in ("claude", "codex", "junie", "hermes"):
        for dry_run in (True, False):
            with pytest.raises(ConfigError, match="refusing to modify symlinked global rules file"):
                install_global(
                    kit_root=kit,
                    home_dir=home,
                    harnesses=[harness],
                    with_global_rules=True,
                    dry_run=dry_run,
                )

    assert claude_rules.is_symlink() and _norm_readlink(os.readlink(claude_rules)) == str(
        live_target
    )
    assert live_target.read_text(encoding="utf-8") == live_original
    assert codex_rules.is_symlink() and not dangling_target.exists()
    assert junie_rules.is_symlink() and _norm_readlink(os.readlink(junie_rules)) == str(junie_other)
    assert hermes_rules.is_symlink() and _norm_readlink(os.readlink(hermes_rules)) == str(
        soul_target
    )
    assert soul_target.read_text(encoding="utf-8") == soul_original

    # CLI --with-global-rules fails cleanly with exit code 1 on symlinked global rules
    assert (
        main(
            [
                "install-global",
                "--kit-root",
                str(kit),
                "--home",
                str(home),
                "--harnesses",
                "claude",
                "--with-global-rules",
            ]
        )
        == 1
    )

    # 2. Install skills normally (without global rules), then --uninstall removes skills
    #    while cleanly skipping live, dangling, and cyclic symlinked global rules files
    install_global(
        kit_root=kit,
        home_dir=home,
        harnesses=["claude", "codex", "junie", "hermes"],
        mode="copy",
    )
    for harness, sdir in (
        ("claude", ".claude/skills"),
        ("codex", ".agents/skills"),
        ("junie", ".junie/skills"),
        ("hermes", ".hermes/skills"),
    ):
        assert (home / sdir / MANAGED_SKILL_NAMES[0] / "SKILL.md").is_file()

    for dry_run in (True, False):
        actions = install_global(
            kit_root=kit,
            home_dir=home,
            harnesses=["claude", "codex", "junie", "hermes"],
            uninstall=True,
            dry_run=dry_run,
        )
        by_target = {a.target: a for a in actions}
        for sym_rules in (claude_rules, codex_rules, junie_rules, hermes_rules):
            assert sym_rules in by_target
            assert by_target[sym_rules].action == "skip"
            assert by_target[sym_rules].detail == "refusing to modify symlinked global rules file"

    # Symlinks and dotfile target remain completely untouched, while skills were uninstalled
    assert claude_rules.is_symlink() and _norm_readlink(os.readlink(claude_rules)) == str(
        live_target
    )
    assert live_target.read_text(encoding="utf-8") == live_original
    assert codex_rules.is_symlink() and not dangling_target.exists()
    assert junie_rules.is_symlink() and _norm_readlink(os.readlink(junie_rules)) == str(junie_other)
    assert hermes_rules.is_symlink() and _norm_readlink(os.readlink(hermes_rules)) == str(
        soul_target
    )
    assert soul_target.read_text(encoding="utf-8") == soul_original
    for sdir in (".claude/skills", ".agents/skills", ".codex/skills", ".junie/skills", ".hermes/skills"):
        for skill in MANAGED_SKILL_NAMES:
            assert not (home / sdir / skill).exists()


def test_install_global_and_doctor_never_escape_custom_home_under_external_xdg_or_appdata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kit = _make_fake_kit(tmp_path)
    tmp_home = tmp_path / "sandbox_home"
    external_xdg = tmp_path / "external_xdg"
    external_appdata = tmp_path / "external_appdata"
    external_hermes = tmp_path / "external_hermes"

    monkeypatch.setenv("XDG_CONFIG_HOME", str(external_xdg))
    monkeypatch.setenv("APPDATA", str(external_appdata))
    monkeypatch.setenv("HERMES_HOME", str(external_hermes))

    # Install opencode + goose + amp + hermes into custom home_dir; external XDG/APPDATA/HERMES_HOME must NEVER be created
    actions = install_global(
        kit_root=kit,
        home_dir=tmp_home,
        harnesses=["opencode", "goose", "amp", "hermes"],
        mode="copy",
        with_global_rules=True,
    )
    assert actions
    assert not external_xdg.exists()
    assert not external_appdata.exists()
    assert not external_hermes.exists()
    for a in actions:
        assert a.target.resolve().is_relative_to(tmp_home.resolve())

    for harness in ("opencode", "goose", "amp"):
        for skill in MANAGED_SKILL_NAMES:
            assert (tmp_home / ".config" / harness / "skills" / skill / "SKILL.md").is_file()
        assert START_MARKER in (tmp_home / ".config" / harness / "AGENTS.md").read_text(
            encoding="utf-8"
        )
    for skill in MANAGED_SKILL_NAMES:
        assert (tmp_home / ".hermes/skills" / skill / "SKILL.md").is_file()
    assert START_MARKER in (tmp_home / ".hermes/SOUL.md").read_text(encoding="utf-8")

    # Plant specialist skills inside external_xdg and external_hermes: run_doctor(home_dir=tmp_home) must ignore both
    ext_spec = external_xdg / "opencode" / "skills" / "external-specialist"
    ext_spec.mkdir(parents=True)
    (ext_spec / "SKILL.md").write_text(
        "---\nname: external-specialist\ndescription: Outside sandbox\n---\n",
        encoding="utf-8",
    )
    ext_amp_spec = external_xdg / "amp" / "skills" / "external-amp-specialist"
    ext_amp_spec.mkdir(parents=True)
    (ext_amp_spec / "SKILL.md").write_text(
        "---\nname: external-amp-specialist\ndescription: Outside amp sandbox\n---\n",
        encoding="utf-8",
    )
    ext_hermes_spec = external_hermes / "skills" / "research" / "external-hermes-skill"
    ext_hermes_spec.mkdir(parents=True)
    (ext_hermes_spec / "SKILL.md").write_text(
        "---\nname: external-hermes-skill\ndescription: Outside hermes sandbox\n---\n",
        encoding="utf-8",
    )

    repo = tmp_path / "repo"
    init_repo(repo, harnesses=["opencode", "goose", "amp", "hermes"])
    res = run_doctor(
        repo_root=repo,
        home_dir=tmp_home,
        kit_root=kit,
        min_free_gb=0,
    )
    assert not has_failures(res)
    global_res = next(r for r in res if r.name == "global_install")
    assert global_res.status == "PASS"
    for h in ("opencode", "goose", "amp", "hermes"):
        assert h in global_res.detail
    spec_res = next(r for r in res if r.name == "specialists")
    assert spec_res.status == "WARN"

    # Uninstall also stays strictly inside tmp_home and never touches external_xdg or external_hermes
    install_global(
        kit_root=kit,
        home_dir=tmp_home,
        harnesses=["opencode", "goose", "amp", "hermes"],
        uninstall=True,
    )
    assert (ext_spec / "SKILL.md").is_file()
    assert (ext_amp_spec / "SKILL.md").is_file()
    assert (ext_hermes_spec / "SKILL.md").is_file()
    for harness in ("opencode", "goose", "amp"):
        assert not (tmp_home / ".config" / harness / "AGENTS.md").exists()
        for skill in MANAGED_SKILL_NAMES:
            assert not (tmp_home / ".config" / harness / "skills" / skill).exists()
    assert not (tmp_home / ".hermes/SOUL.md").exists()
    for skill in MANAGED_SKILL_NAMES:
        assert not (tmp_home / ".hermes/skills" / skill).exists()


def test_install_global_auto_detects_installed_harnesses_avoids_empty_home_pollution_and_supports_all(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    kit = _make_fake_kit(tmp_path)

    # 1. Empty home with default auto-detect creates ZERO dot-directories and emits advisory skip
    empty_home = tmp_path / "empty_home"
    empty_home.mkdir()
    skip_actions = install_global(kit_root=kit, home_dir=empty_home, mode="copy")
    assert len(skip_actions) == 1
    assert skip_actions[0].harness == "auto"
    assert skip_actions[0].action == "skip"
    assert "--all" in skip_actions[0].detail
    assert "--harnesses" in skip_actions[0].detail
    assert list(empty_home.iterdir()) == []

    assert main(["install-global", "--kit-root", str(kit), "--home", str(empty_home)]) == 0
    assert "auto:skip" in capsys.readouterr().out
    assert list(empty_home.iterdir()) == []

    # 2. Home with only ~/.gemini/config and ~/.claude installs ONLY antigravity and claude
    partial_home = tmp_path / "partial_home"
    (partial_home / ".gemini" / "config").mkdir(parents=True)
    (partial_home / ".claude").mkdir(parents=True)
    detected_actions = install_global(kit_root=kit, home_dir=partial_home, mode="copy")
    assert {a.harness for a in detected_actions} == {"antigravity", "claude"}
    assert (partial_home / ".gemini/config/plugins/stewardkit/plugin.json").is_file()
    assert (partial_home / ".claude/skills" / MANAGED_SKILL_NAMES[0] / "SKILL.md").is_file()
    assert not (partial_home / ".gemini/skills").exists()
    untouched_roots = (
        ".codex",
        ".agents",
        ".copilot",
        ".junie",
        ".config",
        ".pi",
        ".qwen",
        ".dsh",
        ".hermes",
        ".cursor",
        ".codeium",
        ".windsurf",
        ".cline",
        ".roo",
        ".kiro",
        ".factory",
    )
    for untouched in untouched_roots:
        assert not (partial_home / untouched).exists()

    # Auto-uninstall removes only what is present and creates zero directories
    uninst_actions = install_global(kit_root=kit, home_dir=partial_home, uninstall=True)
    assert any(a.action == "remove" for a in uninst_actions)
    assert not (partial_home / ".gemini/config/plugins/stewardkit").exists()
    assert not (partial_home / ".claude/skills" / MANAGED_SKILL_NAMES[0]).exists()
    assert not (partial_home / ".gemini/skills").exists()
    for untouched in untouched_roots:
        assert not (partial_home / untouched).exists()

    # Second auto-uninstall when nothing is installed returns clean skip
    noop_actions = install_global(kit_root=kit, home_dir=partial_home, uninstall=True)
    assert len(noop_actions) == 1 and noop_actions[0].action == "skip"

    # 3. --all installs all supported harnesses even on an empty home
    all_home = tmp_path / "all_home"
    all_home.mkdir()
    assert (
        main(
            [
                "install-global",
                "--kit-root",
                str(kit),
                "--home",
                str(all_home),
                "--mode",
                "copy",
                "--all",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (all_home / ".gemini/config/plugins/stewardkit/plugin.json").is_file()
    for rel_skill_dir in (
        ".claude/skills",
        ".config/goose/skills",
        ".hermes/skills",
        ".cursor/skills",
        ".codeium/windsurf/skills",
        ".gemini/skills",
        ".cline/skills",
        ".roo/skills",
        ".config/amp/skills",
        ".kiro/skills",
        ".factory/skills",
    ):
        assert (all_home / rel_skill_dir / MANAGED_SKILL_NAMES[0] / "SKILL.md").is_file()

    # 4. Combining --all with --harnesses fails cleanly on both CLI and Python API
    assert (
        main(
            [
                "install-global",
                "--kit-root",
                str(kit),
                "--home",
                str(all_home),
                "--all",
                "--harnesses",
                "claude",
            ]
        )
        == 1
    )
    assert "cannot combine --all with --harnesses" in capsys.readouterr().err
    with pytest.raises(ValueError, match="install_all"):
        install_global(
            kit_root=kit,
            home_dir=all_home,
            harnesses=["claude"],
            install_all=True,
        )


def test_install_global_refuses_overlapping_checkout_paths_across_copy_windows_auto_and_nested_targets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. In-place checkout under mode="copy" and Windows mode="auto" refuses before touching .git/, src/, README.md
    home = tmp_path / "home"
    in_place_kit = home / ".gemini" / "config" / "plugins" / "stewardkit"
    in_place_kit.parent.mkdir(parents=True)
    _make_fake_kit(tmp_path / "src_build").rename(in_place_kit)
    (in_place_kit / "src").mkdir()
    (in_place_kit / "src" / "app.py").write_text("print('keep')\n", encoding="utf-8")
    (in_place_kit / "README.md").write_text("# Keep Checkout\n", encoding="utf-8")

    for mode, plat in (("copy", sys.platform), ("auto", "win32")):
        monkeypatch.setattr(installer_mod.sys, "platform", plat)
        with pytest.raises(ValueError, match="overlapping path"):
            install_global(
                kit_root=in_place_kit,
                home_dir=home,
                harnesses=["antigravity"],
                mode=mode,
            )
        assert (in_place_kit / ".git" / "HEAD").is_file()
        assert (in_place_kit / "src" / "app.py").read_text(encoding="utf-8") == "print('keep')\n"
        assert (in_place_kit / "README.md").read_text(encoding="utf-8") == "# Keep Checkout\n"
    monkeypatch.undo()

    # 2. Target inside kit_root (home nested inside checkout) is refused without modifying checkout
    nested_home = in_place_kit / "nested_home"
    nested_home.mkdir()
    with pytest.raises(ValueError, match="overlapping path"):
        install_global(
            kit_root=in_place_kit,
            home_dir=nested_home,
            harnesses=["antigravity"],
            mode="copy",
        )
    assert not (nested_home / ".gemini").exists()
    assert (in_place_kit / ".git" / "HEAD").is_file()

    # 3. kit_root inside target (checkout nested under target plugin dir) is refused without deleting parent
    parent_home = tmp_path / "parent_home"
    plugin_target = parent_home / ".gemini" / "config" / "plugins" / "stewardkit"
    nested_checkout = plugin_target / "checkout"
    nested_checkout.parent.mkdir(parents=True)
    _make_fake_kit(tmp_path / "nested_build").rename(nested_checkout)
    (nested_checkout / "src").mkdir()
    (nested_checkout / "src" / "keep.py").write_text("ok = True\n", encoding="utf-8")
    (nested_checkout / "README.md").write_text("# Nested\n", encoding="utf-8")

    with pytest.raises(ValueError, match="overlapping path"):
        install_global(
            kit_root=nested_checkout,
            home_dir=parent_home,
            harnesses=["antigravity"],
            mode="copy",
        )
    assert (nested_checkout / ".git" / "HEAD").is_file()
    assert (nested_checkout / "src" / "keep.py").is_file()
    assert (nested_checkout / "README.md").is_file()


def test_cli_install_global_json_output_and_error_json(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    kit = _make_fake_kit(tmp_path)
    home = tmp_path / "home"
    home.mkdir()

    # 1. Dry-run install --json
    rc_dry = main(
        [
            "install-global",
            "--kit-root",
            str(kit),
            "--home",
            str(home),
            "--harnesses",
            "claude",
            "--mode",
            "copy",
            "--dry-run",
            "--json",
        ]
    )
    assert rc_dry == 0
    dry_payload = json.loads(capsys.readouterr().out)
    assert dry_payload["ok"] is True
    assert dry_payload["mode"] == "copy"
    assert dry_payload["dry_run"] is True
    assert dry_payload["uninstall"] is False
    assert len(dry_payload["actions"]) == len(MANAGED_SKILL_NAMES)
    for act in dry_payload["actions"]:
        assert set(act) == {"harness", "action", "path", "detail"}
        assert act["harness"] == "claude"
        assert act["action"] == "copy"

    # 2. Real install --json + uninstall --json
    rc_real = main(
        [
            "install-global",
            "--kit-root",
            str(kit),
            "--home",
            str(home),
            "--harnesses",
            "claude",
            "--mode",
            "copy",
            "--json",
        ]
    )
    assert rc_real == 0
    real_payload = json.loads(capsys.readouterr().out)
    assert real_payload["ok"] is True
    assert real_payload["dry_run"] is False
    assert real_payload["uninstall"] is False

    rc_uninst = main(
        [
            "install-global",
            "--kit-root",
            str(kit),
            "--home",
            str(home),
            "--harnesses",
            "claude",
            "--uninstall",
            "--json",
        ]
    )
    assert rc_uninst == 0
    uninst_payload = json.loads(capsys.readouterr().out)
    assert uninst_payload["ok"] is True
    assert uninst_payload["uninstall"] is True
    assert all(a["action"] == "remove" for a in uninst_payload["actions"])

    # 3. Error returns exit 1 and valid JSON {"ok": false, "error": "..."}
    rc_err = main(
        [
            "install-global",
            "--kit-root",
            str(kit),
            "--home",
            str(home),
            "--all",
            "--harnesses",
            "claude",
            "--json",
        ]
    )
    assert rc_err == 1
    err_payload = json.loads(capsys.readouterr().out)
    assert err_payload["ok"] is False
    assert "cannot combine --all with --harnesses" in err_payload["error"]


def test_install_global_auto_mode_uses_copy_for_bundled_kit_data_and_honors_explicit_symlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundled_kit = _make_fake_kit(tmp_path / "wheel_cache")
    source_kit = _make_fake_kit(tmp_path / "source_checkout")
    monkeypatch.setattr(installer_mod, "_bundled_kit_data_dir", lambda: bundled_kit)

    # 1. mode="auto" with bundled `_kit_data` selects "copy" (never ephemeral symlinks)
    home_bundled = tmp_path / "home_bundled"
    actions = install_global(
        kit_root=bundled_kit,
        home_dir=home_bundled,
        harnesses=["antigravity", "claude"],
        mode="auto",
    )
    assert actions
    assert all(a.action == "copy" for a in actions)

    ag_plugin = home_bundled / ".gemini" / "config" / "plugins" / "stewardkit"
    assert ag_plugin.is_dir() and not ag_plugin.is_symlink()
    assert (ag_plugin / "plugin.json").is_file()
    for skill in MANAGED_SKILL_NAMES:
        skill_target = home_bundled / ".claude" / "skills" / skill
        assert skill_target.is_dir() and not skill_target.is_symlink()
        assert (skill_target / "SKILL.md").is_file()

    # Second auto run against bundled `_kit_data` is idempotent ("unchanged")
    again = install_global(
        kit_root=bundled_kit,
        home_dir=home_bundled,
        harnesses=["antigravity", "claude"],
        mode="auto",
    )
    assert all(a.action == "unchanged" for a in again)

    # 2. Explicit mode="symlink" still honors explicit user request on POSIX
    if sys.platform != "win32":
        home_explicit = tmp_path / "home_explicit"
        sym_actions = install_global(
            kit_root=bundled_kit,
            home_dir=home_explicit,
            harnesses=["antigravity", "claude"],
            mode="symlink",
        )
        assert all(a.action == "symlink" for a in sym_actions)
        assert (home_explicit / ".gemini/config/plugins/stewardkit").is_symlink()
        assert (home_explicit / ".claude/skills" / MANAGED_SKILL_NAMES[0]).is_symlink()

        # 3. Non-bundled source checkout still selects "symlink" in mode="auto" on POSIX
        home_source = tmp_path / "home_source"
        src_actions = install_global(
            kit_root=source_kit,
            home_dir=home_source,
            harnesses=["claude"],
            mode="auto",
        )
        assert all(a.action == "symlink" for a in src_actions)
        assert (home_source / ".claude/skills" / MANAGED_SKILL_NAMES[0]).is_symlink()


def test_install_global_windsurf_dual_root_skills_and_memories_preservation(
    tmp_path: Path,
) -> None:
    kit = _make_fake_kit(tmp_path)

    # 1. Without ~/.windsurf present, installs only to ~/.codeium/windsurf/skills
    primary_only_home = tmp_path / "primary_only"
    install_global(
        kit_root=kit,
        home_dir=primary_only_home,
        harnesses=["windsurf"],
        mode="symlink",
    )
    for skill in MANAGED_SKILL_NAMES:
        assert (primary_only_home / ".codeium/windsurf/skills" / skill).is_symlink()
    assert not (primary_only_home / ".windsurf").exists()

    # 2. When ~/.windsurf exists, installs to BOTH ~/.codeium/windsurf/skills and ~/.windsurf/skills
    #    and preserves existing user memories in global_rules.md byte-for-byte
    dual_home = tmp_path / "dual_home"
    (dual_home / ".windsurf").mkdir(parents=True)
    memories_file = dual_home / ".codeium/windsurf/memories/global_rules.md"
    memories_file.parent.mkdir(parents=True)
    original_memories = "# My Windsurf Memories\n\nPrefer explicit types.\n"
    memories_file.write_text(original_memories, encoding="utf-8")

    install_global(
        kit_root=kit,
        home_dir=dual_home,
        harnesses=["windsurf"],
        mode="symlink",
        with_global_rules=True,
    )
    for skill in MANAGED_SKILL_NAMES:
        assert (dual_home / ".codeium/windsurf/skills" / skill).is_symlink()
        assert (dual_home / ".windsurf/skills" / skill).is_symlink()
    after_install = memories_file.read_text(encoding="utf-8")
    assert after_install.startswith(original_memories + "\n" + START_MARKER)

    # 3. Uninstall cleans managed skills from both roots and strips only managed block from global_rules.md
    install_global(kit_root=kit, home_dir=dual_home, harnesses=["windsurf"], uninstall=True)
    for skill in MANAGED_SKILL_NAMES:
        assert not (dual_home / ".codeium/windsurf/skills" / skill).exists()
        assert not (dual_home / ".windsurf/skills" / skill).exists()
    assert memories_file.read_text(encoding="utf-8") == original_memories

