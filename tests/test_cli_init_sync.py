"""Unit tests for `stewardkit init` and `stewardkit sync` CLI and engine."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import pytest

from stewardkit.cli import main
from stewardkit.config import (
    CONFIG_FILENAME,
    HARNESSES_ALL,
    LOCAL_CONFIG_FILENAME,
    VALID_HARNESSES,
    ConfigError,
    DocsConfig,
    WorkflowConfig,
    external_state_dir,
    load_config,
    user_config_path,
    write_config,
    write_user_config,
)
from stewardkit.harnesses import ANTIGRAVITY_MAX_RULE_BYTES
from stewardkit.installer import init_repo, sync_repo, uninstall_repo
from stewardkit.markers import START_MARKER, MarkerError, upsert_managed_block
from stewardkit.templates import render_rules_block


def test_cli_init_writes_config_and_managed_files_with_copilot_frontmatter(tmp_path: Path) -> None:
    rc = main(
        [
            "init",
            str(tmp_path),
            "--real-cases-only",
            "--copilot-apply-to",
            "src/**",
            "--default-branch",
            "trunk",
            "--min-free-disk-gb",
            "10",
            "--timezone",
            "America/Chicago",
            "--test-roots",
            "tests",
            "ui/test",
        ]
    )
    assert rc == 0

    cfg = load_config(tmp_path)
    assert cfg.profile == "standard"
    assert cfg.orchestration_mode == "auto"
    assert cfg.git.delivery_mode == "pull-request"
    assert cfg.bar.require_tests_doc_parity is False
    assert cfg.bar.real_cases_only is True
    assert LOCAL_CONFIG_FILENAME in cfg.git.blocked_staged_globs
    assert cfg.copilot_apply_to == "src/**"
    assert cfg.git.default_branch == "trunk"
    assert cfg.hygiene.min_free_disk_gb == 10.0
    assert cfg.docs.timezone == "America/Chicago"
    assert cfg.tests.roots == ["tests", "ui/test"]

    assert (tmp_path / CONFIG_FILENAME).is_file()
    assert (tmp_path / "AGENTS.md").is_file()
    assert (tmp_path / "CLAUDE.md").is_file()
    assert (tmp_path / ".github/copilot-instructions.md").is_file()

    copilot_scoped = (tmp_path / ".github/instructions/stewardkit.instructions.md").read_text(
        encoding="utf-8"
    )
    assert copilot_scoped.startswith('---\napplyTo: "src/**"\n')
    assert START_MARKER in copilot_scoped
    assert copilot_scoped.index("---") < copilot_scoped.index(START_MARKER)
    assert ".stewardkit.toml" in copilot_scoped
    assert "bar.real_cases_only" in copilot_scoped
    for baked in (
        f"{cfg.hygiene.min_free_disk_gb:g} GB",
        "`trunk`",
        "America/Chicago",
    ):
        assert baked not in copilot_scoped

    # Changing non-Copilot config knobs leaves managed rule blocks in sync (zero drift)
    cfg.hygiene.min_free_disk_gb = 42.0
    cfg.git.default_branch = "release"
    cfg.bar.real_cases_only = False
    write_config(tmp_path, cfg)
    assert main(["sync", str(tmp_path), "--check"]) == 0

    # Changing copilot_apply_to in config and syncing updates the frontmatter applyTo cleanly
    cfg.copilot_apply_to = "packages/**"
    write_config(tmp_path, cfg)
    assert main(["sync", str(tmp_path), "--check"]) == 1
    assert main(["sync", str(tmp_path)]) == 0
    updated_copilot = (tmp_path / ".github/instructions/stewardkit.instructions.md").read_text(
        encoding="utf-8"
    )
    assert updated_copilot.startswith('---\napplyTo: "packages/**"\n')
    assert main(["sync", str(tmp_path), "--check"]) == 0


def test_cli_init_scaffold_docs_creates_missing_docs_without_overwriting_existing(
    tmp_path: Path,
) -> None:
    existing_intent = tmp_path / "docs" / "intent.md"
    existing_intent.parent.mkdir(parents=True)
    existing_intent.write_text("# Existing Owner Intent\nKeep me intact.\n", encoding="utf-8")

    # Default "standard" profile disables tests doc parity -> docs/tests.md is NOT scaffolded
    rc = main(["init", str(tmp_path), "--scaffold-docs"])
    assert rc == 0

    assert existing_intent.read_text(encoding="utf-8") == "# Existing Owner Intent\nKeep me intact.\n"
    assert not (tmp_path / "docs/tests.md").exists()
    assert (tmp_path / "docs/findings.md").is_file()
    assert (tmp_path / "docs/nits/README.md").is_file()

    # Re-running init without --force fails closed without overwriting .stewardkit.toml
    rc_blocked = main(["init", str(tmp_path), "--require-tests-doc-parity", "--scaffold-docs"])
    assert rc_blocked == 1
    assert not (tmp_path / "docs/tests.md").exists()

    # Enabling tests doc parity with --force scaffolds docs/tests.md while still preserving existing docs
    rc_strict = main(
        ["init", str(tmp_path), "--require-tests-doc-parity", "--scaffold-docs", "--force"]
    )
    assert rc_strict == 0
    assert existing_intent.read_text(encoding="utf-8") == "# Existing Owner Intent\nKeep me intact.\n"
    assert (tmp_path / "docs/tests.md").is_file()


def test_cli_sync_is_idempotent_and_preserves_unmanaged_user_content(tmp_path: Path) -> None:
    agents = tmp_path / "AGENTS.md"
    agents.write_text("# Repo Rules\n\nCustom project rule A.\n", encoding="utf-8")

    assert main(["init", str(tmp_path)]) == 0
    after_init = agents.read_text(encoding="utf-8")
    assert after_init.startswith("# Repo Rules\n\nCustom project rule A.\n\n")

    # Append a custom footer outside the managed block and verify sync preserves it byte-for-byte
    with_footer = after_init + "\n## Custom Footer\nDo not delete.\n"
    agents.write_text(with_footer, encoding="utf-8")

    assert main(["sync", str(tmp_path)]) == 0
    after_sync = agents.read_text(encoding="utf-8")
    assert after_sync == with_footer
    assert main(["sync", str(tmp_path), "--check"]) == 0


def test_cli_sync_check_detects_drift_without_modifying_files(tmp_path: Path) -> None:
    assert main(["init", str(tmp_path)]) == 0
    claude_md = tmp_path / "CLAUDE.md"
    drifted = claude_md.read_text(encoding="utf-8").replace(
        "Workflow Contract", "Stale Heading"
    )
    claude_md.write_text(drifted, encoding="utf-8")

    rc_check = main(["sync", str(tmp_path), "--check"])
    assert rc_check == 1
    assert claude_md.read_text(encoding="utf-8") == drifted

    assert main(["sync", str(tmp_path)]) == 0
    assert main(["sync", str(tmp_path), "--check"]) == 0


def test_cli_sync_fails_cleanly_on_corrupted_markers_and_oversized_rule_file(
    tmp_path: Path,
) -> None:
    assert main(["init", str(tmp_path), "--harnesses", "antigravity"]) == 0
    agents = tmp_path / "AGENTS.md"

    # Corrupted unclosed marker must fail without overwriting the file
    corrupted = f"# Broken\n{START_MARKER}\nmissing end\n"
    agents.write_text(corrupted, encoding="utf-8")
    assert main(["sync", str(tmp_path)]) == 1
    assert agents.read_text(encoding="utf-8") == corrupted

    # Valid file whose unmanaged prefix pushes total size past Antigravity's 24 KB cap
    oversized = ("x" * ANTIGRAVITY_MAX_RULE_BYTES) + "\n"
    agents.write_text(oversized, encoding="utf-8")
    assert main(["sync", str(tmp_path)]) == 1
    assert agents.read_text(encoding="utf-8") == oversized


def test_cli_init_and_sync_dry_run_make_zero_filesystem_writes(tmp_path: Path) -> None:
    rc_init = main(["init", str(tmp_path), "--scaffold-docs", "--dry-run"])
    assert rc_init == 0
    assert list(tmp_path.iterdir()) == []

    # Initialize for real, drift one file, then verify sync --dry-run leaves drift untouched
    assert main(["init", str(tmp_path), "--harnesses", "claude"]) == 0
    claude_md = tmp_path / "CLAUDE.md"
    drifted = claude_md.read_text(encoding="utf-8").replace(
        "Workflow Contract", "Edited"
    )
    claude_md.write_text(drifted, encoding="utf-8")

    assert main(["sync", str(tmp_path), "--dry-run"]) == 0
    assert claude_md.read_text(encoding="utf-8") == drifted


def test_sync_preserves_crlf_bytes_in_rules_and_copilot_apply_to_frontmatter(
    tmp_path: Path,
) -> None:
    agents = tmp_path / "AGENTS.md"
    crlf_agents_prefix = b"# Repo Rules\r\nLine two\r\n\r\n"
    agents.write_bytes(crlf_agents_prefix)

    copilot_scoped = tmp_path / ".github" / "instructions" / "stewardkit.instructions.md"
    copilot_scoped.parent.mkdir(parents=True)
    copilot_scoped.write_bytes(
        b'---\r\napplyTo: "old/**"\r\ndescription: "Custom CRLF"\r\n---\r\n\r\n# Notes\r\n\r\n'
    )

    assert main(["init", str(tmp_path), "--copilot-apply-to", "src/**"]) == 0

    agents_bytes = agents.read_bytes()
    assert agents_bytes.startswith(crlf_agents_prefix + START_MARKER.encode("utf-8"))

    copilot_bytes = copilot_scoped.read_bytes()
    assert copilot_bytes.startswith(
        b'---\r\napplyTo: "src/**"\r\ndescription: "Custom CRLF"\r\n---\r\n\r\n# Notes\r\n\r\n'
    )

    cfg = load_config(tmp_path)
    cfg.copilot_apply_to = "lib/**"
    write_config(tmp_path, cfg)
    assert main(["sync", str(tmp_path)]) == 0
    updated_bytes = copilot_scoped.read_bytes()
    assert updated_bytes.startswith(
        b'---\r\napplyTo: "lib/**"\r\ndescription: "Custom CRLF"\r\n---\r\n\r\n# Notes\r\n\r\n'
    )
    assert main(["sync", str(tmp_path), "--check"]) == 0


def test_sync_enforces_exact_24000_byte_antigravity_cap(tmp_path: Path) -> None:
    assert main(["init", str(tmp_path), "--harnesses", "antigravity"]) == 0
    cfg = load_config(tmp_path)
    agents = tmp_path / "AGENTS.md"

    managed_bytes = len(upsert_managed_block(None, render_rules_block(cfg)).encode("utf-8"))
    # Exact 24,000-byte total file (prefix ending in \n\n + managed block) passes
    pad_len = ANTIGRAVITY_MAX_RULE_BYTES - managed_bytes - 2
    assert pad_len > 0
    exact_prefix = ("a" * pad_len) + "\n\n"
    agents.write_bytes(exact_prefix.encode("utf-8"))
    ok_report = sync_repo(tmp_path)
    assert ok_report.ok
    assert len(agents.read_bytes()) == 24_000

    # Adding 1 byte (24,001 bytes total) fails cleanly without overwriting disk
    over_prefix = ("a" * (pad_len + 1)) + "\n\n"
    agents.write_bytes(over_prefix.encode("utf-8"))
    fail_report = sync_repo(tmp_path)
    assert not fail_report.ok
    assert any("24,000 bytes" in err for err in fail_report.errors)
    assert agents.read_bytes() == over_prefix.encode("utf-8")


def test_cli_init_nits_dir_scaffold_preserve_existing_and_disable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Default --scaffold-docs creates docs/nits/README.md with category guide & statuses
    repo_default = tmp_path / "default_repo"
    assert main(["init", str(repo_default), "--scaffold-docs"]) == 0
    default_cfg = load_config(repo_default)
    assert default_cfg.docs.nits_dir == "docs/nits"
    assert default_cfg.bar.exempt_review_files == ["docs/findings.md", "docs/nits"]
    nits_readme = (repo_default / "docs/nits/README.md").read_text(encoding="utf-8")
    for token in ("style.md", "wording.md", "coverage.md", "refactor.md", "dx.md", "Open", "Done", "Wontfix"):
        assert token in nits_readme

    # 2. Custom --nits-dir preserves an existing README.md and scaffolds configured branch/test root
    repo_custom = tmp_path / "custom_repo"
    existing_readme = repo_custom / "docs/polish/README.md"
    existing_readme.parent.mkdir(parents=True)
    existing_readme.write_text("# Keep Custom Nits Guide\n", encoding="utf-8")
    assert (
        main(
            [
                "init",
                str(repo_custom),
                "--scaffold-docs",
                "--require-tests-doc-parity",
                "--nits-dir",
                "docs/polish",
                "--default-branch",
                "trunk",
                "--test-roots",
                "spec",
            ]
        )
        == 0
    )
    custom_cfg = load_config(repo_custom)
    assert custom_cfg.docs.nits_dir == "docs/polish"
    assert custom_cfg.bar.exempt_review_files == ["docs/findings.md", "docs/polish"]
    assert existing_readme.read_text(encoding="utf-8") == "# Keep Custom Nits Guide\n"
    findings_text = (repo_custom / "docs/findings.md").read_text(encoding="utf-8")
    tests_text = (repo_custom / "docs/tests.md").read_text(encoding="utf-8")
    assert "[stewardkit.git].default_branch" in findings_text
    assert "`trunk`" not in findings_text
    assert "`main`" not in findings_text
    assert "[stewardkit.tests].roots" in tests_text
    assert "### spec/test_example.py" not in tests_text

    # 3. --nits-dir "" disables nits folder scaffolding and removes docs/nits from exempt list
    repo_disabled = tmp_path / "disabled_repo"
    assert main(["init", str(repo_disabled), "--scaffold-docs", "--nits-dir", ""]) == 0
    disabled_cfg = load_config(repo_disabled)
    assert disabled_cfg.docs.nits_dir == ""
    assert disabled_cfg.bar.exempt_review_files == ["docs/findings.md"]
    assert not (repo_disabled / "docs/nits").exists()
    agents_disabled = (repo_disabled / "AGENTS.md").read_text(encoding="utf-8")
    assert "docs.nits_dir" in agents_disabled
    assert "docs/nits" not in agents_disabled

    # 4. Zero-path cwd defaults: init, sync, check-tests, and doctor work with no path argument
    cwd_repo = tmp_path / "cwd_repo"
    cwd_repo.mkdir()
    monkeypatch.chdir(cwd_repo)
    assert main(["init", "--scaffold-docs", "--require-tests-doc-parity"]) == 0
    assert (cwd_repo / CONFIG_FILENAME).is_file()
    assert main(["sync", "--check"]) == 0
    assert main(["check-tests"]) == 0
    empty_home = tmp_path / "empty_home"
    empty_home.mkdir()
    assert main(["doctor", "--home", str(empty_home), "--min-free-disk-gb", "0"]) == 0


def test_cli_init_profiles_and_flag_overrides_and_sync_clean_with_local_overrides(
    tmp_path: Path,
) -> None:
    # 1. --profile light
    light_repo = tmp_path / "light_repo"
    assert main(["init", str(light_repo), "--profile", "light", "--scaffold-docs"]) == 0
    light_cfg = load_config(light_repo)
    assert light_cfg.profile == "light"
    assert light_cfg.orchestration_mode == "auto"
    assert light_cfg.git.delivery_mode == "direct-merge"
    assert light_cfg.bar.require_tests_doc_parity is False
    assert light_cfg.bar.no_test_figures_in_docs is False
    assert light_cfg.hygiene.max_followups_before_checkin == 0
    assert (light_repo / "docs/intent.md").is_file()
    assert (light_repo / "docs/how-it-works.md").is_file()
    assert not (light_repo / "docs/tests.md").exists()
    assert not (light_repo / "docs/findings.md").exists()
    assert not (light_repo / "docs/nits").exists()

    # 2. --profile strict (scaffolds docs/tests.md)
    strict_repo = tmp_path / "strict_repo"
    assert main(["init", str(strict_repo), "--profile", "strict", "--scaffold-docs"]) == 0
    strict_cfg = load_config(strict_repo)
    assert strict_cfg.profile == "strict"
    assert strict_cfg.orchestration_mode == "subagents"
    assert strict_cfg.git.delivery_mode == "pull-request"
    assert strict_cfg.bar.require_tests_doc_parity is True
    assert strict_cfg.bar.no_test_figures_in_docs is True
    assert strict_cfg.hygiene.max_followups_before_checkin == 2
    assert (strict_repo / "docs/tests.md").is_file()

    # 3. Explicit CLI flags override profile defaults
    custom_repo = tmp_path / "custom_repo"
    assert (
        main(
            [
                "init",
                str(custom_repo),
                "--profile",
                "strict",
                "--orchestration-mode",
                "single-agent",
                "--delivery-mode",
                "direct-merge",
                "--no-require-tests-doc-parity",
                "--scaffold-docs",
            ]
        )
        == 0
    )
    custom_cfg = load_config(custom_repo)
    assert custom_cfg.profile == "strict"
    assert custom_cfg.orchestration_mode == "single-agent"
    assert custom_cfg.git.delivery_mode == "direct-merge"
    assert custom_cfg.bar.require_tests_doc_parity is False
    assert not (custom_repo / "docs/tests.md").exists()

    # 4. Active .stewardkit.local.toml overrides leave `sync --check` clean (0 drift)
    local_file = custom_repo / LOCAL_CONFIG_FILENAME
    local_file.write_text(
        "[stewardkit]\n"
        'orchestration_mode = "auto"\n'
        "[stewardkit.docs]\n"
        'timezone = "America/Chicago"\n'
        "[stewardkit.hygiene]\n"
        "min_free_disk_gb = 0.0\n",
        encoding="utf-8",
    )
    assert main(["sync", str(custom_repo), "--check"]) == 0

    # Broken / locked key in .stewardkit.local.toml does NOT break `sync --check`
    local_file.write_text('[stewardkit]\nprofile = "light"\n', encoding="utf-8")
    assert main(["sync", str(custom_repo), "--check"]) == 0


def test_cli_init_fails_closed_when_config_exists_unless_force_and_supports_full_flag(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["init", str(tmp_path)]) == 0
    minimal_text = (tmp_path / CONFIG_FILENAME).read_text(encoding="utf-8")
    # Minimal init omits all 7 profile-governed keys matching "standard" defaults
    for key in (
        "orchestration_mode =",
        "delivery_mode =",
        "max_followups_before_checkin =",
        "allow_overnight_loops =",
        "real_cases_only =",
        "no_test_figures_in_docs =",
        "require_tests_doc_parity =",
    ):
        assert key not in minimal_text

    # Without --force, both real init and --dry-run fail closed without modifying .stewardkit.toml
    assert main(["init", str(tmp_path), "--profile", "strict"]) == 1
    err_msg = capsys.readouterr().err
    assert "--force" in err_msg
    assert "stewardkit sync" in err_msg
    assert (tmp_path / CONFIG_FILENAME).read_text(encoding="utf-8") == minimal_text

    assert main(["init", str(tmp_path), "--profile", "strict", "--dry-run"]) == 1

    # With --force --full, overwrites .stewardkit.toml and materializes all 7 profile-governed keys
    assert main(["init", str(tmp_path), "--profile", "strict", "--force", "--full"]) == 0
    full_text = (tmp_path / CONFIG_FILENAME).read_text(encoding="utf-8")
    for key in (
        'profile = "strict"',
        'orchestration_mode = "subagents"',
        'delivery_mode = "pull-request"',
        "max_followups_before_checkin = 2",
        "allow_overnight_loops = false",
        "real_cases_only = false",
        "no_test_figures_in_docs = true",
        "require_tests_doc_parity = true",
    ):
        assert key in full_text


def test_cli_config_prints_resolved_values_timezone_local_overrides_and_json_provenance(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    empty_home = tmp_path / "empty_home"
    empty_home.mkdir()

    # Nonexistent path fails closed cleanly
    missing_repo = tmp_path / "does_not_exist"
    assert main(["config", str(missing_repo), "--home", str(empty_home)]) == 1
    assert "FAIL" in capsys.readouterr().err

    # Existing empty directory without .stewardkit.toml enters automatic global mode
    global_dir = tmp_path / "empty_global"
    global_dir.mkdir()
    assert main(["config", str(global_dir), "--home", str(empty_home), "--json"]) == 0
    global_payload = json.loads(capsys.readouterr().out)
    assert global_payload["mode"] == "global"
    assert global_payload["profile"] == "standard"
    assert global_payload["user_config"] is None

    repo = tmp_path / "repo"
    assert main(["init", str(repo)]) == 0
    capsys.readouterr()

    # Editing ONLY `profile = "standard"` -> `"strict"` switches all 7 profile-governed keys
    cfg_path = repo / CONFIG_FILENAME
    cfg_path.write_text(
        cfg_path.read_text(encoding="utf-8").replace('profile = "standard"', 'profile = "strict"'),
        encoding="utf-8",
    )
    (repo / LOCAL_CONFIG_FILENAME).write_text(
        "[stewardkit.docs]\n"
        'timezone = "America/Chicago"\n'
        "[stewardkit.hygiene]\n"
        "min_free_disk_gb = 5.0\n",
        encoding="utf-8",
    )

    assert main(["config", str(repo), "--home", str(empty_home), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["mode"] == "project"
    assert payload["profile"] == "strict"
    assert payload["config"]["orchestration_mode"] == "subagents"
    assert payload["config"]["git"]["delivery_mode"] == "pull-request"
    assert payload["config"]["bar"]["require_tests_doc_parity"] is True
    assert payload["config"]["bar"]["no_test_figures_in_docs"] is True
    assert payload["config"]["bar"]["real_cases_only"] is False
    assert payload["config"]["hygiene"]["max_followups_before_checkin"] == 2
    assert payload["config"]["hygiene"]["allow_overnight_loops"] is False
    assert payload["resolved_timezone"] == "America/Chicago"
    assert payload["local_overrides"] == ["docs.timezone", "hygiene.min_free_disk_gb"]
    assert payload["sources"]["profile"] == "shared"
    assert payload["sources"]["orchestration_mode"] == "profile"
    assert payload["sources"]["git.delivery_mode"] == "profile"
    assert payload["sources"]["bar.require_tests_doc_parity"] == "profile"
    assert payload["sources"]["docs.timezone"] == "local"
    assert payload["sources"]["hygiene.min_free_disk_gb"] == "local"

    # Human-readable table output works and includes key, provenance, timezone, and local overrides
    assert main(["config", str(repo), "--home", str(empty_home)]) == 0
    table_out = capsys.readouterr().out
    assert "resolved_timezone" in table_out
    assert "America/Chicago" in table_out
    assert "local_overrides" in table_out
    assert "orchestration_mode" in table_out


def test_init_and_sync_block_symlink_escape_live_dangling_and_cyclic_targets(
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_text("DO NOT MODIFY\n", encoding="utf-8")

    # 1. sync_repo blocks live, dangling, cyclic, and intermediate-dir symlinks
    repo = tmp_path / "sync_repo"
    assert main(["init", str(repo)]) == 0

    agents = repo / "AGENTS.md"
    agents.unlink()
    agents.symlink_to(secret)
    with pytest.raises(ConfigError, match="symlink"):
        sync_repo(repo)
    assert secret.read_text(encoding="utf-8") == "DO NOT MODIFY\n"

    # Dangling symlink on target
    agents.unlink()
    dangling_target = outside / "created_via_dangling.md"
    agents.symlink_to(dangling_target)
    with pytest.raises(ConfigError, match="symlink"):
        sync_repo(repo)
    assert not dangling_target.exists()

    # Cyclic symlink on target
    agents.unlink()
    cyc = repo / "AGENTS_CYC.md"
    agents.symlink_to(cyc)
    cyc.symlink_to(agents)
    with pytest.raises(ConfigError, match="symlink"):
        sync_repo(repo)
    agents.unlink()
    cyc.unlink()

    # Intermediate parent dir symlink (.github -> outside)
    gh_dir = repo / ".github"
    for child in sorted(gh_dir.rglob("*"), reverse=True):
        if child.is_file() or child.is_symlink():
            child.unlink()
        elif child.is_dir():
            child.rmdir()
    gh_dir.rmdir()
    gh_dir.symlink_to(outside)
    with pytest.raises(ConfigError, match="symlink"):
        sync_repo(repo)
    assert not (outside / "copilot-instructions.md").exists()

    # 2. init_repo blocks symlinked .stewardkit.toml (even with force=True) and dangling scaffold docs
    init_target = tmp_path / "init_symlink_cfg"
    init_target.mkdir()
    (init_target / CONFIG_FILENAME).symlink_to(outside / "stolen.toml")
    with pytest.raises(ConfigError, match="symlink"):
        init_repo(init_target, force=True)
    assert not (outside / "stolen.toml").exists()

    init_dangling_doc = tmp_path / "init_dangling_doc"
    (init_dangling_doc / "docs").mkdir(parents=True)
    dangling_intent = outside / "pwned_intent.md"
    (init_dangling_doc / "docs" / "intent.md").symlink_to(dangling_intent)
    with pytest.raises(ConfigError, match="symlink"):
        init_repo(init_dangling_doc, scaffold_docs=True)
    assert not dangling_intent.exists()
    assert not (init_dangling_doc / CONFIG_FILENAME).exists()

    # Intermediate symlinked docs/ dir on init_repo
    init_docs_dir_link = tmp_path / "init_docs_dir_link"
    init_docs_dir_link.mkdir()
    (init_docs_dir_link / "docs").symlink_to(outside)
    with pytest.raises(ConfigError, match="symlink"):
        init_repo(init_docs_dir_link, scaffold_docs=True)
    assert not (outside / "intent.md").exists()


def test_sync_injects_copilot_frontmatter_when_missing_or_empty_preserving_crlf(
    tmp_path: Path,
) -> None:
    # 1. Missing frontmatter with CRLF content injects valid CRLF frontmatter idempotently
    repo_no_fm = tmp_path / "no_fm"
    copilot_file = repo_no_fm / ".github" / "instructions" / "stewardkit.instructions.md"
    copilot_file.parent.mkdir(parents=True)
    copilot_file.write_bytes(b"# Existing Custom Notes\r\nKeep CRLF.\r\n")

    assert main(["init", str(repo_no_fm), "--harnesses", "copilot", "--copilot-apply-to", "src/**"]) == 0
    raw = copilot_file.read_bytes()
    assert raw.startswith(b'---\r\napplyTo: "src/**"\r\n')
    assert b"# Existing Custom Notes\r\nKeep CRLF.\r\n" in raw
    assert b"\n" not in raw.replace(b"\r\n", b"")
    assert main(["sync", str(repo_no_fm), "--check"]) == 0
    assert main(["sync", str(repo_no_fm)]) == 0
    assert copilot_file.read_bytes() == raw

    # 2. Empty `---\n---` frontmatter (LF and CRLF) gets `applyTo:` injected cleanly
    repo_empty_fm = tmp_path / "empty_fm"
    copilot_empty = repo_empty_fm / ".github" / "instructions" / "stewardkit.instructions.md"
    copilot_empty.parent.mkdir(parents=True)
    copilot_empty.write_bytes(b"---\r\n---\r\n\r\n# Empty FM Notes\r\n")

    assert main(["init", str(repo_empty_fm), "--harnesses", "copilot", "--copilot-apply-to", "app/**"]) == 0
    raw_empty = copilot_empty.read_bytes()
    assert raw_empty.startswith(b'---\r\napplyTo: "app/**"\r\n---\r\n\r\n# Empty FM Notes\r\n')
    assert b"\n" not in raw_empty.replace(b"\r\n", b"")
    assert main(["sync", str(repo_empty_fm), "--check"]) == 0


def test_sync_and_check_tests_succeed_when_local_config_is_broken(tmp_path: Path) -> None:
    assert main(["init", str(tmp_path), "--require-tests-doc-parity", "--scaffold-docs"]) == 0
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (tmp_path / "docs" / "tests.md").write_text(
        "# Tests\n\n## Core\n\n### tests/test_ok.py\n\n- test_ok: Always passes.\n",
        encoding="utf-8",
    )

    # Corrupt .stewardkit.local.toml with invalid TOML and locked keys
    local_cfg = tmp_path / LOCAL_CONFIG_FILENAME
    for bad_local in ("not = [valid toml", '[stewardkit]\nprofile = "light"\n'):
        local_cfg.write_text(bad_local, encoding="utf-8")
        assert sync_repo(tmp_path, check=True).ok
        assert main(["sync", str(tmp_path), "--check"]) == 0
        assert main(["check-tests", str(tmp_path)]) == 0


def test_sync_raises_config_error_on_non_utf8_target_and_light_profile_scaffolds_minimal_docs(
    tmp_path: Path,
) -> None:
    # 1. Non-UTF-8 managed target raises clean ConfigError naming the file (no raw traceback)
    repo_bin = tmp_path / "non_utf8"
    assert main(["init", str(repo_bin), "--harnesses", "claude"]) == 0
    claude_md = repo_bin / "CLAUDE.md"
    claude_md.write_bytes(b"\xff\xfe# Invalid UTF-8\n")
    with pytest.raises(ConfigError, match="CLAUDE.md"):
        sync_repo(repo_bin)
    assert main(["sync", str(repo_bin)]) == 1

    # 2. Light profile --scaffold-docs creates only docs/intent.md and docs/how-it-works.md
    light_repo = tmp_path / "light_minimal"
    report = init_repo(light_repo, profile="light", scaffold_docs=True)
    assert report.ok
    assert report.scaffolded == ["docs/intent.md", "docs/how-it-works.md"]
    assert (light_repo / "docs/intent.md").is_file()
    assert (light_repo / "docs/how-it-works.md").is_file()
    assert not (light_repo / "docs/findings.md").exists()
    assert not (light_repo / "docs/nits").exists()
    assert not (light_repo / "docs/tests.md").exists()


def test_uninstall_repo_removes_managed_blocks_cleans_copilot_frontmatter_and_blocks_symlinks(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    agents = repo / "AGENTS.md"
    agents.write_bytes(b"# Custom Repo Rules\r\nRule 1.\r\n")
    if os.name != "nt":
        os.chmod(agents, 0o640)

    assert main(["init", str(repo)]) == 0
    # Append custom footer to AGENTS.md and verify CRLF + user footer survive uninstall
    agents.write_bytes(agents.read_bytes() + b"\r\n## Footer\r\nKeep footer.\r\n")
    # Remove managed block from .github/copilot-instructions.md so it becomes unmanaged (should skip)
    copilot_main = repo / ".github" / "copilot-instructions.md"
    copilot_main.write_text("# Unmanaged Copilot Guide\n", encoding="utf-8", newline="\n")

    copilot_scoped = repo / ".github" / "instructions" / "stewardkit.instructions.md"
    claude_md = repo / "CLAUDE.md"
    assert copilot_scoped.is_file() and claude_md.is_file()

    # 1. Dry-run plans all actions without mutating disk
    dry = uninstall_repo(repo, remove_config=True, dry_run=True)
    dry_map = {a.rel_path: a.action for a in dry}
    assert dry_map["AGENTS.md"] == "updated"
    assert dry_map["CLAUDE.md"] == "removed"
    assert dry_map[".github/copilot-instructions.md"] == "skip"
    assert dry_map[".github/instructions/stewardkit.instructions.md"] == "removed"
    assert dry_map[CONFIG_FILENAME] == "removed"
    assert claude_md.is_file() and copilot_scoped.is_file() and (repo / CONFIG_FILENAME).is_file()

    # 2. Real uninstall deletes kit-only files (including frontmatter-only Copilot instructions),
    #    updates AGENTS.md preserving CRLF/mode/content, skips unmanaged file, keeps config when remove_config=False
    actions = uninstall_repo(repo, remove_config=False)
    act_map = {a.rel_path: a for a in actions}
    assert act_map["AGENTS.md"].action == "updated"
    assert act_map["CLAUDE.md"].action == "removed"
    assert act_map[".github/copilot-instructions.md"].action == "skip"
    assert act_map[".github/copilot-instructions.md"].byte_size == len(
        b"# Unmanaged Copilot Guide\n"
    )
    assert act_map[".github/instructions/stewardkit.instructions.md"].action == "removed"
    assert CONFIG_FILENAME not in act_map

    assert not claude_md.exists()
    assert not copilot_scoped.exists()
    assert (repo / CONFIG_FILENAME).is_file()
    assert copilot_main.read_text(encoding="utf-8") == "# Unmanaged Copilot Guide\n"
    assert agents.read_bytes() == b"# Custom Repo Rules\r\nRule 1.\r\n\r\n## Footer\r\nKeep footer.\r\n"
    if os.name != "nt":
        assert stat.S_IMODE(agents.lstat().st_mode) == 0o640

    # 3. Copilot instruction file WITH user body outside frontmatter is updated (NOT deleted)
    copilot_scoped.write_text(
        '---\napplyTo: "**"\n---\n\n# Team Copilot Rules\nKeep this.\n',
        encoding="utf-8",
    )
    assert sync_repo(repo).ok
    actions_keep = uninstall_repo(repo, remove_config=True)
    keep_map = {a.rel_path: a.action for a in actions_keep}
    assert keep_map[".github/instructions/stewardkit.instructions.md"] == "updated"
    assert keep_map[CONFIG_FILENAME] == "removed"
    assert not (repo / CONFIG_FILENAME).exists()
    assert (
        copilot_scoped.read_text(encoding="utf-8")
        == '---\napplyTo: "**"\n---\n\n# Team Copilot Rules\nKeep this.\n'
    )

    # 4. Works cleanly without .stewardkit.toml (default config) and skips missing/unmanaged files
    again = uninstall_repo(repo, remove_config=True)
    assert all(a.action == "skip" for a in again)

    # 5. Symlinked target, non-UTF-8 target, and corrupted markers fail cleanly without mutating disk
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.md"
    secret.write_text(f"{START_MARKER}\nsecret\n<!-- stewardkit:end -->\n", encoding="utf-8")
    sym_repo = tmp_path / "sym_repo"
    assert main(["init", str(sym_repo)]) == 0
    (sym_repo / "CLAUDE.md").unlink()
    (sym_repo / "CLAUDE.md").symlink_to(secret)
    with pytest.raises(ConfigError, match="symlink"):
        uninstall_repo(sym_repo, remove_config=True)
    assert "secret" in secret.read_text(encoding="utf-8")
    assert (sym_repo / "AGENTS.md").is_file()
    assert (sym_repo / CONFIG_FILENAME).is_file()

    (sym_repo / "CLAUDE.md").unlink()
    (sym_repo / "CLAUDE.md").write_bytes(b"\xff\xfeinvalid")
    with pytest.raises(ConfigError, match="CLAUDE.md"):
        uninstall_repo(sym_repo)

    (sym_repo / "CLAUDE.md").write_text(f"{START_MARKER}\nunclosed\n", encoding="utf-8")
    with pytest.raises(MarkerError):
        uninstall_repo(sym_repo)


def test_cli_init_update_gitignore_is_idempotent_preserves_crlf_mode_and_blocks_symlinks(
    tmp_path: Path,
) -> None:
    # 1. Dry-run creates nothing; real init creates .gitignore with .stewardkit.local.toml
    repo_new = tmp_path / "repo_new"
    assert main(["init", str(repo_new), "--update-gitignore", "--dry-run"]) == 0
    assert not (repo_new / ".gitignore").exists()

    assert main(["init", str(repo_new), "--update-gitignore"]) == 0
    assert (repo_new / ".gitignore").read_text(encoding="utf-8") == f"{LOCAL_CONFIG_FILENAME}\n"

    # 2. Commented mention is NOT treated as active; preserves CRLF + POSIX mode; idempotent on re-run
    repo_crlf = tmp_path / "repo_crlf"
    repo_crlf.mkdir()
    gi = repo_crlf / ".gitignore"
    gi.write_bytes(b"# .stewardkit.local.toml\r\n*.pyc\r\n")
    if os.name != "nt":
        os.chmod(gi, 0o640)

    assert main(["init", str(repo_crlf), "--update-gitignore"]) == 0
    expected = f"# .stewardkit.local.toml\r\n*.pyc\r\n{LOCAL_CONFIG_FILENAME}\r\n".encode("utf-8")
    assert gi.read_bytes() == expected
    if os.name != "nt":
        assert stat.S_IMODE(gi.lstat().st_mode) == 0o640

    # Second run with --force --update-gitignore does not duplicate the entry
    assert main(["init", str(repo_crlf), "--force", "--update-gitignore"]) == 0
    assert gi.read_bytes() == expected

    # Missing trailing newline inserts separator cleanly before appending
    repo_no_nl = tmp_path / "repo_no_nl"
    repo_no_nl.mkdir()
    gi_no_nl = repo_no_nl / ".gitignore"
    gi_no_nl.write_bytes(b"*.log")
    assert main(["init", str(repo_no_nl), "--update-gitignore"]) == 0
    assert gi_no_nl.read_bytes() == f"*.log\n{LOCAL_CONFIG_FILENAME}\n".encode("utf-8")

    # 3. Symlinked .gitignore fails closed before writing .stewardkit.toml or external file
    outside = tmp_path / "outside"
    outside.mkdir()
    ext_gi = outside / "shared.gitignore"
    ext_gi.write_text("node_modules/\n", encoding="utf-8")
    repo_sym = tmp_path / "repo_sym"
    repo_sym.mkdir()
    (repo_sym / ".gitignore").symlink_to(ext_gi)

    with pytest.raises(ConfigError, match="symlink"):
        init_repo(repo_sym, update_gitignore=True)
    assert ext_gi.read_text(encoding="utf-8") == "node_modules/\n"
    assert not (repo_sym / CONFIG_FILENAME).exists()


def test_cli_json_output_for_sync_uninstall_repo_doctor_check_tests_and_errors(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "repo"
    empty_home = tmp_path / "home"
    empty_home.mkdir()
    assert main(["init", str(repo), "--require-tests-doc-parity", "--scaffold-docs"]) == 0
    (repo / "tests").mkdir()
    (repo / "tests" / "test_a.py").write_text("def test_alpha():\n    assert True\n", encoding="utf-8")
    (repo / "docs" / "tests.md").write_text(
        "# Tests\n\n### tests/test_a.py\n\n- test_alpha: Passes.\n",
        encoding="utf-8",
    )
    capsys.readouterr()

    # 1. sync --check --json (clean + drifted)
    assert main(["sync", str(repo), "--check", "--json"]) == 0
    sync_ok = json.loads(capsys.readouterr().out)
    assert sync_ok["ok"] is True
    assert sync_ok["check"] is True
    assert sync_ok["dry_run"] is False
    assert sync_ok["repo"] == str(repo.resolve())
    assert all(set(a) == {"path", "action", "byte_size"} for a in sync_ok["actions"])

    (repo / "CLAUDE.md").write_text("drifted\n", encoding="utf-8")
    assert main(["sync", str(repo), "--check", "--json"]) == 1
    sync_drift = json.loads(capsys.readouterr().out)
    assert sync_drift["ok"] is False
    assert any(a["path"] == "CLAUDE.md" and a["action"] == "drift" for a in sync_drift["actions"])
    assert main(["sync", str(repo), "--json"]) == 0
    capsys.readouterr()

    # 2. check-tests --json (passing + failing with structured fields)
    assert main(["check-tests", str(repo), "--json"]) == 0
    ct_ok = json.loads(capsys.readouterr().out)
    assert ct_ok["ok"] is True
    assert ct_ok["tests_doc"] == "docs/tests.md"
    assert ct_ok["discovered"] == 1
    assert ct_ok["documented"] == 1
    assert ct_ok["missing"] == []
    assert ct_ok["extra"] == []
    assert ct_ok["wrong_section"] == []
    assert ct_ok["duplicates"] == []
    assert ct_ok["doc_readers"] == []
    assert ct_ok["parse_errors"] == []
    assert ct_ok["unsupported_test_files"] == []

    (repo / "tests" / "test_a.py").write_text(
        "from pathlib import Path\n"
        "def test_alpha():\n    assert Path('README.md').read_text()\n"
        "def test_missing_one():\n    assert True\n",
        encoding="utf-8",
    )
    assert main(["check-tests", str(repo), "--json"]) == 1
    ct_fail = json.loads(capsys.readouterr().out)
    assert ct_fail["ok"] is False
    assert ct_fail["missing"] == ["tests/test_a.py::test_missing_one"]
    assert len(ct_fail["doc_readers"]) == 1
    assert ct_fail["doc_readers"][0]["doc_ref"] == "README.md"

    # Restore clean test for doctor --json
    (repo / "tests" / "test_a.py").write_text("def test_alpha():\n    assert True\n", encoding="utf-8")

    # 3. doctor --json
    assert (
        main(["doctor", str(repo), "--home", str(empty_home), "--min-free-disk-gb", "0", "--json"])
        == 0
    )
    doc_ok = json.loads(capsys.readouterr().out)
    assert doc_ok["ok"] is True
    assert doc_ok["repo"] == str(repo.resolve())
    assert all(set(c) == {"name", "status", "detail"} for c in doc_ok["checks"])

    # 4. uninstall-repo --json (dry-run + MarkerError JSON error + real)
    assert main(["uninstall-repo", str(repo), "--dry-run", "--remove-config", "--json"]) == 0
    uninst_dry = json.loads(capsys.readouterr().out)
    assert uninst_dry["ok"] is True
    assert uninst_dry["dry_run"] is True
    assert uninst_dry["remove_config"] is True
    assert any(a["path"] == CONFIG_FILENAME and a["action"] == "removed" for a in uninst_dry["actions"])

    # MarkerError under --json prints valid JSON {"ok": false, "error": ...} and exits 1
    (repo / "CLAUDE.md").write_text(f"{START_MARKER}\nbroken\n", encoding="utf-8")
    assert main(["uninstall-repo", str(repo), "--json"]) == 1
    marker_err = json.loads(capsys.readouterr().out)
    assert marker_err["ok"] is False
    assert "unclosed start marker" in marker_err["error"]

    # ConfigError under --json across config, sync, check-tests, uninstall-repo
    (repo / CONFIG_FILENAME).write_text("not = [valid toml", encoding="utf-8")
    for argv in (
        ["config", str(repo), "--json"],
        ["sync", str(repo), "--json"],
        ["check-tests", str(repo), "--json"],
        ["uninstall-repo", str(repo), "--json"],
    ):
        assert main(argv) == 1
        err_payload = json.loads(capsys.readouterr().out)
        assert err_payload["ok"] is False
        assert "invalid TOML" in err_payload["error"]


def test_cli_upward_discovery_runs_from_nested_subdirs_and_stops_at_git_root(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    assert main(["init", str(repo), "--require-tests-doc-parity", "--scaffold-docs"]) == 0
    (repo / "tests").mkdir()
    (repo / "tests" / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (repo / "docs" / "tests.md").write_text(
        "# Tests\n\n### tests/test_ok.py\n\n- test_ok: Passes.\n",
        encoding="utf-8",
    )
    nested = repo / "src" / "pkg" / "deep"
    nested.mkdir(parents=True)
    empty_home = tmp_path / "home"
    empty_home.mkdir()
    capsys.readouterr()

    # Running sync, config, check-tests, doctor, uninstall-repo from nested subdir resolves repo root
    monkeypatch.chdir(nested)
    assert main(["sync", "--check", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["repo"] == str(repo.resolve())

    assert main(["config", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["profile"] == "standard"

    assert main(["check-tests", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["repo"] == str(repo.resolve())

    assert main(["doctor", "--home", str(empty_home), "--min-free-disk-gb", "0", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["repo"] == str(repo.resolve())

    assert main(["uninstall-repo", "--dry-run", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["repo"] == str(repo.resolve())

    # init targets the exact requested subdir (does NOT walk up to parent .stewardkit.toml)
    sub_init = repo / "subpkg"
    sub_init.mkdir()
    assert main(["init", str(sub_init)]) == 0
    assert (sub_init / CONFIG_FILENAME).is_file()

    # Nested git repo without .stewardkit.toml MUST stop at inner .git and NEVER escape to parent
    inner_git = repo / "vendor" / "child_git"
    (inner_git / ".git").mkdir(parents=True)
    inner_src = inner_git / "src"
    inner_src.mkdir()
    capsys.readouterr()
    assert main(["config", str(inner_src), "--home", str(empty_home), "--json"]) == 0
    inner_cfg = json.loads(capsys.readouterr().out)
    assert inner_cfg["mode"] == "global"
    assert inner_cfg["config"]["bar"]["require_tests_doc_parity"] is False
    assert inner_cfg["sources"]["bar.require_tests_doc_parity"] == "profile"

    assert main(["sync", str(inner_src), "--check", "--json"]) == 1
    err = json.loads(capsys.readouterr().out)
    assert err["ok"] is False
    assert "config file not found" in err["error"]


def test_init_repo_scaffolds_directory_docs_and_supports_findings_empty_opt_out(
    tmp_path: Path,
) -> None:
    # 1. docs_findings="" omits findings from bar.exempt_review_files and skips scaffolding it
    pr_only = tmp_path / "pr_only"
    rep_pr = init_repo(pr_only, scaffold_docs=True, docs_findings="")
    assert rep_pr.ok
    pr_cfg = load_config(pr_only)
    assert pr_cfg.docs.findings == ""
    assert pr_cfg.bar.exempt_review_files == ["docs/nits"]
    assert not (pr_only / "docs" / "findings.md").exists()
    assert (pr_only / "docs" / "intent.md").is_file()
    assert (pr_only / "docs" / "nits" / "README.md").is_file()

    # 2. Directory-configured doc paths (no .md suffix) scaffold <dir>/README.md safely
    dir_repo = tmp_path / "dir_docs"
    rep_dir = init_repo(
        dir_repo,
        require_tests_doc_parity=True,
        scaffold_docs=True,
        docs_intent="docs/decisions",
        docs_how_it_works="docs/architecture",
        docs_tests="docs/tests",
        docs_findings="docs/findings",
    )
    assert rep_dir.ok
    for rel in (
        "docs/decisions/README.md",
        "docs/architecture/README.md",
        "docs/tests/README.md",
        "docs/findings/README.md",
    ):
        assert (dir_repo / rel).is_file()
        assert rel in rep_dir.scaffolded

    # 3. Existing directory at a .md-named doc path scaffolds <dir>/README.md without crashing
    md_dir_repo = tmp_path / "md_dir"
    (md_dir_repo / "docs" / "intent.md").mkdir(parents=True)
    rep_md_dir = init_repo(md_dir_repo, scaffold_docs=True)
    assert rep_md_dir.ok
    assert (md_dir_repo / "docs" / "intent.md" / "README.md").is_file()


def test_cli_json_commands_fail_closed_on_nonexistent_and_cyclic_symlink_paths(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "repo"
    assert main(["init", str(repo)]) == 0
    managed_paths = [
        repo / CONFIG_FILENAME,
        repo / "AGENTS.md",
        repo / "CLAUDE.md",
        repo / ".github" / "copilot-instructions.md",
        repo / ".github" / "instructions" / "stewardkit.instructions.md",
    ]
    before_bytes = {p: p.read_bytes() for p in managed_paths}
    capsys.readouterr()

    # 1. Nonexistent typo path and dangling non-config symlink under repo fail closed on uninstall-repo
    #    and leave parent repo config and managed files completely intact
    typo_dir = repo / "typo_nonexistent_dir"
    assert main(["uninstall-repo", str(typo_dir), "--remove-config", "--json"]) == 1
    typo_payload = json.loads(capsys.readouterr().out)
    assert typo_payload["ok"] is False
    assert "does not exist" in typo_payload["error"]
    for p, expected in before_bytes.items():
        assert p.is_file()
        assert p.read_bytes() == expected

    broken_link = repo / "broken_symlink"
    broken_link.symlink_to(tmp_path / "missing_target")
    assert main(["uninstall-repo", str(broken_link), "--remove-config", "--json"]) == 1
    broken_payload = json.loads(capsys.readouterr().out)
    assert broken_payload["ok"] is False
    assert "does not exist" in broken_payload["error"]
    for p, expected in before_bytes.items():
        assert p.is_file()
        assert p.read_bytes() == expected

    # Direct Python API also fails closed for nonexistent paths and regular files
    with pytest.raises(ConfigError, match="does not exist"):
        uninstall_repo(typo_dir, remove_config=True)
    with pytest.raises(ConfigError, match="does not exist"):
        uninstall_repo(repo / "CLAUDE.md", remove_config=True)

    # 2. Cyclic symlink paths return exit 1 and single valid JSON {"ok": false, "error": ...}
    #    across all five --json commands (sync, uninstall-repo, check-tests, config, doctor)
    loop_a = tmp_path / "loop_a"
    loop_b = tmp_path / "loop_b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)
    cyclic_sub = loop_a / "sub"

    json_invocations = [
        ["sync", str(cyclic_sub), "--json"],
        ["uninstall-repo", str(cyclic_sub), "--json"],
        ["check-tests", str(cyclic_sub), "--json"],
        ["config", str(cyclic_sub), "--json"],
        ["doctor", str(cyclic_sub), "--json"],
        ["sync", str(loop_a), "--json"],
        ["uninstall-repo", str(loop_a), "--json"],
        ["check-tests", str(loop_a), "--json"],
        ["config", str(loop_a), "--json"],
        ["doctor", str(loop_a), "--json"],
        ["doctor", str(repo), "--home", str(cyclic_sub), "--json"],
        ["doctor", str(repo), "--kit-root", str(cyclic_sub), "--json"],
    ]
    for argv in json_invocations:
        capsys.readouterr()
        assert main(argv) == 1, f"expected exit 1 for {argv}"
        captured = capsys.readouterr()
        payload = json.loads(captured.out)
        assert payload["ok"] is False
        assert isinstance(payload["error"], str) and payload["error"]

    # Non-JSON init also catches cyclic symlink cleanly without an uncaught traceback
    assert main(["init", str(cyclic_sub)]) == 1


def test_cli_user_config_init_path_show_force_symlink_refusal_and_json(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "home"
    excl_a = tmp_path / "scratch_a"
    excl_b = tmp_path / "scratch_b"
    expected_path = user_config_path(home=home)

    # 1. path & show when absent
    assert main(["user-config", "path", "--home", str(home)]) == 0
    assert capsys.readouterr().out.strip() == str(expected_path)

    assert main(["user-config", "path", "--home", str(home), "--json"]) == 0
    path_json = json.loads(capsys.readouterr().out)
    assert path_json == {"ok": True, "path": str(expected_path), "exists": False}

    assert main(["user-config", "show", "--home", str(home), "--json"]) == 0
    show_empty = json.loads(capsys.readouterr().out)
    assert show_empty == {
        "ok": True,
        "path": str(expected_path),
        "exists": False,
        "config": None,
        "warnings": [],
    }
    assert main(["user-config", "show", "--home", str(home)]) == 0
    assert "no user config" in capsys.readouterr().out

    # 2. init creates config.toml with all options and repeatable --exclude-path
    assert (
        main(
            [
                "user-config",
                "init",
                "--home",
                str(home),
                "--profile",
                "strict",
                "--orchestration-mode",
                "single-agent",
                "--delivery-mode",
                "direct-merge",
                "--timezone",
                "America/Chicago",
                "--clock-format",
                "24h",
                "--min-free-disk-gb",
                "15",
                "--state-mode",
                "external",
                "--exclude-path",
                str(excl_a),
                "--exclude-path",
                str(excl_b),
                "--json",
            ]
        )
        == 0
    )
    init_json = json.loads(capsys.readouterr().out)
    assert init_json == {"ok": True, "path": str(expected_path), "action": "created"}
    assert expected_path.is_file()

    # 3. Fail closed without --force; overwrite cleanly with --force
    assert main(["user-config", "init", "--home", str(home), "--json"]) == 1
    dup_err = json.loads(capsys.readouterr().out)
    assert dup_err["ok"] is False
    assert "already exists" in dup_err["error"]

    assert (
        main(
            [
                "user-config",
                "init",
                "--home",
                str(home),
                "--profile",
                "light",
                "--state-mode",
                "external",
                "--exclude-path",
                str(excl_a),
                "--force",
                "--json",
            ]
        )
        == 0
    )
    overwrite_json = json.loads(capsys.readouterr().out)
    assert overwrite_json["action"] == "overwritten"

    # 4. path & show after init
    assert main(["user-config", "path", "--home", str(home), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["exists"] is True

    assert main(["user-config", "show", "--home", str(home), "--json"]) == 0
    show_json = json.loads(capsys.readouterr().out)
    assert show_json["ok"] is True
    assert show_json["exists"] is True
    assert show_json["config"]["profile"] == "light"
    assert show_json["config"]["projectless"]["state_mode"] == "external"
    assert show_json["config"]["projectless"]["exclude_paths"] == [str(excl_a)]

    assert main(["user-config", "show", "--home", str(home)]) == 0
    show_table = capsys.readouterr().out
    assert "profile" in show_table
    assert "light" in show_table

    # 5. Symlinked target is refused even with --force; invalid TOML fails show cleanly
    outside_target = tmp_path / "dotfiles.toml"
    outside_target.write_text("# keep me\n", encoding="utf-8")
    expected_path.unlink()
    expected_path.symlink_to(outside_target)
    assert main(["user-config", "init", "--home", str(home), "--force", "--json"]) == 1
    sym_err = json.loads(capsys.readouterr().out)
    assert sym_err["ok"] is False
    assert "symlink" in sym_err["error"]
    assert outside_target.read_text(encoding="utf-8") == "# keep me\n"

    expected_path.unlink()
    expected_path.write_text("bad = [toml", encoding="utf-8")
    assert main(["user-config", "show", "--home", str(home), "--json"]) == 1
    bad_show = json.loads(capsys.readouterr().out)
    assert bad_show["ok"] is False
    assert "invalid TOML" in bad_show["error"]


def test_cli_config_modes_project_global_external_state_excluded_and_errors(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "home"
    uc_file = user_config_path(home=home)
    excluded_dir = tmp_path / "scratch_excluded"
    excluded_dir.mkdir()

    # 1. Global mode with chat state_mode (external_state_dir is null)
    global_dir = tmp_path / "uninit_dir"
    global_dir.mkdir()
    write_user_config(
        uc_file,
        profile="standard",
        timezone="America/Chicago",
        state_mode="chat",
        exclude_paths=[str(excluded_dir)],
    )
    assert main(["config", str(global_dir), "--home", str(home), "--json"]) == 0
    chat_payload = json.loads(capsys.readouterr().out)
    assert chat_payload["mode"] == "global"
    assert chat_payload["git_repo"] is False
    assert chat_payload["inferred_default_branch"] == "main"
    assert chat_payload["user_config"] == str(uc_file)
    assert chat_payload["projectless"] == {
        "state_mode": "chat",
        "exclude_paths": [str(excluded_dir)],
        "external_state_dir": None,
    }
    assert chat_payload["resolved_timezone"] == "America/Chicago"
    assert "docs.timezone" in chat_payload["user_overrides"]
    assert chat_payload["sources"]["docs.timezone"] == "user"

    # 2. Global mode with external state_mode exposes deterministic external_state_dir without creating it
    write_user_config(
        uc_file,
        profile="light",
        state_mode="external",
        exclude_paths=[str(excluded_dir)],
        force=True,
    )
    assert main(["config", str(global_dir), "--home", str(home), "--json"]) == 0
    ext_payload = json.loads(capsys.readouterr().out)
    expected_ext = external_state_dir(global_dir, home=home)
    assert ext_payload["mode"] == "global"
    assert ext_payload["projectless"]["state_mode"] == "external"
    assert ext_payload["projectless"]["external_state_dir"] == str(expected_ext)
    assert not expected_ext.exists()

    # Human table output includes mode, user_config, user_overrides, and external_state_dir
    assert main(["config", str(global_dir), "--home", str(home)]) == 0
    table = capsys.readouterr().out
    assert "mode" in table
    assert "global" in table
    assert "projectless.external_state_dir" in table
    assert "user_overrides" in table

    # 3. Excluded mode: external_state_dir is null (not emitted in human output), provenance is "user"
    assert main(["config", str(excluded_dir), "--home", str(home), "--json"]) == 0
    excl_payload = json.loads(capsys.readouterr().out)
    assert excl_payload["mode"] == "excluded"
    assert excl_payload["projectless"]["state_mode"] == "external"
    assert excl_payload["projectless"]["external_state_dir"] is None
    assert excl_payload["sources"]["projectless.state_mode"] == "user"
    assert excl_payload["sources"]["projectless.exclude_paths"] == "user"

    assert main(["config", str(excluded_dir), "--home", str(home)]) == 0
    excl_table = capsys.readouterr().out
    assert "projectless.external_state_dir" not in excl_table

    # 3b. Project mode with user state_mode="external": external_state_dir is null, provenance is "user"
    proj_repo = tmp_path / "proj_repo"
    assert main(["init", str(proj_repo), "--require-tests-doc-parity", "--scaffold-docs"]) == 0
    (proj_repo / "tests").mkdir()
    (proj_repo / "tests" / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    (proj_repo / "docs" / "tests.md").write_text(
        "# Tests\n\n### tests/test_ok.py\n\n- test_ok: Passes.\n", encoding="utf-8"
    )
    capsys.readouterr()

    assert main(["config", str(proj_repo), "--home", str(home), "--json"]) == 0
    proj_payload = json.loads(capsys.readouterr().out)
    assert proj_payload["mode"] == "project"
    assert proj_payload["projectless"]["state_mode"] == "external"
    assert proj_payload["projectless"]["external_state_dir"] is None
    assert proj_payload["sources"]["projectless.state_mode"] == "user"
    assert proj_payload["sources"]["projectless.exclude_paths"] == "user"

    assert main(["config", str(proj_repo), "--home", str(home)]) == 0
    proj_table = capsys.readouterr().out
    assert "projectless.external_state_dir" not in proj_table
    state_row = next(line for line in proj_table.splitlines() if "projectless.state_mode" in line)
    assert state_row.split()[-1] == "user"
    excl_row = next(line for line in proj_table.splitlines() if "projectless.exclude_paths" in line)
    assert excl_row.split()[-1] == "user"

    # Without a user config, projectless.* provenance falls back to "default"
    empty_home = tmp_path / "empty_home"
    empty_home.mkdir()
    assert main(["config", str(proj_repo), "--home", str(empty_home), "--json"]) == 0
    default_proj_payload = json.loads(capsys.readouterr().out)
    assert default_proj_payload["sources"]["projectless.state_mode"] == "default"
    assert default_proj_payload["sources"]["projectless.exclude_paths"] == "default"

    # 4. Nonexistent directory fails closed in JSON mode
    assert main(["config", str(tmp_path / "missing_dir"), "--home", str(home), "--json"]) == 1
    miss_payload = json.loads(capsys.readouterr().out)
    assert miss_payload["ok"] is False

    # 5. Broken user config NEVER breaks sync, uninstall-repo, or check-tests
    uc_file.write_text("not = [valid toml", encoding="utf-8")
    assert main(["config", str(proj_repo), "--home", str(home), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False
    # Isolation: sync, check-tests, and uninstall-repo stay completely clean
    assert main(["sync", str(proj_repo), "--check", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert main(["check-tests", str(proj_repo), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert main(["uninstall-repo", str(proj_repo), "--dry-run", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_cli_init_json_output_and_fail_closed_error_json(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "json_init_repo"
    rc = main(
        [
            "init",
            str(repo),
            "--profile",
            "strict",
            "--scaffold-docs",
            "--update-gitignore",
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["repo"] == str(repo.resolve())
    assert payload["profile"] == "strict"
    assert payload["config"] == str((repo / CONFIG_FILENAME).resolve())
    assert payload["dry_run"] is False
    assert payload["gitignore_status"] == "created"
    assert "docs/intent.md" in payload["scaffolded"]
    assert payload["actions"]
    for item in payload["actions"]:
        assert set(item) == {"path", "action", "byte_size"}
        assert isinstance(item["byte_size"], int) and item["byte_size"] > 0

    # Re-running init without --force returns exit 1 and valid JSON {"ok": false, "error": ...}
    rc_dup = main(["init", str(repo), "--json"])
    assert rc_dup == 1
    err_payload = json.loads(capsys.readouterr().out)
    assert err_payload["ok"] is False
    assert "--force" in err_payload["error"]


def test_sync_repo_and_init_repo_reject_directory_at_managed_target_path(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. sync_repo raises ConfigError when a managed target path is a directory (without touching peers)
    repo = tmp_path / "dir_target_sync"
    assert main(["init", str(repo)]) == 0
    capsys.readouterr()

    agents = repo / "AGENTS.md"
    agents.unlink()
    agents.mkdir()
    claude = repo / "CLAUDE.md"
    claude.write_text("# drifted\n", encoding="utf-8")

    with pytest.raises(ConfigError, match="managed target path is not a regular file: AGENTS.md"):
        sync_repo(repo)
    assert claude.read_text(encoding="utf-8") == "# drifted\n"

    assert main(["sync", str(repo), "--json"]) == 1
    sync_err = json.loads(capsys.readouterr().out)
    assert sync_err["ok"] is False
    assert "not a regular file" in sync_err["error"]

    # 2. init_repo fails closed before writing .stewardkit.toml when a managed target is a directory
    init_dir_repo = tmp_path / "dir_target_init"
    (init_dir_repo / "CLAUDE.md").mkdir(parents=True)
    with pytest.raises(ConfigError, match="managed target path is not a regular file: CLAUDE.md"):
        init_repo(init_dir_repo)
    assert not (init_dir_repo / CONFIG_FILENAME).exists()


def test_sync_copilot_frontmatter_handles_trailing_horizontal_whitespace_on_closing_fence(
    tmp_path: Path,
) -> None:
    # 1. Non-empty frontmatter with trailing spaces on closing `---`
    repo = tmp_path / "fm_ws"
    copilot_file = repo / ".github" / "instructions" / "stewardkit.instructions.md"
    copilot_file.parent.mkdir(parents=True)
    copilot_file.write_text(
        '---\napplyTo: "old/**"\ndescription: "Custom"\n---   \n\n# Body\n',
        encoding="utf-8",
    )

    assert main(["init", str(repo), "--harnesses", "copilot", "--copilot-apply-to", "src/**"]) == 0
    text = copilot_file.read_text(encoding="utf-8")
    assert text.startswith('---\napplyTo: "src/**"\ndescription: "Custom"\n---   \n\n# Body\n')
    assert text.count("---") == 2
    assert main(["sync", str(repo), "--check"]) == 0

    # 2. Empty frontmatter with trailing tab+space on closing `---`
    repo_empty = tmp_path / "fm_empty_ws"
    copilot_empty = repo_empty / ".github" / "instructions" / "stewardkit.instructions.md"
    copilot_empty.parent.mkdir(parents=True)
    copilot_empty.write_text("---\n---\t \n\n# Empty Body\n", encoding="utf-8")

    assert (
        main(["init", str(repo_empty), "--harnesses", "copilot", "--copilot-apply-to", "app/**"])
        == 0
    )
    text_empty = copilot_empty.read_text(encoding="utf-8")
    assert text_empty.startswith('---\napplyTo: "app/**"\n---\t \n\n# Empty Body\n')
    assert text_empty.count("---") == 2
    assert main(["sync", str(repo_empty), "--check"]) == 0


def test_cli_init_and_user_config_require_specialist_skills_flags(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. `stewardkit init --require-specialist-skills` overrides standard profile default (false -> true)
    repo_req = tmp_path / "repo_req"
    assert main(["init", str(repo_req), "--require-specialist-skills"]) == 0
    cfg_req = load_config(repo_req, include_user=False)
    assert cfg_req.profile == "standard"
    assert cfg_req.require_specialist_skills is True
    assert "require_specialist_skills = true" in (repo_req / CONFIG_FILENAME).read_text(
        encoding="utf-8"
    )

    # 2. `stewardkit init --profile strict --no-require-specialist-skills` overrides strict default (true -> false)
    repo_noreq = tmp_path / "repo_noreq"
    assert (
        main(["init", str(repo_noreq), "--profile", "strict", "--no-require-specialist-skills"])
        == 0
    )
    cfg_noreq = load_config(repo_noreq, include_user=False)
    assert cfg_noreq.profile == "strict"
    assert cfg_noreq.require_specialist_skills is False
    assert "require_specialist_skills = false" in (repo_noreq / CONFIG_FILENAME).read_text(
        encoding="utf-8"
    )

    # 3. `stewardkit user-config init --require-specialist-skills` persists setting and exposes it via show/config
    home = tmp_path / "home"
    assert (
        main(
            [
                "user-config",
                "init",
                "--home",
                str(home),
                "--profile",
                "standard",
                "--require-specialist-skills",
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main(["user-config", "show", "--home", str(home), "--json"]) == 0
    show_payload = json.loads(capsys.readouterr().out)
    assert show_payload["config"]["require_specialist_skills"] is True

    global_dir = tmp_path / "global_dir"
    global_dir.mkdir()
    assert main(["config", str(global_dir), "--home", str(home), "--json"]) == 0
    cfg_payload = json.loads(capsys.readouterr().out)
    assert cfg_payload["config"]["require_specialist_skills"] is True
    assert cfg_payload["sources"]["require_specialist_skills"] == "user"


def test_cli_config_warns_non_blocking_on_managed_instruction_drift(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "home"
    home.mkdir()

    # 1. Synced Project Mode repo emits zero drift and omits warnings row in table output
    repo = tmp_path / "synced_repo"
    init_repo(repo)
    assert main(["config", str(repo), "--home", str(home), "--json"]) == 0
    clean_payload = json.loads(capsys.readouterr().out)
    assert clean_payload["mode"] == "project"
    assert clean_payload["sync_drift"] == []
    assert clean_payload["warnings"] == []

    assert main(["config", str(repo), "--home", str(home)]) == 0
    clean_table = capsys.readouterr().out
    assert "warnings" not in clean_table

    # 2. Drifted AGENTS.md and deleted CLAUDE.md warn non-blocking (exit 0) in JSON and table
    (repo / "AGENTS.md").write_text("# stale\n", encoding="utf-8")
    (repo / "CLAUDE.md").unlink()

    assert main(["config", str(repo), "--home", str(home), "--json"]) == 0
    drift_payload = json.loads(capsys.readouterr().out)
    assert "AGENTS.md" in drift_payload["sync_drift"]
    assert "CLAUDE.md" in drift_payload["sync_drift"]
    assert any("stewardkit sync" in w for w in drift_payload["warnings"])
    assert any("AGENTS.md" in w and "CLAUDE.md" in w for w in drift_payload["warnings"])

    assert main(["config", str(repo), "--home", str(home)]) == 0
    drift_table = capsys.readouterr().out
    assert "warnings" in drift_table
    assert "stewardkit sync" in drift_table

    # 3. Malformed markers report sync error in warnings non-blocking (exit 0)
    sync_repo(repo)
    (repo / "AGENTS.md").write_text(f"{START_MARKER}\nmissing end marker\n", encoding="utf-8")
    assert main(["config", str(repo), "--home", str(home), "--json"]) == 0
    marker_payload = json.loads(capsys.readouterr().out)
    assert any("managed instruction sync error:" in w for w in marker_payload["warnings"])

    # 4. Symlinked managed target reports non-blocking sync warning (exit 0) without crashing
    outside = tmp_path / "outside.md"
    outside.write_text("# outside\n", encoding="utf-8")
    (repo / "AGENTS.md").unlink()
    (repo / "AGENTS.md").symlink_to(outside)
    assert main(["config", str(repo), "--home", str(home), "--json"]) == 0
    symlink_payload = json.loads(capsys.readouterr().out)
    assert symlink_payload["sync_drift"] == []
    assert any(
        "unable to check managed instruction sync" in w and "stewardkit sync --check" in w
        for w in symlink_payload["warnings"]
    )

    # 5. Global Mode and Excluded Mode never inspect or warn on repo shims
    excluded_dir = tmp_path / "excluded_dir"
    excluded_dir.mkdir()
    global_dir = tmp_path / "global_dir"
    global_dir.mkdir()
    (global_dir / "AGENTS.md").write_text("# unmanaged\n", encoding="utf-8")
    (excluded_dir / "AGENTS.md").write_text("# unmanaged\n", encoding="utf-8")

    uc_file = user_config_path(home=home)
    write_user_config(uc_file, exclude_paths=[str(excluded_dir)])

    assert main(["config", str(global_dir), "--home", str(home), "--json"]) == 0
    global_payload = json.loads(capsys.readouterr().out)
    assert global_payload["mode"] == "global"
    assert global_payload["sync_drift"] == []
    assert global_payload["warnings"] == []

    assert main(["config", str(excluded_dir), "--home", str(home), "--json"]) == 0
    excl_payload = json.loads(capsys.readouterr().out)
    assert excl_payload["mode"] == "excluded"
    assert excl_payload["sync_drift"] == []
    assert excl_payload["warnings"] == []

    # 6. Future schema_version (> 1) config_warnings merge cleanly with sync_warnings
    future_repo = tmp_path / "future_schema_repo"
    init_repo(future_repo)
    cfg_file = future_repo / CONFIG_FILENAME
    cfg_file.write_text(
        cfg_file.read_text(encoding="utf-8").replace("schema_version = 1", "schema_version = 99"),
        encoding="utf-8",
    )
    (future_repo / "AGENTS.md").write_text("# drifted\n", encoding="utf-8")
    assert main(["config", str(future_repo), "--home", str(home), "--json"]) == 0
    merged_payload = json.loads(capsys.readouterr().out)
    assert any("schema_version" in w for w in merged_payload["warnings"])
    assert any("stewardkit sync" in w for w in merged_payload["warnings"])


def test_cli_init_harnesses_all_and_sync_backfill_harnesses_workflow(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    empty_home = tmp_path / "empty_home"
    empty_home.mkdir()

    # 1. Default `init` and `init --harnesses all` write `harnesses = "all"` and sync all default shims
    repo_default = tmp_path / "repo_default"
    assert main(["init", str(repo_default)]) == 0
    capsys.readouterr()
    assert f'harnesses = "{HARNESSES_ALL}"' in (repo_default / CONFIG_FILENAME).read_text(
        encoding="utf-8"
    )
    assert load_config(repo_default, include_user=False).harnesses == list(VALID_HARNESSES)
    assert (repo_default / "GEMINI.md").is_file()

    repo_explicit_all = tmp_path / "repo_explicit_all"
    assert main(["init", str(repo_explicit_all), "--harnesses", "all"]) == 0
    capsys.readouterr()
    assert f'harnesses = "{HARNESSES_ALL}"' in (repo_explicit_all / CONFIG_FILENAME).read_text(
        encoding="utf-8"
    )
    assert (repo_explicit_all / "GEMINI.md").is_file()

    # Reversed full harness list on `init` canonicalizes to `harnesses = "all"` with zero config warnings
    repo_rev_all = tmp_path / "repo_rev_all"
    assert (
        main(["init", str(repo_rev_all), "--harnesses", ",".join(reversed(VALID_HARNESSES))])
        == 0
    )
    capsys.readouterr()
    assert f'harnesses = "{HARNESSES_ALL}"' in (repo_rev_all / CONFIG_FILENAME).read_text(
        encoding="utf-8"
    )
    assert main(["config", str(repo_rev_all), "--home", str(empty_home), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["warnings"] == []

    # Mixing "all" with explicit harness names fails closed on `init`
    repo_mixed = tmp_path / "repo_mixed"
    assert main(["init", str(repo_mixed), "--harnesses", "all,claude"]) == 1
    assert "cannot mix" in capsys.readouterr().err
    assert not (repo_mixed / CONFIG_FILENAME).exists()

    # 2. Legacy historical default list triggers `config` advisory, dry-run previews new shims,
    #    and real `--backfill-harnesses` rewrites surgically while preserving comments & CRLF
    legacy_repo = tmp_path / "legacy_repo"
    legacy_repo.mkdir()
    legacy_toml = (
        "# Legacy v0.5 config\r\n"
        "[stewardkit]\r\n"
        'profile = "standard"\r\n'
        'harnesses = ["antigravity", "claude", "codex", "copilot", "junie", '
        '"opencode", "pi", "qwen", "deepseek", "goose"]  # old default\r\n'
        'antigravity_file = "AGENTS.md"\r\n'
    )
    (legacy_repo / CONFIG_FILENAME).write_bytes(legacy_toml.encode("utf-8"))
    assert main(["sync", str(legacy_repo)]) == 0
    capsys.readouterr()
    assert not (legacy_repo / "GEMINI.md").exists()

    # `stewardkit config` warns non-blocking in both JSON and table output
    assert main(["config", str(legacy_repo), "--home", str(empty_home), "--json"]) == 0
    cfg_before = json.loads(capsys.readouterr().out)
    assert any("--backfill-harnesses" in w for w in cfg_before["warnings"])

    assert main(["config", str(legacy_repo), "--home", str(empty_home)]) == 0
    assert "--backfill-harnesses" in capsys.readouterr().out

    # Combining --check and --backfill-harnesses fails closed without touching disk
    assert main(["sync", str(legacy_repo), "--check", "--backfill-harnesses"]) == 1
    assert "cannot combine --check with --backfill-harnesses" in capsys.readouterr().err
    assert (legacy_repo / CONFIG_FILENAME).read_bytes() == legacy_toml.encode("utf-8")

    # --backfill-harnesses --dry-run previews GEMINI.md creation without writing anything
    assert main(["sync", str(legacy_repo), "--backfill-harnesses", "--dry-run", "--json"]) == 0
    dry_payload = json.loads(capsys.readouterr().out)
    assert dry_payload["ok"] is True
    assert dry_payload["harnesses_backfill"] == "updated"
    dry_actions = {a["path"]: a["action"] for a in dry_payload["actions"]}
    assert dry_actions["GEMINI.md"] == "created"
    assert not (legacy_repo / "GEMINI.md").exists()
    assert (legacy_repo / CONFIG_FILENAME).read_bytes() == legacy_toml.encode("utf-8")

    # Real --backfill-harnesses migrates to "all", preserves comments/CRLF, and creates GEMINI.md
    assert main(["sync", str(legacy_repo), "--backfill-harnesses", "--json"]) == 0
    real_payload = json.loads(capsys.readouterr().out)
    assert real_payload["ok"] is True
    assert real_payload["harnesses_backfill"] == "updated"
    real_actions = {a["path"]: a["action"] for a in real_payload["actions"]}
    assert real_actions["GEMINI.md"] == "created"
    assert (legacy_repo / "GEMINI.md").is_file()

    migrated_bytes = (legacy_repo / CONFIG_FILENAME).read_bytes()
    assert b"# Legacy v0.5 config\r\n" in migrated_bytes
    assert b'harnesses = "all"  # old default\r\n' in migrated_bytes
    assert b"\n" not in migrated_bytes.replace(b"\r\n", b"")

    # Second run is idempotent ("unchanged"), `sync --check` passes, and `config` warning clears
    assert main(["sync", str(legacy_repo), "--backfill-harnesses"]) == 0
    table_out = capsys.readouterr().out
    assert CONFIG_FILENAME in table_out and "unchanged" in table_out
    assert main(["sync", str(legacy_repo), "--check"]) == 0
    capsys.readouterr()

    assert main(["config", str(legacy_repo), "--home", str(empty_home), "--json"]) == 0
    cfg_after = json.loads(capsys.readouterr().out)
    assert cfg_after["warnings"] == []

    # 3. Custom harness subset is preserved untouched ("skipped") and emits zero backfill warning
    subset_repo = tmp_path / "subset_repo"
    assert main(["init", str(subset_repo), "--harnesses", "claude,codex"]) == 0
    capsys.readouterr()
    subset_before = (subset_repo / CONFIG_FILENAME).read_bytes()

    assert main(["config", str(subset_repo), "--home", str(empty_home), "--json"]) == 0
    subset_cfg_payload = json.loads(capsys.readouterr().out)
    assert subset_cfg_payload["warnings"] == []

    assert main(["sync", str(subset_repo), "--backfill-harnesses", "--json"]) == 0
    subset_bf = json.loads(capsys.readouterr().out)
    assert subset_bf["ok"] is True
    assert subset_bf["harnesses_backfill"] == "skipped"
    assert (subset_repo / CONFIG_FILENAME).read_bytes() == subset_before
    assert not (subset_repo / "GEMINI.md").exists()
    assert not (subset_repo / ".github").exists()

    # 4. Symlinked .stewardkit.toml fails closed on --backfill-harnesses without touching target
    outside = tmp_path / "outside"
    outside.mkdir()
    ext_cfg = outside / "shared.toml"
    ext_cfg.write_bytes(legacy_toml.encode("utf-8"))
    sym_repo = tmp_path / "sym_repo"
    sym_repo.mkdir()
    (sym_repo / CONFIG_FILENAME).symlink_to(ext_cfg)
    assert main(["sync", str(sym_repo), "--backfill-harnesses"]) == 1
    assert "symlink" in capsys.readouterr().err
    assert ext_cfg.read_bytes() == legacy_toml.encode("utf-8")

    # 5. Pre-validation of new targets (symlink or directory GEMINI.md) fails BEFORE mutating .stewardkit.toml
    sym_target_repo = tmp_path / "sym_target_repo"
    sym_target_repo.mkdir()
    (sym_target_repo / CONFIG_FILENAME).write_bytes(legacy_toml.encode("utf-8"))
    ext_gemini = outside / "ext_gemini.md"
    ext_gemini.write_text("# external\n", encoding="utf-8")
    (sym_target_repo / "GEMINI.md").symlink_to(ext_gemini)
    assert main(["sync", str(sym_target_repo), "--backfill-harnesses"]) == 1
    assert "symlink" in capsys.readouterr().err
    assert (sym_target_repo / CONFIG_FILENAME).read_bytes() == legacy_toml.encode("utf-8")
    assert ext_gemini.read_text(encoding="utf-8") == "# external\n"

    dir_target_repo = tmp_path / "dir_target_repo"
    dir_target_repo.mkdir()
    (dir_target_repo / CONFIG_FILENAME).write_bytes(legacy_toml.encode("utf-8"))
    (dir_target_repo / "GEMINI.md").mkdir()
    assert main(["sync", str(dir_target_repo), "--backfill-harnesses"]) == 1
    assert "regular file" in capsys.readouterr().err
    assert (dir_target_repo / CONFIG_FILENAME).read_bytes() == legacy_toml.encode("utf-8")

    # Combining explicit cfg with backfill_harnesses=True fails closed with ValueError
    with pytest.raises(ValueError, match="backfill_harnesses"):
        sync_repo(legacy_repo, cfg=WorkflowConfig(), backfill_harnesses=True)

    # 6. Public export, omitted-harnesses wording, explicit full list warning wording,
    #    non-UTF-8 target fail-closed before mutating config, and inline-table fail-closed
    import stewardkit.installer as installer_mod

    assert "backfill_harnesses_config" in installer_mod.__all__

    omitted_repo = tmp_path / "omitted_harnesses_repo"
    omitted_repo.mkdir()
    (omitted_repo / CONFIG_FILENAME).write_text('[stewardkit]\nprofile = "standard"\n', encoding="utf-8")
    omitted_status, omitted_detail = installer_mod.backfill_harnesses_config(omitted_repo)
    assert omitted_status == "unchanged"
    assert "omitted" in omitted_detail

    explicit_full_repo = tmp_path / "explicit_full_repo"
    explicit_full_repo.mkdir()
    full_list_toml = (
        "[stewardkit]\n"
        f"harnesses = {json.dumps(list(VALID_HARNESSES))}\n"
    )
    (explicit_full_repo / CONFIG_FILENAME).write_text(full_list_toml, encoding="utf-8")
    assert main(["config", str(explicit_full_repo), "--home", str(empty_home), "--json"]) == 0
    full_warn = json.loads(capsys.readouterr().out)["warnings"]
    assert any("explicit default list" in w for w in full_warn)

    bad_utf8_target_repo = tmp_path / "bad_utf8_target_repo"
    bad_utf8_target_repo.mkdir()
    (bad_utf8_target_repo / CONFIG_FILENAME).write_bytes(legacy_toml.encode("utf-8"))
    (bad_utf8_target_repo / "GEMINI.md").write_bytes(b"\xff\xfeinvalid")
    assert main(["sync", str(bad_utf8_target_repo), "--backfill-harnesses"]) == 1
    assert "UTF-8" in capsys.readouterr().err
    assert (bad_utf8_target_repo / CONFIG_FILENAME).read_bytes() == legacy_toml.encode("utf-8")

    inline_table_repo = tmp_path / "inline_table_repo"
    inline_table_repo.mkdir()
    inline_toml = (
        'stewardkit = { profile = "standard", harnesses = ["antigravity", "claude", "codex", "copilot", "junie"] }\n'
    )
    (inline_table_repo / CONFIG_FILENAME).write_text(inline_toml, encoding="utf-8")
    assert main(["sync", str(inline_table_repo), "--backfill-harnesses"]) == 1
    err_inline = capsys.readouterr().err
    assert "inline table" in err_inline
    assert (inline_table_repo / CONFIG_FILENAME).read_text(encoding="utf-8") == inline_toml


def test_cli_init_team_preset_docs_flags_and_per_branch_findings_dir_scaffold(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Standard --team preset uses directory docs, PR-based findings = "", pull-request delivery,
    #    and updates both .gitignore and .gitattributes cleanly
    team_repo = tmp_path / "team_std"
    assert (
        main(
            [
                "init",
                str(team_repo),
                "--team",
                "--scaffold-docs",
                "--update-gitignore",
                "--update-gitattributes",
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["gitignore_status"] == "created"
    assert payload["gitattributes_status"] == "created"

    cfg = load_config(team_repo, include_user=False)
    assert cfg.docs.intent == "docs/decisions"
    assert cfg.docs.how_it_works == "docs/architecture"
    assert cfg.docs.tests == "docs/tests"
    assert cfg.docs.findings == ""
    assert cfg.git.delivery_mode == "pull-request"
    assert cfg.bar.protected_files == ["docs/decisions"]
    assert cfg.bar.exempt_review_files == ["docs/nits"]

    assert (team_repo / "docs/decisions/README.md").is_file()
    assert (team_repo / "docs/architecture/README.md").is_file()
    assert (team_repo / "docs/nits/README.md").is_file()
    assert not (team_repo / "docs/tests").exists()
    assert not (team_repo / "docs/findings").exists()
    assert not (team_repo / "docs/findings.md").exists()
    assert (team_repo / ".gitignore").read_bytes() == f"{LOCAL_CONFIG_FILENAME}\n".encode("utf-8")
    assert (team_repo / ".gitattributes").read_bytes() == b"docs/nits/*.md merge=union\n"

    # 2. --team with --profile light still defaults delivery_mode to pull-request, unless overridden
    team_light = tmp_path / "team_light"
    assert main(["init", str(team_light), "--team", "--profile", "light"]) == 0
    capsys.readouterr()
    assert load_config(team_light, include_user=False).git.delivery_mode == "pull-request"

    team_light_direct = tmp_path / "team_light_direct"
    assert (
        main(
            [
                "init",
                str(team_light_direct),
                "--team",
                "--profile",
                "light",
                "--delivery-mode",
                "direct-merge",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert load_config(team_light_direct, include_user=False).git.delivery_mode == "direct-merge"

    # 3. --team --profile strict with explicit --docs-* overrides (including per-branch findings dir)
    #    scaffolds docs/tests/README.md and docs/findings/README.md and passes check-tests + doctor
    strict_team = tmp_path / "strict_team"
    assert (
        main(
            [
                "init",
                str(strict_team),
                "--team",
                "--profile",
                "strict",
                "--scaffold-docs",
                "--docs-intent",
                "docs/adr",
                "--docs-how-it-works",
                "docs/design",
                "--docs-tests",
                "docs/test-specs",
                "--docs-findings",
                "docs/findings",
            ]
        )
        == 0
    )
    capsys.readouterr()

    strict_cfg = load_config(strict_team, include_user=False)
    assert strict_cfg.docs.intent == "docs/adr"
    assert strict_cfg.docs.how_it_works == "docs/design"
    assert strict_cfg.docs.tests == "docs/test-specs"
    assert strict_cfg.docs.findings == "docs/findings"
    assert strict_cfg.bar.protected_files == ["docs/adr"]
    assert strict_cfg.bar.exempt_review_files == ["docs/findings", "docs/nits"]

    assert (strict_team / "docs/adr/README.md").is_file()
    assert (strict_team / "docs/design/README.md").is_file()
    assert (strict_team / "docs/test-specs/README.md").is_file()
    findings_readme = (strict_team / "docs/findings/README.md").read_text(encoding="utf-8")
    assert "<branch-slug>.md" in findings_readme
    assert "## Per-Branch Template" in findings_readme
    assert "[stewardkit.docs].findings" in findings_readme
    assert (strict_team / "docs/nits/README.md").is_file()

    # Add a real test + domain tests doc under docs/test-specs/ and verify check-tests + doctor pass
    (strict_team / "tests").mkdir()
    (strict_team / "tests" / "test_billing.py").write_text(
        "def test_retry_backoff():\n    assert True\n",
        encoding="utf-8",
    )
    (strict_team / "docs/test-specs/billing.md").write_text(
        "# Billing Tests\n\n## Core\n\n### tests/test_billing.py\n\n"
        "- test_retry_backoff: Verifies retry backoff behavior.\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-b", "main", str(strict_team)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(strict_team), "config", "user.email", "team@example.com"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(strict_team), "config", "user.name", "Team Dev"],
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "-C", str(strict_team), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(strict_team), "commit", "-m", "initial"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(strict_team), "checkout", "-b", "feat/team-demo"],
        check=True,
        capture_output=True,
    )

    assert main(["check-tests", str(strict_team)]) == 0
    capsys.readouterr()
    empty_home = tmp_path / "empty_home"
    empty_home.mkdir()
    assert (
        main(
            [
                "doctor",
                str(strict_team),
                "--home",
                str(empty_home),
                "--min-free-disk-gb",
                "0",
                "--allow-missing-specialists",
            ]
        )
        == 0
    )
    capsys.readouterr()


def test_cli_init_update_gitattributes_idempotence_crlf_custom_merge_and_fail_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Dry-run creates nothing; real init creates .gitattributes; re-run is idempotent
    repo_new = tmp_path / "repo_new"
    assert main(["init", str(repo_new), "--update-gitattributes", "--dry-run", "--json"]) == 0
    dry_payload = json.loads(capsys.readouterr().out)
    assert dry_payload["gitattributes_status"] == "created"
    assert not (repo_new / ".gitattributes").exists()

    assert main(["init", str(repo_new), "--update-gitattributes"]) == 0
    table_out = capsys.readouterr().out
    assert ".gitattributes" in table_out and "merge=union" in table_out
    assert (repo_new / ".gitattributes").read_bytes() == b"docs/nits/*.md merge=union\n"

    assert main(["init", str(repo_new), "--force", "--update-gitattributes", "--json"]) == 0
    rerun_payload = json.loads(capsys.readouterr().out)
    assert rerun_payload["gitattributes_status"] == "unchanged"
    assert (repo_new / ".gitattributes").read_bytes() == b"docs/nits/*.md merge=union\n"

    # 2. Commented mention & non-merge attribute do NOT block append; preserves CRLF & POSIX mode
    repo_crlf = tmp_path / "repo_crlf"
    repo_crlf.mkdir()
    ga_crlf = repo_crlf / ".gitattributes"
    ga_crlf.write_bytes(b"# docs/nits/*.md merge=union\r\ndocs/nits/*.md text=auto\r\n")
    if os.name != "nt":
        os.chmod(ga_crlf, 0o640)

    assert main(["init", str(repo_crlf), "--update-gitattributes"]) == 0
    capsys.readouterr()
    expected_crlf = (
        b"# docs/nits/*.md merge=union\r\n"
        b"docs/nits/*.md text=auto\r\n"
        b"docs/nits/*.md merge=union\r\n"
    )
    assert ga_crlf.read_bytes() == expected_crlf
    if os.name != "nt":
        assert stat.S_IMODE(ga_crlf.lstat().st_mode) == 0o640

    # Missing trailing newline inserts separator cleanly
    repo_no_nl = tmp_path / "repo_no_nl"
    repo_no_nl.mkdir()
    ga_no_nl = repo_no_nl / ".gitattributes"
    ga_no_nl.write_bytes(b"*.png binary")
    assert main(["init", str(repo_no_nl), "--update-gitattributes"]) == 0
    capsys.readouterr()
    assert ga_no_nl.read_bytes() == b"*.png binary\ndocs/nits/*.md merge=union\n"

    # 3. Existing custom merge attribute (merge=ours, -merge, !merge, C-quoted, leading /) is preserved unchanged
    for idx, existing_line in enumerate(
        (
            b"docs/nits/*.md merge=ours\n",
            b"/docs/nits/*.md -merge\n",
            b"./docs/nits/*.md text merge=union\n",
            b'"docs/nits/*.md" merge=ours\n',
            b"docs/nits/*.md !merge\n",
        )
    ):
        custom_merge_repo = tmp_path / f"custom_merge_{idx}"
        custom_merge_repo.mkdir()
        ga_custom = custom_merge_repo / ".gitattributes"
        ga_custom.write_bytes(existing_line)
        assert main(["init", str(custom_merge_repo), "--update-gitattributes", "--json"]) == 0
        cm_payload = json.loads(capsys.readouterr().out)
        assert cm_payload["gitattributes_status"] == "unchanged"
        assert ga_custom.read_bytes() == existing_line

        # Table output accurately reports "merge rule present" (not "merge=union") when unchanged
        assert main(["init", str(custom_merge_repo), "--force", "--update-gitattributes"]) == 0
        cm_table = capsys.readouterr().out
        assert ".gitattributes" in cm_table
        assert "unchanged (merge rule present)" in cm_table
        assert "merge=union" not in cm_table
        assert ga_custom.read_bytes() == existing_line

    # 3b. Special characters in nits_dir (spaces, leading #, leading !) are C-quoted/anchored and idempotent
    for idx, (special_nits, expected_line) in enumerate(
        (
            ("docs/my nits", b'"docs/my nits/*.md" merge=union\n'),
            ("#nits", b'"#nits/*.md" merge=union\n'),
            ("!nits", b"/!nits/*.md merge=union\n"),
            ("!my nits", b'"/!my nits/*.md" merge=union\n'),
        )
    ):
        sp_repo = tmp_path / f"special_nits_{idx}"
        assert (
            main(
                [
                    "init",
                    str(sp_repo),
                    "--nits-dir",
                    special_nits,
                    "--update-gitattributes",
                ]
            )
            == 0
        )
        capsys.readouterr()
        assert (sp_repo / ".gitattributes").read_bytes() == expected_line

        assert (
            main(
                [
                    "init",
                    str(sp_repo),
                    "--force",
                    "--nits-dir",
                    special_nits,
                    "--update-gitattributes",
                    "--json",
                ]
            )
            == 0
        )
        sp_rerun = json.loads(capsys.readouterr().out)
        assert sp_rerun["gitattributes_status"] == "unchanged"
        assert (sp_repo / ".gitattributes").read_bytes() == expected_line

    # Control characters (\n, \r, \x00) in relative doc paths fail closed with ConfigError,
    # and extended Unicode linebreaks (\x0b, \x0c, \u2028, \u2029) are rejected by _format_gitattributes_pattern
    # and never split lines or tokens in _gitattributes_has_entry
    for bad_path in ("docs/nits\ninjected", "docs/nits\rinjected", "docs/nits\x00bad"):
        with pytest.raises(ConfigError):
            DocsConfig(nits_dir=bad_path)

    from stewardkit.installer import _format_gitattributes_pattern, _gitattributes_has_entry

    for bad_sep in ("\x0b", "\x0c", "\u2028", "\u2029"):
        with pytest.raises(ConfigError):
            _format_gitattributes_pattern(f"docs/nits{bad_sep}bad/*.md")
        spoofed_comment = f"# comment{bad_sep}docs/nits/*.md merge=union\n"
        assert not _gitattributes_has_entry(spoofed_comment, "docs/nits/*.md")
        spoofed_sep = f"docs/nits/*.md{bad_sep}merge=union\n"
        assert not _gitattributes_has_entry(spoofed_sep, "docs/nits/*.md")

    # 4. Custom --nits-dir uses that pattern; disabled --nits-dir "" skips cleanly
    repo_custom_nits = tmp_path / "repo_custom_nits"
    assert (
        main(
            [
                "init",
                str(repo_custom_nits),
                "--nits-dir",
                "docs/polish",
                "--update-gitattributes",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (repo_custom_nits / ".gitattributes").read_bytes() == b"docs/polish/*.md merge=union\n"

    repo_no_nits = tmp_path / "repo_no_nits"
    assert (
        main(["init", str(repo_no_nits), "--nits-dir", "", "--update-gitattributes", "--json"])
        == 0
    )
    skip_payload = json.loads(capsys.readouterr().out)
    assert skip_payload["gitattributes_status"] == "skipped"
    assert not (repo_no_nits / ".gitattributes").exists()

    # Table output reports skipped (nits_dir disabled)
    assert main(["init", str(repo_no_nits), "--force", "--nits-dir", "", "--update-gitattributes"]) == 0
    skip_table = capsys.readouterr().out
    assert ".gitattributes" in skip_table and "skipped (nits_dir disabled)" in skip_table

    # 5. Symlinked (live & dangling), directory, and non-UTF-8 .gitattributes fail closed BEFORE writing config
    outside = tmp_path / "outside"
    outside.mkdir()
    ext_ga = outside / "shared.gitattributes"
    ext_ga.write_bytes(b"*.txt text\n")

    sym_repo = tmp_path / "sym_ga_repo"
    sym_repo.mkdir()
    (sym_repo / ".gitattributes").symlink_to(ext_ga)
    assert main(["init", str(sym_repo), "--update-gitattributes"]) == 1
    assert "symlink" in capsys.readouterr().err
    assert not (sym_repo / CONFIG_FILENAME).exists()
    assert ext_ga.read_bytes() == b"*.txt text\n"

    dangling_repo = tmp_path / "dangling_ga_repo"
    dangling_repo.mkdir()
    dangling_target = outside / "created_ga"
    (dangling_repo / ".gitattributes").symlink_to(dangling_target)
    assert main(["init", str(dangling_repo), "--update-gitattributes"]) == 1
    assert "symlink" in capsys.readouterr().err
    assert not (dangling_repo / CONFIG_FILENAME).exists()
    assert not dangling_target.exists()

    dir_repo = tmp_path / "dir_ga_repo"
    (dir_repo / ".gitattributes").mkdir(parents=True)
    assert main(["init", str(dir_repo), "--update-gitattributes"]) == 1
    assert "regular file" in capsys.readouterr().err
    assert not (dir_repo / CONFIG_FILENAME).exists()

    bin_repo = tmp_path / "bin_ga_repo"
    bin_repo.mkdir()
    (bin_repo / ".gitattributes").write_bytes(b"\xff\xfeinvalid")
    assert main(["init", str(bin_repo), "--update-gitattributes"]) == 1
    assert "UTF-8" in capsys.readouterr().err
    assert not (bin_repo / CONFIG_FILENAME).exists()


def test_cli_init_audit_toggles_and_detect_conflicts(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. --no-security-audit and --no-performance-audit serialize false into .stewardkit.toml
    opt_out_repo = tmp_path / "opt_out_repo"
    rc = main(
        [
            "init",
            str(opt_out_repo),
            "--harnesses",
            "claude",
            "--no-security-audit",
            "--no-performance-audit",
        ]
    )
    assert rc == 0
    capsys.readouterr()

    raw_toml = (opt_out_repo / CONFIG_FILENAME).read_text(encoding="utf-8")
    assert "security_audit = false" in raw_toml
    assert "performance_audit = false" in raw_toml

    loaded = load_config(opt_out_repo, include_user=False)
    assert loaded.bar.security_audit is False
    assert loaded.bar.performance_audit is False

    assert main(["config", str(opt_out_repo), "--json"]) == 0
    cfg_payload = json.loads(capsys.readouterr().out)
    assert cfg_payload["config"]["bar"]["security_audit"] is False
    assert cfg_payload["config"]["bar"]["performance_audit"] is False
    assert cfg_payload["sources"]["bar.security_audit"] == "shared"
    assert cfg_payload["sources"]["bar.performance_audit"] == "shared"

    # 2. Default init omits both keys from TOML and resolves both to True
    default_repo = tmp_path / "default_repo"
    assert main(["init", str(default_repo), "--harnesses", "claude"]) == 0
    capsys.readouterr()
    default_toml = (default_repo / CONFIG_FILENAME).read_text(encoding="utf-8")
    assert "security_audit" not in default_toml
    assert "performance_audit" not in default_toml
    default_cfg = load_config(default_repo, include_user=False)
    assert default_cfg.bar.security_audit is True
    assert default_cfg.bar.performance_audit is True

    # 3. --detect rejects --no-security-audit and --no-performance-audit
    for flag in ("--no-security-audit", "--no-performance-audit"):
        rc_bad = main(["init", str(default_repo), "--detect", flag])
        assert rc_bad == 1
        err_text = capsys.readouterr().err
        assert "cannot combine --detect" in err_text
        assert flag in err_text
