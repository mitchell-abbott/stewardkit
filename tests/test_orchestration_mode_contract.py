"""Mode-matrix contract tests for `orchestration_mode` across doctor, skills, and sweep-prep."""

from __future__ import annotations

from collections import namedtuple
import json
from pathlib import Path
import subprocess
import pytest

from stewardkit.cli import main
from stewardkit.config import LOCAL_CONFIG_FILENAME, load_config
from stewardkit.doctor import _check_specialists, has_failures, run_doctor
from stewardkit.installer import MANAGED_SKILL_NAMES, init_repo, install_global
from stewardkit.skills import discover_skills, match_skills_from_diff
from stewardkit.sweep_prep import prepare_baseline_sweep, prepare_sweep

_DiskUsage = namedtuple("_DiskUsage", ["total", "used", "free"])
_AMPLE_DISK = lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3)


def _make_kit(root: Path) -> Path:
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
    (kit / "rules" / "AGENTS.md").write_text("# Standing Workflow Rules\n", encoding="utf-8")
    for skill in MANAGED_SKILL_NAMES:
        sdir = kit / "skills" / skill
        sdir.mkdir(parents=True)
        (sdir / "SKILL.md").write_text(
            f"---\nname: {skill}\ndescription: Description for {skill}\n---\n\n# {skill}\n",
            encoding="utf-8",
        )
    return kit


def _init_git_repo_with_feature_commit(repo: Path, branch: str = "feat/mode-contract") -> None:
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "service.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "contract@example.invalid"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Contract Test"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "commit.gpgsign", "false"],
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "initial"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "checkout", "-b", branch], check=True, capture_output=True
    )
    (repo / "src" / "service.py").write_text("VALUE = 2\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "update service"], check=True, capture_output=True
    )


def test_orchestration_mode_matrix_doctor_skills_and_sweep_prep(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    kit = _make_kit(tmp_path)
    home = tmp_path / "home"
    install_global(kit_root=kit, home_dir=home, mode="symlink", install_all=True)

    for mode in ("subagents", "auto", "single-agent"):
        repo = tmp_path / f"repo_{mode.replace('-', '_')}"
        init_repo(
            repo,
            profile="strict",
            orchestration_mode=mode,
            harnesses=["claude"],
            require_specialist_skills=True,
            require_tests_doc_parity=False,
            min_free_disk_gb=0.0,
        )
        _init_git_repo_with_feature_commit(repo)

        # 1. doctor: single-agent skips specialists with PASS; auto/subagents FAIL with remediation hint
        doc_res = run_doctor(repo_root=repo, home_dir=home, kit_root=kit, disk_usage_fn=_AMPLE_DISK)
        spec_chk = next(c for c in doc_res if c.name == "specialists")
        if mode == "single-agent":
            assert not has_failures(doc_res)
            assert spec_chk.status == "PASS"
            assert "skipped (orchestration_mode = single-agent)" in spec_chk.detail
        else:
            assert has_failures(doc_res)
            assert spec_chk.status == "FAIL"
            assert "orchestration_mode = 'single-agent'" in spec_chk.detail
            assert "--allow-missing-specialists" in spec_chk.detail

        # 2. skills list (API + CLI JSON & human)
        inv = discover_skills(repo_root=repo, home_dir=home)
        assert inv.orchestration_mode == mode

        capsys.readouterr()
        assert main(["skills", "list", str(repo), "--home", str(home), "--json"]) == 0
        list_json = json.loads(capsys.readouterr().out)
        assert list_json["orchestration_mode"] == mode

        assert main(["skills", "list", str(repo), "--home", str(home)]) == 0
        list_human = capsys.readouterr().out
        if mode == "single-agent":
            assert "advisory in single-agent mode; specialist skills not required" in list_human
            assert "require_specialist_skills = true" not in list_human
        elif mode == "auto":
            assert "when delegating" in list_human
            assert "Phased Single-Agent Fallback" in list_human
        else:
            assert "require_specialist_skills = true" in list_human
            assert "Phased Single-Agent Fallback" not in list_human

        # 3. skills match <query> (CLI JSON & human)
        assert (
            main(["skills", "match", "backend", "--repo", str(repo), "--home", str(home), "--json"])
            == 0
        )
        query_json = json.loads(capsys.readouterr().out)
        assert query_json["orchestration_mode"] == mode

        assert main(["skills", "match", "backend", "--repo", str(repo), "--home", str(home)]) == 0
        query_human = capsys.readouterr().out
        if mode == "single-agent":
            assert "advisory in single-agent mode; specialist skills not required" in query_human
            assert "pause for owner approval" not in query_human
        elif mode == "auto":
            assert "pause for owner approval when delegating" in query_human
            assert "Phased Single-Agent Fallback" in query_human
        else:
            assert "pause for owner approval)" in query_human
            assert "Phased Single-Agent Fallback" not in query_human

        # 4. skills match --from-diff (API + CLI JSON & human)
        _paths, routing, _inv2 = match_skills_from_diff(repo, home_dir=home)
        assert routing.orchestration_mode == mode
        dom_names = {d.domain for d in routing.domains}
        if mode == "single-agent":
            assert routing.pause_required is False
            assert "git-workflow" not in dom_names
            assert "triage" not in dom_names
        else:
            assert routing.pause_required is True
            assert "git-workflow" in dom_names
            assert "triage" in dom_names

        assert (
            main(
                [
                    "skills",
                    "match",
                    "--from-diff",
                    "--repo",
                    str(repo),
                    "--home",
                    str(home),
                    "--json",
                ]
            )
            == 0
        )
        diff_json = json.loads(capsys.readouterr().out)
        assert diff_json["orchestration_mode"] == mode
        assert diff_json["pause_required"] is (mode != "single-agent")

        assert (
            main(["skills", "match", "--from-diff", "--repo", str(repo), "--home", str(home)]) == 0
        )
        diff_human = capsys.readouterr().out
        if mode == "single-agent":
            assert "advisory in single-agent mode; specialist skills not required" in diff_human
            assert "WARN" not in diff_human
            assert "pause" not in diff_human
        elif mode == "auto":
            assert "WARN" in diff_human
            assert "when delegating" in diff_human
            assert "Phased Single-Agent Fallback" in diff_human
        else:
            assert "WARN" in diff_human
            assert "pause" in diff_human
            assert "Phased Single-Agent Fallback" not in diff_human

        # 5. sweep-prep (API + CLI JSON & human + bundle Markdown)
        sp_rep = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
        assert sp_rep.ok is True
        assert sp_rep.orchestration_mode == mode
        assert sp_rep.specialist_routing is not None
        assert sp_rep.specialist_routing.orchestration_mode == mode
        assert f"- **Orchestration Mode:** `{mode}`" in sp_rep.bundle_markdown
        sp_domains = {d.domain for d in sp_rep.specialist_routing.domains}
        if mode == "single-agent":
            assert sp_rep.specialist_routing.pause_required is False
            assert "git-workflow" not in sp_domains
            assert "triage" not in sp_domains
            assert (
                "_Advisory only (`orchestration_mode = single-agent`): subagent delegation "
                "is inactive; specialist binding and pause checks are not required._"
                in sp_rep.bundle_markdown
            )
            assert "**Pause Required" not in sp_rep.bundle_markdown
        elif mode == "auto":
            assert sp_rep.specialist_routing.pause_required is True
            assert {"git-workflow", "triage"}.issubset(sp_domains)
            assert "**Pause Required (when delegating):**" in sp_rep.bundle_markdown
            assert "Phased Single-Agent Fallback" in sp_rep.bundle_markdown
        else:
            assert sp_rep.specialist_routing.pause_required is True
            assert {"git-workflow", "triage"}.issubset(sp_domains)
            assert "**Pause Required:**" in sp_rep.bundle_markdown
            assert "**Pause Required (when delegating):**" not in sp_rep.bundle_markdown

        assert main(["sweep-prep", str(repo), "--home", str(home), "--json"]) == 0
        sp_json = json.loads(capsys.readouterr().out)
        assert sp_json["orchestration_mode"] == mode
        assert sp_json["specialist_routing"]["orchestration_mode"] == mode
        assert sp_json["specialist_routing"]["pause_required"] is (mode != "single-agent")

        assert main(["sweep-prep", str(repo), "--home", str(home)]) == 0
        sp_human = capsys.readouterr().out
        if mode == "single-agent":
            assert "INFO" in sp_human
            assert "advisory in single-agent mode; specialist skills not required" in sp_human
            assert "WARN  specialists" not in sp_human
        elif mode == "auto":
            assert "pause required when delegating" in sp_human
            assert "Phased Single-Agent Fallback" in sp_human
        else:
            assert "(pause required: require_specialist_skills = true)" in sp_human
            assert "Phased Single-Agent Fallback" not in sp_human

        # 6. sweep-prep --baseline (API + CLI JSON + bundle Markdown)
        base_rep = prepare_baseline_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
        assert base_rep.ok is True
        assert base_rep.orchestration_mode == mode
        assert f"- **Orchestration Mode:** `{mode}`" in base_rep.bundle_markdown
        assert base_rep.chunks
        for ch in base_rep.chunks:
            assert ch.specialist_routing is not None
            assert ch.specialist_routing.orchestration_mode == mode
            ch_doms = {d.domain for d in ch.specialist_routing.domains}
            # Baseline chunks must never repeat git-workflow or triage on every chunk
            assert "git-workflow" not in ch_doms
            assert "triage" not in ch_doms
            assert ch.specialist_routing.pause_required is (mode != "single-agent")
        if mode == "single-agent":
            assert "_Advisory only (`orchestration_mode = single-agent`):" in base_rep.bundle_markdown
            assert "**Pause Required" not in base_rep.bundle_markdown
        elif mode == "auto":
            assert "**Pause Required (when delegating):**" in base_rep.bundle_markdown
        else:
            assert "**Pause Required:**" in base_rep.bundle_markdown
            assert "**Pause Required (when delegating):**" not in base_rep.bundle_markdown

        assert main(["sweep-prep", "--baseline", str(repo), "--home", str(home), "--json"]) == 0
        base_json = json.loads(capsys.readouterr().out)
        assert base_json["orchestration_mode"] == mode
        assert base_json["chunks"][0]["specialist_routing"]["orchestration_mode"] == mode
        assert base_json["chunks"][0]["specialist_routing"]["pause_required"] is (
            mode != "single-agent"
        )

    # 7. Light profile in auto/subagents emits git-workflow while skipping triage
    light_repo = tmp_path / "repo_light_auto"
    init_repo(
        light_repo,
        profile="light",
        orchestration_mode="auto",
        harnesses=["claude"],
        require_tests_doc_parity=False,
        min_free_disk_gb=0.0,
    )
    _init_git_repo_with_feature_commit(light_repo)
    _lp, light_routing, _linv = match_skills_from_diff(light_repo, home_dir=home)
    light_doms = {d.domain for d in light_routing.domains}
    assert "git-workflow" in light_doms
    assert "triage" not in light_doms

    light_sp = prepare_sweep(light_repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert light_sp.specialist_routing is not None
    light_sp_doms = {d.domain for d in light_sp.specialist_routing.domains}
    assert "git-workflow" in light_sp_doms
    assert "triage" not in light_sp_doms


def test_orchestration_mode_local_override_on_strict_repo_never_blocks_single_agent(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    kit = _make_kit(tmp_path)
    home = tmp_path / "home"
    install_global(kit_root=kit, home_dir=home, mode="symlink", install_all=True)

    repo = tmp_path / "strict_team_repo"
    init_repo(
        repo,
        profile="strict",
        orchestration_mode="auto",
        harnesses=["claude"],
        require_tests_doc_parity=False,
        min_free_disk_gb=0.0,
    )
    _init_git_repo_with_feature_commit(repo, branch="feat/local-single-agent")

    # Developer on non-subagent harness adds gitignored .stewardkit.local.toml override
    (repo / LOCAL_CONFIG_FILENAME).write_text(
        '[stewardkit]\norchestration_mode = "single-agent"\n',
        encoding="utf-8",
    )
    # Keep working tree clean by ignoring .stewardkit.local.toml in .git/info/exclude
    (repo / ".git" / "info" / "exclude").write_text(f"{LOCAL_CONFIG_FILENAME}\n", encoding="utf-8")

    # 1. doctor exits 0 with specialists PASS (skipped) despite profile=strict + 0 skills
    doc_results = run_doctor(repo_root=repo, home_dir=home, kit_root=kit, disk_usage_fn=_AMPLE_DISK)
    assert not has_failures(doc_results)
    spec_res = next(r for r in doc_results if r.name == "specialists")
    assert spec_res.status == "PASS"
    assert "skipped (orchestration_mode = single-agent)" in spec_res.detail

    capsys.readouterr()
    rc_doc = main(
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
    assert rc_doc == 0
    doc_json = json.loads(capsys.readouterr().out)
    assert doc_json["ok"] is True
    assert next(c for c in doc_json["checks"] if c["name"] == "specialists")["status"] == "PASS"

    # 2. skills match --from-diff reports single-agent, pause_required=False, no WARN
    _paths, routing, _inv = match_skills_from_diff(repo, home_dir=home)
    assert routing.orchestration_mode == "single-agent"
    assert routing.require_specialist_skills is True
    assert routing.pause_required is False
    assert "git-workflow" not in {d.domain for d in routing.domains}
    assert "triage" not in {d.domain for d in routing.domains}

    assert (
        main(["skills", "match", "--from-diff", "--repo", str(repo), "--home", str(home), "--json"])
        == 0
    )
    diff_json = json.loads(capsys.readouterr().out)
    assert diff_json["orchestration_mode"] == "single-agent"
    assert diff_json["pause_required"] is False

    assert main(["skills", "match", "--from-diff", "--repo", str(repo), "--home", str(home)]) == 0
    diff_human = capsys.readouterr().out
    assert "WARN" not in diff_human
    assert "advisory in single-agent mode; specialist skills not required" in diff_human

    # 3. sweep-prep & sweep-prep --baseline succeed with pause_required=False and no Pause Required banner
    sp = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert sp.ok is True
    assert sp.orchestration_mode == "single-agent"
    assert sp.specialist_routing is not None
    assert sp.specialist_routing.pause_required is False
    assert "**Pause Required" not in sp.bundle_markdown

    assert main(["sweep-prep", str(repo), "--home", str(home), "--json"]) == 0
    sp_json = json.loads(capsys.readouterr().out)
    assert sp_json["ok"] is True
    assert sp_json["orchestration_mode"] == "single-agent"
    assert sp_json["specialist_routing"]["pause_required"] is False

    base = prepare_baseline_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert base.ok is True
    assert base.orchestration_mode == "single-agent"
    assert all(
        ch.specialist_routing is not None and ch.specialist_routing.pause_required is False
        for ch in base.chunks
    )
    assert "**Pause Required" not in base.bundle_markdown

    assert main(["sweep-prep", "--baseline", str(repo), "--home", str(home), "--json"]) == 0
    base_json = json.loads(capsys.readouterr().out)
    assert base_json["ok"] is True
    assert base_json["orchestration_mode"] == "single-agent"
    assert all(ch["specialist_routing"]["pause_required"] is False for ch in base_json["chunks"])

    # 4. Headless CI without local override (include_local=False) still enforces strict policy
    ci_cfg = load_config(repo, include_local=False, include_user=False)
    assert ci_cfg.profile == "strict"
    assert ci_cfg.orchestration_mode == "auto"
    assert ci_cfg.require_specialist_skills is True

    ci_spec_fail = _check_specialists(home, ci_cfg, kit_root=kit)
    assert ci_spec_fail.status == "FAIL"
    assert "require_specialist_skills = true" in ci_spec_fail.detail

    ci_spec_warn = _check_specialists(home, ci_cfg, kit_root=kit, allow_missing_specialists=True)
    assert ci_spec_warn.status == "WARN"
    assert "--allow-missing-specialists" in ci_spec_warn.detail
