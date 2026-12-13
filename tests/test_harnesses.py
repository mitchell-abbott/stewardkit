"""Unit tests for `.stewardkit.toml` config validation, harness targets, and rule templates."""

from __future__ import annotations

from collections import namedtuple
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import pytest

from stewardkit.cli import build_parser
from stewardkit.config import (
    CONFIG_FILENAME,
    CURRENT_SCHEMA_VERSION,
    DEFAULT_BLOCKED_STAGED_GLOBS,
    DEFAULT_SPECIALIST_CATALOG,
    HARNESSES_ALL,
    HISTORICAL_DEFAULT_HARNESS_SETS,
    LOCAL_CONFIG_FILENAME,
    PROFILE_DEFAULTS,
    USER_CONFIG_FILENAME,
    VALID_HARNESSES,
    BarConfig,
    ConfigError,
    DocsConfig,
    GitConfig,
    HygieneConfig,
    ProjectlessConfig,
    TestsConfig,
    WorkflowConfig,
    _atomic_write_bytes,
    _atomic_write_text,
    _is_symlink_loop_error,
    apply_local_overrides,
    assert_contained_path,
    config_path_for,
    config_to_dict,
    default_config_for_profile,
    detect_git_context,
    detect_local_timezone,
    dump_config,
    dump_user_config,
    external_state_dir,
    find_repo_root,
    is_legacy_default_harnesses,
    is_path_excluded,
    load_config,
    load_user_config_data,
    local_config_path_for,
    render_config_toml,
    replace_toml_harnesses_with_all,
    resolve_config_with_sources,
    resolve_path_strict_cycles,
    resolve_timezone,
    user_config_path,
    validate_local_config,
    write_config,
    write_user_config,
)
from stewardkit.doctor import _check_disk_space
from stewardkit.harnesses import (
    ANTIGRAVITY_MAX_RULE_BYTES,
    HARNESS_SPECS,
    detect_installed_harnesses,
    repo_targets,
    resolve_harness_paths,
)
from stewardkit.markers import upsert_managed_block
from stewardkit.templates import (
    render_findings_dir_readme,
    render_findings_scaffold,
    render_rules_block,
    render_tests_scaffold,
    scaffold_nits_readme,
)
from stewardkit.test_parity import check_tests_parity


def test_default_config_loads_and_round_trips_toml(tmp_path: Path) -> None:
    assert LOCAL_CONFIG_FILENAME in DEFAULT_BLOCKED_STAGED_GLOBS
    cfg = WorkflowConfig(
        profile="strict",
        orchestration_mode="single-agent",
        harnesses=[
            "antigravity",
            "claude",
            "codex",
            "copilot",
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
        antigravity_file="GEMINI.md",
        junie_legacy_guidelines=True,
        copilot_apply_to="src/**",
        recommended_specialist_catalog="https://example.com/specialists",
        git=GitConfig(
            default_branch="develop",
            delivery_mode="direct-merge",
            merge_strategy="squash",
            blocked_staged_globs=[".env", "*.secret"],
        ),
        hygiene=HygieneConfig(
            min_free_disk_gb=15.5,
            disk_check_path="/tmp",
            max_followups_before_checkin=4,
            allow_overnight_loops=True,
        ),
        bar=BarConfig(
            real_cases_only=True,
            no_test_figures_in_docs=False,
            require_tests_doc_parity=False,
            protected_files=["docs/intent.md", "AGENTS.md"],
            exempt_review_files=["docs/findings.md", "docs/scratch.md"],
        ),
        docs=DocsConfig(
            intent="docs/intent.md",
            how_it_works="docs/how-it-works.md",
            tests="docs/tests.md",
            findings="docs/findings.md",
            nits_dir="docs/custom-nits",
            timezone="America/Chicago",
            clock_format="24h",
        ),
        tests=TestsConfig(
            roots=["tests", "dashboard/test"],
            check_doc_readers=False,
            ignore_globs=["**/fixtures/**", "test_generated_*.py"],
        ),
    )
    written = write_config(tmp_path, cfg)
    assert written == tmp_path / CONFIG_FILENAME
    loaded = load_config(tmp_path)
    assert loaded == cfg
    assert dump_config(loaded) == dump_config(cfg)
    assert render_config_toml(loaded) == dump_config(cfg)


@pytest.mark.parametrize(
    "toml_body",
    [
        "not = [valid toml",
        "unknown_root = true\n",
        "[stewardkit]\nunknown_key = true\n",
        '[stewardkit]\nprofile = "ultra"\n',
        '[stewardkit]\norchestration_mode = "swarm"\n',
        '[stewardkit]\nharnesses = ["antigravity", "unknown_agent"]\n',
        "[stewardkit]\nharnesses = []\n",
        '[stewardkit]\nantigravity_file = "CLAUDE.md"\n',
        '[stewardkit]\ncopilot_apply_to = "   "\n',
        '[stewardkit]\nskills_mode = "repo"\n',
        "[stewardkit]\nrecommended_specialist_catalog = 123\n",
        '[stewardkit.git]\ndefault_branch = "bad branch"\n',
        '[stewardkit.git]\ndelivery_mode = "force-push"\n',
        '[stewardkit.git]\nmerge_strategy = "rebase"\n',
        "[stewardkit.hygiene]\nmin_free_disk_gb = -1.0\n",
        "[stewardkit.hygiene]\nmin_free_disk_gb = true\n",
        "[stewardkit.hygiene]\nmax_followups_before_checkin = -2\n",
        "[stewardkit.hygiene]\nmax_followups_before_checkin = false\n",
        '[stewardkit.bar]\nreal_cases_only = "yes"\n',
        '[stewardkit.bar]\nprotected_files = ["../escape.md"]\n',
        '[stewardkit.docs]\nintent = "../escape.md"\n',
        '[stewardkit.docs]\nnits_dir = "../escape-nits"\n',
        '[stewardkit.docs]\nnits_dir = "/abs/nits"\n',
        "[stewardkit.docs]\nnits_dir = 123\n",
        '[stewardkit.docs]\ntimezone = "Mars/Olympus"\n',
        '[stewardkit.docs]\nclock_format = "16h"\n',
        "[stewardkit.tests]\nroots = []\n",
        '[stewardkit.tests]\ncheck_doc_readers = "yes"\n',
    ],
)
def test_config_rejects_invalid_toml_unknown_keys_bad_harness_and_non_global_skills_mode(
    tmp_path: Path,
    toml_body: str,
) -> None:
    (tmp_path / CONFIG_FILENAME).write_text(toml_body, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(tmp_path)


def test_repo_targets_default_deduplicates_agents_md_and_omits_legacy_junie() -> None:
    cfg = WorkflowConfig()
    targets = repo_targets(cfg)
    paths = [t.rel_path for t in targets]
    assert paths == [
        "AGENTS.md",
        "CLAUDE.md",
        ".github/copilot-instructions.md",
        ".github/instructions/stewardkit.instructions.md",
        "GEMINI.md",
    ]
    agents = targets[0]
    assert agents.harnesses == (
        "antigravity",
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
        "cline",
        "roo",
        "amp",
        "kiro",
        "factory",
    )
    assert agents.max_bytes == ANTIGRAVITY_MAX_RULE_BYTES
    assert ANTIGRAVITY_MAX_RULE_BYTES == 24_000
    gemini_target = targets[4]
    assert gemini_target.rel_path == "GEMINI.md"
    assert gemini_target.harnesses == ("gemini",)
    assert gemini_target.max_bytes is None
    assert tuple(HARNESS_SPECS) == VALID_HARNESSES
    assert set(HARNESS_SPECS) == {
        "antigravity",
        "claude",
        "codex",
        "copilot",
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
    }
    expected_extended = {
        "opencode": (".config/opencode/skills", None, ".config/opencode/AGENTS.md"),
        "pi": (".pi/agent/skills", None, ".pi/agent/AGENTS.md"),
        "qwen": (".qwen/skills", None, ".qwen/QWEN.md"),
        "deepseek": (".dsh/skills", None, ".dsh/AGENTS.md"),
        "goose": (".config/goose/skills", None, ".config/goose/AGENTS.md"),
        "hermes": (".hermes/skills", None, ".hermes/SOUL.md"),
        "cursor": (".cursor/skills", None, None),
        "windsurf": (
            ".codeium/windsurf/skills",
            ".windsurf/skills",
            ".codeium/windsurf/memories/global_rules.md",
        ),
        "gemini": (".gemini/skills", None, ".gemini/GEMINI.md"),
        "cline": (".cline/skills", None, None),
        "roo": (".roo/skills", None, ".roo/rules/stewardkit.md"),
        "amp": (".config/amp/skills", None, ".config/amp/AGENTS.md"),
        "kiro": (".kiro/skills", None, ".kiro/steering/stewardkit.md"),
        "factory": (".factory/skills", None, ".factory/AGENTS.md"),
    }
    for harness_id, (skills_rel, alt_rel, rules_rel) in expected_extended.items():
        assert HARNESS_SPECS[harness_id].global_dir_rel == skills_rel
        assert HARNESS_SPECS[harness_id].global_alt_dir_rel == alt_rel
        assert HARNESS_SPECS[harness_id].global_rules_rel == rules_rel

    # CLI --harnesses help stays dynamically in sync with VALID_HARNESSES
    parser = build_parser()
    subparsers_action = next(
        a for a in parser._actions if getattr(a, "choices", None) and "init" in a.choices
    )
    for sub_name in ("init", "install-global"):
        help_text = subparsers_action.choices[sub_name].format_help()
        for harness_id in VALID_HARNESSES:
            assert harness_id in help_text


def test_repo_targets_antigravity_gemini_file_avoids_duplicate_agents_md_when_solo() -> None:
    solo = WorkflowConfig(harnesses=["antigravity"], antigravity_file="GEMINI.md")
    targets = repo_targets(solo)
    assert [t.rel_path for t in targets] == ["GEMINI.md"]
    assert targets[0].max_bytes == ANTIGRAVITY_MAX_RULE_BYTES


def test_repo_targets_includes_junie_legacy_guidelines_only_when_enabled() -> None:
    without_legacy = WorkflowConfig(harnesses=["junie"], junie_legacy_guidelines=False)
    assert [t.rel_path for t in repo_targets(without_legacy)] == ["AGENTS.md"]

    with_legacy = WorkflowConfig(harnesses=["junie"], junie_legacy_guidelines=True)
    assert [t.rel_path for t in repo_targets(with_legacy)] == [
        "AGENTS.md",
        ".junie/guidelines.md",
    ]


def test_rendered_rules_block_stays_compact_and_points_generically_to_config() -> None:
    base_cfg = WorkflowConfig()
    base_block = render_rules_block(base_cfg)
    assert len(upsert_managed_block(None, base_block).encode("utf-8")) < 3500
    assert len(base_block.encode("utf-8")) < ANTIGRAVITY_MAX_RULE_BYTES
    assert "**Hard Bans (all turns, incl. post-compaction):**" in base_block
    assert "lead NEVER edits repo files" in base_block
    assert "NEVER push any post-sweep code/test edit without a fresh re-sweep" in base_block
    assert "ALWAYS run independent triage" in base_block
    assert "pre-commit fix-verification triage" in base_block
    assert "Re-read `steward-orchestrate` + `steward-sweep` after compaction" in base_block
    assert "**Specialists (" in base_block
    assert "steward-init" in base_block
    assert "stewardkit check-tests" in base_block
    assert ".stewardkit.toml" in base_block
    assert (
        "Bind every delegated task/subagent (any domain) to a matched installed specialist `SKILL.md`"
        in base_block
    )
    assert "bind delegated roles (" not in base_block
    assert "(read first, cite it)" in base_block
    assert "never invent skill-less subagents when matched" in base_block
    assert "; without subagents, switch hats per phase + isolated clean-diff review." in base_block
    assert "when matched, else" not in base_block
    assert "Unmatched domain: warn owner" in base_block
    assert "pause for approval if `require_specialist_skills = true`" in base_block
    assert "never merge PRs before required CI/status checks pass." in base_block
    assert "whole-repo = opt-in baseline" in base_block
    assert "Reviewers/repeat checkers are read-only (no shell)" in base_block
    assert "`git diff --stat`" in base_block
    assert "`git diff <default_branch>..HEAD`" in base_block
    assert "grep/file-list outputs upfront" in base_block
    assert "never ask them to inspect `.git/` or run git/grep commands" in base_block

    # Every configurable setting across all sections is referenced generically by key
    for key_ref in (
        "profile",
        "orchestration_mode",
        "require_specialist_skills",
        LOCAL_CONFIG_FILENAME,
        "skills_mode",
        "recommended_specialist_catalog",
        "git.default_branch",
        "git.delivery_mode",
        "git.merge_strategy",
        "git.blocked_staged_globs",
        "hygiene.min_free_disk_gb",
        "hygiene.disk_check_path",
        "hygiene.max_followups_before_checkin",
        "hygiene.allow_overnight_loops",
        "bar.real_cases_only",
        "bar.no_test_figures_in_docs",
        "bar.require_tests_doc_parity",
        "bar.protected_files",
        "bar.exempt_review_files",
        "docs.intent",
        "docs.how_it_works",
        "docs.tests",
        "docs.findings",
        "docs.nits_dir",
        "docs.timezone",
        "docs.clock_format",
        "tests.roots",
        "tests.check_doc_readers",
        "tests.ignore_globs",
    ):
        assert key_ref in base_block, f"missing config pointer {key_ref!r}"

    # No concrete default values are baked into the managed rules block
    default_disk_label = f"{base_cfg.hygiene.min_free_disk_gb:g} GB"
    for literal in (
        default_disk_label,
        DEFAULT_SPECIALIST_CATALOG,
        "`main`",
        "`no-ff`",
        "`standard`",
        "`light`",
        "`strict`",
        "`auto`",
        "`subagents`",
        "single-agent",
        "pull-request",
        "direct-merge",
        "docs/intent.md",
        "docs/how-it-works.md",
        "docs/tests.md",
        "docs/findings.md",
        "docs/nits",
        "`12h`",
        ".env.*",
    ):
        assert literal not in base_block, f"unexpected baked literal {literal!r}"

    # Any custom config produces byte-for-byte identical config-pointer rules and scaffolds
    custom_cfg = WorkflowConfig(
        recommended_specialist_catalog="",
        git=GitConfig(
            default_branch="trunk",
            merge_strategy="squash",
            blocked_staged_globs=["*.secret"],
        ),
        hygiene=HygieneConfig(
            min_free_disk_gb=0.0,
            disk_check_path="/var/tmp",
            max_followups_before_checkin=5,
            allow_overnight_loops=True,
        ),
        bar=BarConfig(
            real_cases_only=True,
            no_test_figures_in_docs=False,
            require_tests_doc_parity=False,
            protected_files=["docs/custom-intent.md"],
            exempt_review_files=["docs/log.md"],
        ),
        docs=DocsConfig(
            intent="docs/custom-intent.md",
            how_it_works="docs/arch.md",
            tests="docs/spec.md",
            findings="docs/log.md",
            nits_dir="docs/polish",
            timezone="America/Chicago",
            clock_format="24h",
        ),
        tests=TestsConfig(roots=["spec"], check_doc_readers=False, ignore_globs=["**/gen/**"]),
    )
    custom_block = render_rules_block(custom_cfg)
    assert custom_block == base_block
    for custom_val in ("trunk", "squash", "America/Chicago", "24h", "docs/polish", "docs/custom-intent.md"):
        assert custom_val not in custom_block

    assert render_tests_scaffold(custom_cfg) == render_tests_scaffold(base_cfg)
    assert render_findings_scaffold(custom_cfg) == render_findings_scaffold(base_cfg)
    assert render_findings_dir_readme(custom_cfg) == render_findings_dir_readme(base_cfg)
    assert scaffold_nits_readme(custom_cfg) == scaffold_nits_readme(base_cfg)
    assert "[stewardkit.tests].roots" in render_tests_scaffold(custom_cfg)
    assert "[stewardkit.git].default_branch" in render_findings_scaffold(custom_cfg)
    findings_dir_doc = render_findings_dir_readme(custom_cfg)
    for pointer in (
        "[stewardkit.docs].findings",
        "[stewardkit.bar].exempt_review_files",
        "[stewardkit.docs].timezone",
        "[stewardkit.docs].clock_format",
        "[stewardkit.git].default_branch",
        "<branch-slug>.md",
        "## Per-Branch Template",
    ):
        assert pointer in findings_dir_doc
    for baked in ("trunk", "America/Chicago", "24h", "docs/findings.md", "`main`"):
        assert baked not in findings_dir_doc
    assert "[stewardkit.docs].nits_dir" in scaffold_nits_readme(custom_cfg)


def test_config_round_trips_non_bmp_unicode_and_del_character_through_toml(tmp_path: Path) -> None:
    cfg = WorkflowConfig(
        recommended_specialist_catalog="https://example.com/🚀-catalog\x7f-end",
        git=GitConfig(blocked_staged_globs=[".env", "secret-🔑-\x7f.key"]),
    )
    write_config(tmp_path, cfg)
    loaded = load_config(tmp_path)
    assert loaded == cfg
    dumped = dump_config(cfg)
    assert "🚀" in dumped
    assert "\\u007f" in dumped
    assert "\x7f" not in dumped


@pytest.mark.parametrize(
    "harness_id",
    [
        "opencode",
        "pi",
        "qwen",
        "deepseek",
        "goose",
        "hermes",
        "cursor",
        "windsurf",
        "cline",
        "roo",
        "amp",
        "kiro",
        "factory",
    ],
)
def test_repo_targets_agents_md_harnesses_solo_and_deduplicated(harness_id: str) -> None:
    solo = WorkflowConfig(harnesses=[harness_id])
    solo_targets = repo_targets(solo)
    assert [t.rel_path for t in solo_targets] == ["AGENTS.md"]
    assert solo_targets[0].harnesses == (harness_id,)
    assert solo_targets[0].max_bytes is None

    combined = WorkflowConfig(harnesses=["antigravity", harness_id])
    combined_targets = repo_targets(combined)
    assert [t.rel_path for t in combined_targets] == ["AGENTS.md"]
    assert combined_targets[0].harnesses == ("antigravity", harness_id)
    assert combined_targets[0].max_bytes == ANTIGRAVITY_MAX_RULE_BYTES


def test_repo_targets_gemini_deduplicates_with_antigravity_gemini_file_and_keeps_cap() -> None:
    solo = WorkflowConfig(harnesses=["gemini"])
    solo_targets = repo_targets(solo)
    assert [t.rel_path for t in solo_targets] == ["GEMINI.md"]
    assert solo_targets[0].harnesses == ("gemini",)
    assert solo_targets[0].max_bytes is None

    separate = WorkflowConfig(harnesses=["antigravity", "gemini"], antigravity_file="AGENTS.md")
    sep_targets = repo_targets(separate)
    assert [t.rel_path for t in sep_targets] == ["AGENTS.md", "GEMINI.md"]
    assert sep_targets[0].harnesses == ("antigravity",)
    assert sep_targets[0].max_bytes == ANTIGRAVITY_MAX_RULE_BYTES
    assert sep_targets[1].harnesses == ("gemini",)
    assert sep_targets[1].max_bytes is None

    shared = WorkflowConfig(harnesses=["antigravity", "gemini"], antigravity_file="GEMINI.md")
    shared_targets = repo_targets(shared)
    assert [t.rel_path for t in shared_targets] == ["GEMINI.md"]
    assert shared_targets[0].harnesses == ("antigravity", "gemini")
    assert shared_targets[0].max_bytes == ANTIGRAVITY_MAX_RULE_BYTES

    # Reverse order exercises the `existing_max is None` cap-merge branch directly
    shared_rev = WorkflowConfig(harnesses=["gemini", "antigravity"], antigravity_file="GEMINI.md")
    shared_rev_targets = repo_targets(shared_rev)
    assert [t.rel_path for t in shared_rev_targets] == ["GEMINI.md"]
    assert shared_rev_targets[0].harnesses == ("gemini", "antigravity")
    assert shared_rev_targets[0].max_bytes == ANTIGRAVITY_MAX_RULE_BYTES


def test_detect_and_resolve_local_timezone_falls_back_to_utc(tmp_path: Path) -> None:
    missing_lt = tmp_path / "no-localtime"

    # 1. TZ env var detection (bare and with leading colon)
    assert detect_local_timezone(env={"TZ": "America/New_York"}, localtime_path=missing_lt) == (
        "America/New_York"
    )
    assert detect_local_timezone(env={"TZ": ":America/Chicago"}, localtime_path=missing_lt) == (
        "America/Chicago"
    )

    # 2. /etc/localtime symlink under .../zoneinfo/<IANA> and macOS zoneinfo.default/<IANA>
    zone_target = tmp_path / "share" / "zoneinfo" / "Europe" / "London"
    zone_target.parent.mkdir(parents=True)
    zone_target.write_bytes(b"TZif2")
    localtime_link = tmp_path / "localtime"
    localtime_link.symlink_to(zone_target)

    assert detect_local_timezone(env={}, localtime_path=localtime_link) == "Europe/London"
    assert detect_local_timezone(env={"TZ": "Invalid/Zone"}, localtime_path=localtime_link) == (
        "Europe/London"
    )

    macos_zone_target = tmp_path / "share" / "zoneinfo.default" / "America" / "Denver"
    macos_zone_target.parent.mkdir(parents=True)
    macos_zone_target.write_bytes(b"TZif2")
    macos_localtime_link = tmp_path / "macos_localtime"
    macos_localtime_link.symlink_to(macos_zone_target)
    assert detect_local_timezone(env={}, localtime_path=macos_localtime_link) == "America/Denver"

    # 3. Unresolvable TZ, missing, plain, broken, or cyclic symlinks fall back cleanly to UTC
    assert detect_local_timezone(env={}, localtime_path=missing_lt) == "UTC"
    assert detect_local_timezone(env={"TZ": "Invalid/Zone"}, localtime_path=missing_lt) == "UTC"
    plain_file = tmp_path / "plain_localtime"
    plain_file.write_bytes(b"TZif2")
    assert detect_local_timezone(env={}, localtime_path=plain_file) == "UTC"

    broken_link = tmp_path / "broken_localtime"
    broken_link.symlink_to(tmp_path / "does_not_exist")
    assert detect_local_timezone(env={}, localtime_path=broken_link) == "UTC"

    loop_a = tmp_path / "loop_a"
    loop_b = tmp_path / "loop_b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)
    assert detect_local_timezone(env={}, localtime_path=loop_a) == "UTC"

    # 4. resolve_timezone resolves "local", passes through explicit IANA zones, and rejects invalid
    assert resolve_timezone("local", env={"TZ": ":America/Chicago"}, localtime_path=missing_lt) == (
        "America/Chicago"
    )
    assert resolve_timezone("local", env={}, localtime_path=missing_lt) == "UTC"
    assert resolve_timezone("Asia/Tokyo", env={"TZ": "America/New_York"}) == "Asia/Tokyo"
    with pytest.raises(ConfigError):
        resolve_timezone("Mars/Olympus")


def test_nits_dir_config_validation_exempt_default_and_rules_block_budget(tmp_path: Path) -> None:
    default_cfg = WorkflowConfig()
    assert default_cfg.docs.nits_dir == "docs/nits"
    assert default_cfg.bar.exempt_review_files == ["docs/findings.md", "docs/nits"]

    # Empty string disables nits_dir and round-trips cleanly through TOML
    disabled_cfg = WorkflowConfig(docs=DocsConfig(nits_dir=""))
    write_config(tmp_path, disabled_cfg)
    assert load_config(tmp_path).docs.nits_dir == ""

    # Redundant ./ and trailing / normalize cleanly; dot-only, traversal, and absolute paths fail
    assert DocsConfig(nits_dir="./docs/nits/").nits_dir == "docs/nits"
    assert DocsConfig(nits_dir="docs/./nits/").nits_dir == "docs/nits"
    assert DocsConfig(intent="./docs/intent.md").intent == "docs/intent.md"
    for bad_dot in (".", "./", "./."):
        with pytest.raises(ConfigError):
            DocsConfig(nits_dir=bad_dot)
        with pytest.raises(ConfigError):
            DocsConfig(intent=bad_dot)
        with pytest.raises(ConfigError):
            BarConfig(exempt_review_files=[bad_dot])
    for forbidden_exempt in (
        ".stewardkit.toml",
        "./.stewardkit.toml",
        ".stewardkit.toml/",
        ".STEWARDKIT.TOML",
        ".stewardkit.local.toml",
        "packages/sub/.stewardkit.toml",
        "packages/sub/.STEWARDKIT.LOCAL.TOML",
        r"packages\sub\.stewardkit.toml",
    ):
        with pytest.raises(ConfigError, match="bar.exempt_review_files cannot exempt"):
            BarConfig(exempt_review_files=[forbidden_exempt])
    bad_exempt_dir = tmp_path / "self_exempt_cfg"
    bad_exempt_dir.mkdir()
    (bad_exempt_dir / CONFIG_FILENAME).write_text(
        '[stewardkit]\n[stewardkit.bar]\nexempt_review_files = [".stewardkit.toml"]\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="bar.exempt_review_files cannot exempt"):
        load_config(bad_exempt_dir, include_user=False)
    bad_derived_dir = tmp_path / "self_exempt_derived_cfg"
    bad_derived_dir.mkdir()
    (bad_derived_dir / CONFIG_FILENAME).write_text(
        '[stewardkit]\n[stewardkit.docs]\nfindings = ".stewardkit.toml"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="bar.exempt_review_files cannot exempt"):
        load_config(bad_derived_dir, include_user=False)
    with pytest.raises(ConfigError):
        DocsConfig(nits_dir="../outside")
    with pytest.raises(ConfigError):
        DocsConfig(nits_dir="/tmp/nits")

    # load_config derives omitted bar.exempt_review_files from configured docs.findings & docs.nits_dir
    disabled_dir = tmp_path / "omitted_disabled"
    disabled_dir.mkdir()
    (disabled_dir / CONFIG_FILENAME).write_text(
        '[stewardkit]\n[stewardkit.docs]\nnits_dir = ""\n',
        encoding="utf-8",
    )
    loaded_disabled = load_config(disabled_dir)
    assert loaded_disabled.docs.nits_dir == ""
    assert loaded_disabled.bar.exempt_review_files == ["docs/findings.md"]

    custom_dir = tmp_path / "omitted_custom"
    custom_dir.mkdir()
    (custom_dir / CONFIG_FILENAME).write_text(
        '[stewardkit]\n[stewardkit.docs]\nfindings = "docs/log.md"\nnits_dir = "./docs/polish/"\n',
        encoding="utf-8",
    )
    loaded_custom = load_config(custom_dir)
    assert loaded_custom.docs.nits_dir == "docs/polish"
    assert loaded_custom.bar.exempt_review_files == ["docs/log.md", "docs/polish"]

    # Rules block references docs.nits_dir generically regardless of nits_dir/real_cases_only and stays < 3,500 bytes
    for real_cases in (False, True):
        cfg_on = WorkflowConfig(
            bar=BarConfig(real_cases_only=real_cases),
            docs=DocsConfig(nits_dir="docs/nits"),
        )
        block_on = render_rules_block(cfg_on)
        assert "docs.nits_dir" in block_on
        assert "<nits_dir>/<category>.md" in block_on
        assert "docs/nits" not in block_on
        assert len(upsert_managed_block(None, block_on).encode("utf-8")) < 3500

        cfg_off = WorkflowConfig(
            bar=BarConfig(real_cases_only=real_cases),
            docs=DocsConfig(nits_dir=""),
        )
        block_off = render_rules_block(cfg_off)
        assert block_off == block_on
        assert len(upsert_managed_block(None, block_off).encode("utf-8")) < 3500


def test_workflow_profiles_apply_defaults_and_honor_explicit_toml_overrides(
    tmp_path: Path,
) -> None:
    # Default WorkflowConfig matches "standard" profile exactly
    default_cfg = WorkflowConfig()
    std_cfg = default_config_for_profile("standard")
    assert default_cfg == std_cfg
    assert WorkflowConfig.for_profile("standard") == std_cfg
    assert std_cfg.profile == "standard"
    assert std_cfg.orchestration_mode == "auto"
    assert std_cfg.git.delivery_mode == "pull-request"
    assert std_cfg.bar.require_tests_doc_parity is False
    assert std_cfg.bar.no_test_figures_in_docs is True
    assert std_cfg.bar.real_cases_only is False
    assert std_cfg.hygiene.max_followups_before_checkin == 2
    assert std_cfg.hygiene.allow_overnight_loops is False

    light_cfg = WorkflowConfig.for_profile("light")
    assert light_cfg.profile == "light"
    assert light_cfg.orchestration_mode == "auto"
    assert light_cfg.git.delivery_mode == "direct-merge"
    assert light_cfg.bar.require_tests_doc_parity is False
    assert light_cfg.bar.no_test_figures_in_docs is False
    assert light_cfg.bar.real_cases_only is False
    assert light_cfg.hygiene.max_followups_before_checkin == 0
    assert light_cfg.hygiene.allow_overnight_loops is False

    strict_cfg = WorkflowConfig.for_profile("strict")
    assert strict_cfg.profile == "strict"
    assert strict_cfg.orchestration_mode == "subagents"
    assert strict_cfg.git.delivery_mode == "pull-request"
    assert strict_cfg.bar.require_tests_doc_parity is True
    assert strict_cfg.bar.no_test_figures_in_docs is True
    assert strict_cfg.bar.real_cases_only is False
    assert strict_cfg.hygiene.max_followups_before_checkin == 2
    assert strict_cfg.hygiene.allow_overnight_loops is False

    with pytest.raises(ConfigError):
        default_config_for_profile("nonexistent")

    # Minimal TOML with only profile applies all profile defaults
    for name, expected in (("light", light_cfg), ("standard", std_cfg), ("strict", strict_cfg)):
        repo = tmp_path / f"prof_{name}"
        repo.mkdir()
        (repo / CONFIG_FILENAME).write_text(f'[stewardkit]\nprofile = "{name}"\n', encoding="utf-8")
        assert load_config(repo) == expected

    # Explicit keys in .stewardkit.toml always override profile defaults
    override_repo = tmp_path / "strict_override"
    override_repo.mkdir()
    (override_repo / CONFIG_FILENAME).write_text(
        "[stewardkit]\n"
        'profile = "strict"\n'
        'orchestration_mode = "auto"\n'
        "[stewardkit.git]\n"
        'delivery_mode = "direct-merge"\n'
        "[stewardkit.bar]\n"
        "require_tests_doc_parity = false\n"
        "no_test_figures_in_docs = false\n"
        "real_cases_only = true\n"
        "[stewardkit.hygiene]\n"
        "max_followups_before_checkin = 5\n"
        "allow_overnight_loops = true\n",
        encoding="utf-8",
    )
    loaded = load_config(override_repo)
    assert loaded.profile == "strict"
    assert loaded.orchestration_mode == "auto"
    assert loaded.git.delivery_mode == "direct-merge"
    assert loaded.bar.require_tests_doc_parity is False
    assert loaded.bar.no_test_figures_in_docs is False
    assert loaded.bar.real_cases_only is True
    assert loaded.hygiene.max_followups_before_checkin == 5
    assert loaded.hygiene.allow_overnight_loops is True


def test_local_config_overrides_allowlist_precedence_and_include_local_flag(
    tmp_path: Path,
) -> None:
    write_config(tmp_path, WorkflowConfig.for_profile("strict"))

    # Empty / comment-only local config is valid with zero active overrides
    local_file = tmp_path / LOCAL_CONFIG_FILENAME
    local_file.write_text("# Personal overrides go here\n", encoding="utf-8")
    empty_loaded = load_config(tmp_path)
    assert empty_loaded.local_overrides == []

    # All 7 allowlisted personal/machine keys override shared config
    local_file.write_text(
        "[stewardkit]\n"
        'orchestration_mode = "single-agent"\n'
        'recommended_specialist_catalog = ""\n'
        "[stewardkit.docs]\n"
        'timezone = "America/Chicago"\n'
        'clock_format = "24h"\n'
        "[stewardkit.hygiene]\n"
        "min_free_disk_gb = 12.0\n"
        'disk_check_path = "/tmp"\n'
        "allow_overnight_loops = true\n",
        encoding="utf-8",
    )
    merged = load_config(tmp_path)
    assert merged.profile == "strict"
    assert merged.orchestration_mode == "single-agent"
    assert merged.recommended_specialist_catalog == ""
    assert merged.docs.timezone == "America/Chicago"
    assert merged.docs.clock_format == "24h"
    assert merged.hygiene.min_free_disk_gb == 12.0
    assert merged.hygiene.disk_check_path == "/tmp"
    assert merged.hygiene.allow_overnight_loops is True
    assert merged.local_overrides == [
        "orchestration_mode",
        "recommended_specialist_catalog",
        "docs.timezone",
        "docs.clock_format",
        "hygiene.min_free_disk_gb",
        "hygiene.disk_check_path",
        "hygiene.allow_overnight_loops",
    ]
    assert "local_overrides" not in dump_config(merged)

    # include_local=False ignores .stewardkit.local.toml completely
    shared_only = load_config(tmp_path, include_local=False)
    assert shared_only.orchestration_mode == "subagents"
    assert shared_only.docs.timezone == "local"
    assert shared_only.hygiene.min_free_disk_gb == 5.0
    assert shared_only.local_overrides == []

    # Invalid values for allowlisted keys raise ConfigError
    for bad_local in (
        '[stewardkit]\norchestration_mode = "bad"\n',
        '[stewardkit.docs]\ntimezone = "Mars/Olympus"\n',
        '[stewardkit.docs]\nclock_format = "99h"\n',
        "[stewardkit.hygiene]\nmin_free_disk_gb = -1.0\n",
    ):
        local_file.write_text(bad_local, encoding="utf-8")
        with pytest.raises(ConfigError):
            load_config(tmp_path)


def test_local_config_rejects_every_locked_key_table_unknown_key_and_bad_file(
    tmp_path: Path,
) -> None:
    write_config(tmp_path, WorkflowConfig())
    local_file = tmp_path / LOCAL_CONFIG_FILENAME

    locked_cases = [
        '[stewardkit]\nprofile = "light"\n',
        '[stewardkit]\nharnesses = ["claude"]\n',
        '[stewardkit]\nantigravity_file = "GEMINI.md"\n',
        "[stewardkit]\njunie_legacy_guidelines = true\n",
        '[stewardkit]\ncopilot_apply_to = "src/**"\n',
        '[stewardkit]\nskills_mode = "global"\n',
        "[stewardkit.bar]\n",
        "[stewardkit.bar]\nreal_cases_only = true\n",
        "[stewardkit.bar]\nrequire_tests_doc_parity = false\n",
        "[stewardkit.git]\n",
        '[stewardkit.git]\ndefault_branch = "dev"\n',
        '[stewardkit.git]\ndelivery_mode = "direct-merge"\n',
        "[stewardkit.tests]\n",
        '[stewardkit.tests]\nroots = ["spec"]\n',
        '[stewardkit.docs]\nintent = "docs/other.md"\n',
        '[stewardkit.docs]\nhow_it_works = "docs/other.md"\n',
        '[stewardkit.docs]\ntests = "docs/other.md"\n',
        '[stewardkit.docs]\nfindings = "docs/other.md"\n',
        '[stewardkit.docs]\nnits_dir = ""\n',
        "[stewardkit.hygiene]\nmax_followups_before_checkin = 9\n",
    ]
    for body in locked_cases:
        local_file.write_text(body, encoding="utf-8")
        with pytest.raises(ConfigError, match="locked"):
            load_config(tmp_path)

    unknown_or_bad_cases = [
        "not = [valid toml",
        "top_level_extra = true\n",
        'stewardkit = "not_a_table"\n',
        "[stewardkit]\nunknown_setting = true\n",
        "[stewardkit.unknown_table]\na = 1\n",
        "[stewardkit.docs]\nunknown_doc_key = true\n",
        "[stewardkit.hygiene]\nunknown_hygiene_key = true\n",
    ]
    for body in unknown_or_bad_cases:
        local_file.write_text(body, encoding="utf-8")
        with pytest.raises(ConfigError):
            load_config(tmp_path)

    # Non-file directory
    local_file.unlink()
    local_file.mkdir()
    with pytest.raises(ConfigError, match="regular file"):
        load_config(tmp_path)
    local_file.rmdir()

    # Broken symlink
    local_file.symlink_to(tmp_path / "does-not-exist.toml")
    with pytest.raises(ConfigError):
        load_config(tmp_path)
    local_file.unlink()

    # Cyclic symlink
    loop_other = tmp_path / "loop_other.toml"
    local_file.symlink_to(loop_other)
    loop_other.symlink_to(local_file)
    with pytest.raises(ConfigError):
        load_config(tmp_path)
    local_file.unlink()
    loop_other.unlink()


def test_load_config_validates_shared_config_before_applying_local_overrides(
    tmp_path: Path,
) -> None:
    shared_file = tmp_path / CONFIG_FILENAME
    local_file = tmp_path / LOCAL_CONFIG_FILENAME

    # Valid local overrides covering all 7 allowlisted keys
    local_file.write_text(
        "[stewardkit]\n"
        'orchestration_mode = "single-agent"\n'
        'recommended_specialist_catalog = ""\n'
        "[stewardkit.docs]\n"
        'timezone = "UTC"\n'
        'clock_format = "24h"\n'
        "[stewardkit.hygiene]\n"
        "min_free_disk_gb = 5.0\n"
        'disk_check_path = "/tmp"\n'
        "allow_overnight_loops = false\n",
        encoding="utf-8",
    )

    invalid_shared_cases = [
        '[stewardkit]\norchestration_mode = "bogus"\n',
        "[stewardkit]\nrecommended_specialist_catalog = 123\n",
        '[stewardkit.docs]\ntimezone = "Mars/Olympus"\n',
        '[stewardkit.docs]\nclock_format = "99h"\n',
        "[stewardkit.hygiene]\nmin_free_disk_gb = -5.0\n",
        '[stewardkit.hygiene]\nallow_overnight_loops = "yes"\n',
    ]
    for body in invalid_shared_cases:
        shared_file.write_text(body, encoding="utf-8")
        with pytest.raises(ConfigError):
            load_config(tmp_path, include_local=True)


def test_minimal_dump_config_switches_profile_and_resolve_config_with_sources_tracks_provenance(
    tmp_path: Path,
) -> None:
    std_cfg = WorkflowConfig.for_profile("standard")
    minimal = dump_config(std_cfg)
    full = dump_config(std_cfg, full=True)

    # All 8 profile-governed keys are omitted when matching profile defaults and emitted with full=True
    for key in (
        "orchestration_mode =",
        "require_specialist_skills =",
        "delivery_mode =",
        "max_followups_before_checkin =",
        "allow_overnight_loops =",
        "real_cases_only =",
        "no_test_figures_in_docs =",
        "require_tests_doc_parity =",
    ):
        assert key not in minimal
        assert key in full

    # Editing ONLY `profile` in the dumped minimal TOML immediately switches all 8 keys
    cfg_file = tmp_path / CONFIG_FILENAME
    cfg_file.write_text(minimal, encoding="utf-8")
    for target_profile in ("strict", "light", "standard"):
        edited = minimal.replace('profile = "standard"', f'profile = "{target_profile}"')
        cfg_file.write_text(edited, encoding="utf-8")
        loaded, sources = resolve_config_with_sources(tmp_path)
        expected = PROFILE_DEFAULTS[target_profile]
        assert loaded.profile == target_profile
        assert loaded.orchestration_mode == expected["orchestration_mode"]
        assert loaded.require_specialist_skills == expected["require_specialist_skills"]
        assert loaded.git.delivery_mode == expected["git.delivery_mode"]
        assert loaded.hygiene.max_followups_before_checkin == expected["hygiene.max_followups_before_checkin"]
        assert loaded.hygiene.allow_overnight_loops == expected["hygiene.allow_overnight_loops"]
        assert loaded.bar.real_cases_only == expected["bar.real_cases_only"]
        assert loaded.bar.no_test_figures_in_docs == expected["bar.no_test_figures_in_docs"]
        assert loaded.bar.require_tests_doc_parity == expected["bar.require_tests_doc_parity"]
        for pkey in expected:
            assert sources[pkey] == "profile"

    # Minimal TOML with only [stewardkit] tracks "default", "profile", "shared", and "local"
    sparse_repo = tmp_path / "sparse"
    sparse_repo.mkdir()
    (sparse_repo / CONFIG_FILENAME).write_text(
        "[stewardkit]\n"
        'profile = "strict"\n'
        "[stewardkit.git]\n"
        'default_branch = "trunk"\n',
        encoding="utf-8",
    )
    (sparse_repo / LOCAL_CONFIG_FILENAME).write_text(
        "[stewardkit]\n"
        'orchestration_mode = "single-agent"\n'
        "[stewardkit.docs]\n"
        'clock_format = "24h"\n',
        encoding="utf-8",
    )
    sparse_cfg, sparse_sources = resolve_config_with_sources(sparse_repo)
    assert sparse_cfg.orchestration_mode == "single-agent"
    assert sparse_sources["profile"] == "shared"
    assert sparse_sources["git.default_branch"] == "shared"
    assert sparse_sources["git.merge_strategy"] == "default"
    assert sparse_sources["git.delivery_mode"] == "profile"
    assert sparse_sources["bar.require_tests_doc_parity"] == "profile"
    assert sparse_sources["orchestration_mode"] == "local"
    assert sparse_sources["docs.clock_format"] == "local"


def test_assert_contained_path_and_config_io_block_symlinks_and_escapes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()

    # Normal relative and nested paths inside repo succeed
    nested = assert_contained_path(repo / "docs" / "nits" / "README.md", repo)
    assert nested == repo.resolve() / "docs" / "nits" / "README.md"

    # Traversal and external absolute paths fail
    with pytest.raises(ConfigError):
        assert_contained_path(repo / ".." / "outside" / "file.txt", repo)
    with pytest.raises(ConfigError):
        assert_contained_path(outside / "file.txt", repo)

    # Live, dangling, cyclic, and intermediate-directory symlinks fail
    real_outside = outside / "target.toml"
    real_outside.write_text("[stewardkit]\n", encoding="utf-8")

    live_link = repo / "live.toml"
    live_link.symlink_to(real_outside)
    with pytest.raises(ConfigError, match="symlink"):
        assert_contained_path(live_link, repo)

    dangling_link = repo / "dangling.toml"
    dangling_link.symlink_to(outside / "does_not_exist.toml")
    with pytest.raises(ConfigError, match="symlink"):
        assert_contained_path(dangling_link, repo)

    cyc_a = repo / "cyc_a"
    cyc_b = repo / "cyc_b"
    cyc_a.symlink_to(cyc_b)
    cyc_b.symlink_to(cyc_a)
    with pytest.raises(ConfigError, match="symlink"):
        assert_contained_path(cyc_a, repo)

    dir_link = repo / "linked_dir"
    dir_link.symlink_to(outside)
    with pytest.raises(ConfigError, match="symlink"):
        assert_contained_path(dir_link / "nested.md", repo)

    # load_config and write_config reject symlinked .stewardkit.toml and .stewardkit.local.toml
    cfg_link = repo / CONFIG_FILENAME
    cfg_link.symlink_to(real_outside)
    with pytest.raises(ConfigError, match="symlink"):
        load_config(repo)
    with pytest.raises(ConfigError, match="symlink"):
        write_config(repo, WorkflowConfig())
    assert real_outside.read_text(encoding="utf-8") == "[stewardkit]\n"
    cfg_link.unlink()

    write_config(repo, WorkflowConfig())
    local_link = repo / LOCAL_CONFIG_FILENAME
    local_link.symlink_to(real_outside)
    with pytest.raises(ConfigError, match="symlink"):
        load_config(repo)


def test_relative_repo_and_config_paths_avoid_double_prefix_and_block_symlinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "rel_repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()

    outside_shared = outside / "shared.toml"
    outside_shared.write_text('[stewardkit]\nprofile = "light"\n', encoding="utf-8")
    outside_local = outside / "local.toml"
    outside_local.write_text('[stewardkit.docs]\nclock_format = "24h"\n', encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    rel_repo = Path("rel_repo")
    rel_cfg = rel_repo / CONFIG_FILENAME

    # write_config with a relative repo path writes inside rel_repo without double-nesting
    cfg = WorkflowConfig(profile="strict")
    written = write_config(rel_repo, cfg)
    assert written == (repo / CONFIG_FILENAME).resolve()
    assert (repo / CONFIG_FILENAME).is_file()
    assert not (repo / "rel_repo").exists()

    # assert_contained_path does not double-prefix relative paths already rooted at a relative root
    assert assert_contained_path(rel_cfg, rel_repo) == (repo / CONFIG_FILENAME).resolve()
    assert assert_contained_path(Path(CONFIG_FILENAME), rel_repo) == (repo / CONFIG_FILENAME).resolve()

    # load_config, resolve_config_with_sources, apply_local_overrides, and validate_local_config
    # all work cleanly on relative repo and config-file paths
    (repo / LOCAL_CONFIG_FILENAME).write_text(
        '[stewardkit.docs]\nclock_format = "24h"\n',
        encoding="utf-8",
    )
    loaded_dir = load_config(rel_repo)
    assert loaded_dir.profile == "strict"
    assert loaded_dir.docs.clock_format == "24h"
    assert loaded_dir.local_overrides == ["docs.clock_format"]

    loaded_file = load_config(rel_cfg)
    assert loaded_file == loaded_dir

    resolved_cfg, sources = resolve_config_with_sources(rel_cfg)
    assert resolved_cfg == loaded_dir
    assert sources["docs.clock_format"] == "local"

    assert validate_local_config(rel_repo) == ["docs.clock_format"]
    assert validate_local_config(rel_cfg) == ["docs.clock_format"]
    applied_dir = apply_local_overrides(cfg, rel_repo)
    applied_file = apply_local_overrides(cfg, rel_cfg)
    assert applied_dir.docs.clock_format == "24h"
    assert applied_file.docs.clock_format == "24h"

    # Symlinked .stewardkit.local.toml MUST be blocked for every relative-path entry point
    (repo / LOCAL_CONFIG_FILENAME).unlink()
    (repo / LOCAL_CONFIG_FILENAME).symlink_to(outside_local)
    for call in (
        lambda: load_config(rel_repo),
        lambda: load_config(rel_cfg),
        lambda: resolve_config_with_sources(rel_repo),
        lambda: resolve_config_with_sources(rel_cfg),
        lambda: apply_local_overrides(cfg, rel_repo),
        lambda: apply_local_overrides(cfg, rel_cfg),
        lambda: validate_local_config(rel_repo),
        lambda: validate_local_config(rel_cfg),
    ):
        with pytest.raises(ConfigError, match="symlink"):
            call()
    (repo / LOCAL_CONFIG_FILENAME).unlink()

    # Symlinked .stewardkit.toml MUST be blocked on relative paths without touching outside targets
    (repo / CONFIG_FILENAME).unlink()
    (repo / CONFIG_FILENAME).symlink_to(outside_shared)
    for call in (
        lambda: load_config(rel_repo),
        lambda: load_config(rel_cfg),
        lambda: resolve_config_with_sources(rel_repo),
        lambda: resolve_config_with_sources(rel_cfg),
        lambda: write_config(rel_repo, cfg),
    ):
        with pytest.raises(ConfigError, match="symlink"):
            call()
    assert outside_shared.read_text(encoding="utf-8") == '[stewardkit]\nprofile = "light"\n'
    assert not (repo / "rel_repo").exists()

    # Bare filename and "." from inside the repo also reject symlinks
    monkeypatch.chdir(repo)
    with pytest.raises(ConfigError, match="symlink"):
        load_config(Path("."))
    with pytest.raises(ConfigError, match="symlink"):
        load_config(Path(CONFIG_FILENAME))


def test_atomic_write_preserves_existing_posix_mode_and_respects_umask(tmp_path: Path) -> None:
    if os.name == "nt":
        pytest.skip("POSIX permission mode behavior does not apply on Windows")

    # Replacing an existing file preserves its exact POSIX permission bits
    existing = tmp_path / "existing.txt"
    existing.write_bytes(b"v1\n")
    os.chmod(existing, 0o644)
    _atomic_write_bytes(existing, b"v2\n")
    assert existing.read_bytes() == b"v2\n"
    assert stat.S_IMODE(existing.lstat().st_mode) == 0o644

    os.chmod(existing, 0o640)
    _atomic_write_text(existing, "v3\r\n")
    assert existing.read_bytes() == b"v3\n"
    assert stat.S_IMODE(existing.lstat().st_mode) == 0o640

    os.chmod(existing, 0o600)
    _atomic_write_bytes(existing, b"v4\n")
    assert stat.S_IMODE(existing.lstat().st_mode) == 0o600

    # Creating a brand-new file applies the current process umask rather than forcing 0o600
    ref_file = tmp_path / "reference.txt"
    ref_file.write_bytes(b"ref")
    expected_umask_mode = stat.S_IMODE(ref_file.lstat().st_mode)

    new_bytes = tmp_path / "new_bytes.txt"
    _atomic_write_bytes(new_bytes, b"hello")
    assert stat.S_IMODE(new_bytes.lstat().st_mode) == expected_umask_mode

    new_text = tmp_path / "new_text.txt"
    _atomic_write_text(new_text, "hello\r\n")
    assert new_text.read_bytes() == b"hello\n"
    assert stat.S_IMODE(new_text.lstat().st_mode) == expected_umask_mode


def test_anchored_windows_drive_relative_and_rooted_paths_blocked_cross_platform(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)
    (repo / "docs" / "tests.md").write_text("# Tests\n", encoding="utf-8")

    anchored_samples = ("D:foo", r"D:\foo", r"\Windows", r"\\server\share")

    # 1. _validate_rel_path rejects drive-relative, rooted, and UNC paths across config schemas
    for bad in anchored_samples:
        with pytest.raises(ConfigError):
            DocsConfig(intent=bad)
        with pytest.raises(ConfigError):
            BarConfig(protected_files=[bad])
        with pytest.raises(ConfigError):
            TestsConfig(roots=[bad])

    # 2. assert_contained_path rejects anchored paths immediately without probing is_symlink(),
    #    even when cwd is the repository root itself
    monkeypatch.chdir(repo)
    probed: list[Path] = []
    orig_is_symlink = Path.is_symlink

    def _spy_is_symlink(self: Path) -> bool:
        probed.append(self)
        return orig_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", _spy_is_symlink)
    for bad in anchored_samples:
        probed.clear()
        with pytest.raises(ConfigError, match="escapes repository root"):
            assert_contained_path(Path(bad), repo)
        assert probed == [], f"unexpected symlink probe for anchored path {bad!r}: {probed}"

    # 3. doctor._check_disk_space treats anchored paths in shared config as external WARN without probing
    disk_usage_tuple = namedtuple("_DiskUsage", ["total", "used", "free"])
    seen_disk_paths: list[Path] = []

    def _spy_disk_usage(p: Path) -> object:
        seen_disk_paths.append(p)
        return disk_usage_tuple(100 * 1024**3, 50 * 1024**3, 50 * 1024**3)

    for bad in anchored_samples:
        seen_disk_paths.clear()
        cfg = WorkflowConfig(hygiene=HygieneConfig(min_free_disk_gb=5.0, disk_check_path=bad))
        res = _check_disk_space(repo, cfg, disk_usage_fn=_spy_disk_usage)
        assert res.status == "WARN"
        assert LOCAL_CONFIG_FILENAME in res.detail
        assert seen_disk_paths == []

    # 4. test_parity rejects anchored docs_tests_path and test_roots cross-platform
    for bad in anchored_samples:
        doc_rep = check_tests_parity(repo, docs_tests_path=bad)
        assert not doc_rep.ok
        assert any("escapes repository root" in err for err in doc_rep.parse_errors)

        root_rep = check_tests_parity(repo, test_roots=[bad])
        assert not root_rep.ok
        assert any("relative path" in err for err in root_rep.parse_errors)


def test_symlinked_toml_paths_pointing_to_external_dir_never_escape_repo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    evil_repo = tmp_path / "evil_repo"
    ext_dir = tmp_path / "ext_dir"
    evil_repo.mkdir()
    ext_dir.mkdir()

    # External directory contains valid shared and local configs that must never be loaded
    write_config(ext_dir, WorkflowConfig(profile="light"))
    (ext_dir / LOCAL_CONFIG_FILENAME).write_text(
        '[stewardkit.docs]\nclock_format = "24h"\n',
        encoding="utf-8",
    )

    cfg_link = evil_repo / CONFIG_FILENAME
    custom_link = evil_repo / "custom.toml"
    local_link = evil_repo / LOCAL_CONFIG_FILENAME
    cfg_link.symlink_to(ext_dir)
    custom_link.symlink_to(ext_dir)

    base_cfg = WorkflowConfig(profile="standard")

    # Real non-symlink directory ending in .toml still resolves to contained config files
    real_toml_dir = tmp_path / "project.toml"
    real_toml_dir.mkdir()
    assert config_path_for(real_toml_dir) == real_toml_dir / CONFIG_FILENAME
    assert local_config_path_for(real_toml_dir) == real_toml_dir / LOCAL_CONFIG_FILENAME

    # Phase 1: .stewardkit.toml -> ext_dir and custom.toml -> ext_dir (no local file in evil_repo)
    monkeypatch.chdir(tmp_path)
    rel_repo = Path("evil_repo")
    for candidate_cfg, candidate_custom in (
        (cfg_link, custom_link),
        (rel_repo / CONFIG_FILENAME, rel_repo / "custom.toml"),
    ):
        assert config_path_for(candidate_cfg) == candidate_cfg
        assert config_path_for(candidate_custom) == candidate_custom
        assert local_config_path_for(candidate_cfg) == candidate_cfg.parent / LOCAL_CONFIG_FILENAME
        assert (
            local_config_path_for(candidate_custom)
            == candidate_custom.parent / LOCAL_CONFIG_FILENAME
        )

        for target in (candidate_cfg, candidate_custom):
            with pytest.raises(ConfigError, match="symlink"):
                load_config(target)
            with pytest.raises(ConfigError, match="symlink"):
                resolve_config_with_sources(target)
            # Local-config helpers stay in evil_repo and never read ext_dir/.stewardkit.local.toml
            applied = apply_local_overrides(base_cfg, target)
            assert applied == base_cfg
            assert applied.local_overrides == []
            assert validate_local_config(target) == []

    # Phase 2: .stewardkit.local.toml -> ext_dir MUST also be blocked without following ext_dir
    local_link.symlink_to(ext_dir)
    for candidate_cfg, candidate_custom, candidate_local in (
        (cfg_link, custom_link, local_link),
        (
            rel_repo / CONFIG_FILENAME,
            rel_repo / "custom.toml",
            rel_repo / LOCAL_CONFIG_FILENAME,
        ),
    ):
        assert config_path_for(candidate_local) == candidate_local
        assert local_config_path_for(candidate_local) == candidate_local

        for target in (candidate_cfg, candidate_custom, candidate_local):
            with pytest.raises(ConfigError, match="symlink"):
                load_config(target)
            with pytest.raises(ConfigError, match="symlink"):
                resolve_config_with_sources(target)
            with pytest.raises(ConfigError, match="symlink"):
                apply_local_overrides(base_cfg, target)
            with pytest.raises(ConfigError, match="symlink"):
                validate_local_config(target)

    # Bare filenames from inside evil_repo also refuse symlink-to-directory escapes
    monkeypatch.chdir(evil_repo)
    for bare in (Path(CONFIG_FILENAME), Path("custom.toml"), Path(LOCAL_CONFIG_FILENAME)):
        with pytest.raises(ConfigError, match="symlink"):
            load_config(bare)
        with pytest.raises(ConfigError, match="symlink"):
            resolve_config_with_sources(bare)
        with pytest.raises(ConfigError, match="symlink"):
            apply_local_overrides(base_cfg, bare)
        with pytest.raises(ConfigError, match="symlink"):
            validate_local_config(bare)


def test_resolve_harness_paths_honors_xdg_config_home_and_windows_appdata(tmp_path: Path) -> None:
    home = tmp_path / "home"
    xdg = tmp_path / "xdg_config"
    appdata = tmp_path / "AppData" / "Roaming"

    # 1. POSIX with absolute XDG_CONFIG_HOME overrides opencode & goose
    oc_xdg = resolve_harness_paths(
        HARNESS_SPECS["opencode"],
        home=home,
        env={"XDG_CONFIG_HOME": str(xdg)},
        platform="linux",
    )
    assert oc_xdg.global_dir == xdg / "opencode" / "skills"
    assert oc_xdg.global_rules_path == xdg / "opencode" / "AGENTS.md"
    assert oc_xdg.specialist_skill_dirs == (xdg / "opencode" / "skills",)

    goose_xdg = resolve_harness_paths(
        HARNESS_SPECS["goose"],
        home=home,
        env={"XDG_CONFIG_HOME": str(xdg)},
        platform="darwin",
    )
    assert goose_xdg.global_dir == xdg / "goose" / "skills"
    assert goose_xdg.global_rules_path == xdg / "goose" / "AGENTS.md"

    amp_xdg = resolve_harness_paths(
        HARNESS_SPECS["amp"],
        home=home,
        env={"XDG_CONFIG_HOME": str(xdg)},
        platform="linux",
    )
    assert amp_xdg.global_dir == xdg / "amp" / "skills"
    assert amp_xdg.global_rules_path == xdg / "amp" / "AGENTS.md"
    assert amp_xdg.specialist_skill_dirs == (xdg / "amp" / "skills",)

    # 2. POSIX with relative or unset XDG_CONFIG_HOME falls back to home/.config
    for env_map in ({}, {"XDG_CONFIG_HOME": "relative/xdg"}):
        oc_fb = resolve_harness_paths("opencode", home=home, env=env_map, platform="linux")
        assert oc_fb.global_dir == home.resolve() / ".config/opencode/skills"
        assert oc_fb.global_rules_path == home.resolve() / ".config/opencode/AGENTS.md"
        amp_fb = resolve_harness_paths("amp", home=home, env=env_map, platform="linux")
        assert amp_fb.global_dir == home.resolve() / ".config/amp/skills"
        assert amp_fb.global_rules_path == home.resolve() / ".config/amp/AGENTS.md"

    # 3. Windows honors %APPDATA% for goose (Block/goose/config), opencode & amp, else falls back
    goose_win = resolve_harness_paths(
        "goose",
        home=home,
        env={"APPDATA": str(appdata)},
        platform="win32",
    )
    assert goose_win.global_dir == appdata / "Block" / "goose" / "config" / "skills"
    assert goose_win.global_rules_path == appdata / "Block" / "goose" / "config" / "AGENTS.md"

    oc_win = resolve_harness_paths(
        "opencode",
        home=home,
        env={"APPDATA": str(appdata)},
        platform="win32",
    )
    assert oc_win.global_dir == appdata / "opencode" / "skills"
    assert oc_win.global_rules_path == appdata / "opencode" / "AGENTS.md"

    amp_win = resolve_harness_paths(
        "amp",
        home=home,
        env={"APPDATA": str(appdata)},
        platform="win32",
    )
    assert amp_win.global_dir == appdata / "amp" / "skills"
    assert amp_win.global_rules_path == appdata / "amp" / "AGENTS.md"

    goose_win_fb = resolve_harness_paths("goose", home=home, env={}, platform="win32")
    assert goose_win_fb.global_dir == home.resolve() / ".config/goose/skills"
    amp_win_fb = resolve_harness_paths("amp", home=home, env={}, platform="win32")
    assert amp_win_fb.global_dir == home.resolve() / ".config/amp/skills"

    # 3b. Hermes honors $HERMES_HOME on POSIX & Windows, else falls back to home/.hermes
    hermes_home = tmp_path / "custom_hermes"
    hermes_posix = resolve_harness_paths(
        HARNESS_SPECS["hermes"],
        home=home,
        env={"HERMES_HOME": str(hermes_home)},
        platform="linux",
    )
    assert hermes_posix.global_dir == hermes_home / "skills"
    assert hermes_posix.global_rules_path == hermes_home / "SOUL.md"
    assert hermes_posix.specialist_skill_dirs == (hermes_home / "skills",)

    for env_map in ({}, {"HERMES_HOME": "relative/hermes"}, {"HERMES_HOME": "/bad\x00path"}):
        hermes_fb = resolve_harness_paths("hermes", home=home, env=env_map, platform="linux")
        assert hermes_fb.global_dir == home.resolve() / ".hermes/skills"
        assert hermes_fb.global_rules_path == home.resolve() / ".hermes/SOUL.md"

    hermes_win = resolve_harness_paths(
        "hermes",
        home=home,
        env={"HERMES_HOME": str(appdata / "hermes")},
        platform="win32",
    )
    assert hermes_win.global_dir == appdata / "hermes" / "skills"
    assert hermes_win.global_rules_path == appdata / "hermes" / "SOUL.md"
    hermes_win_fb = resolve_harness_paths("hermes", home=home, env={}, platform="win32")
    assert hermes_win_fb.global_dir == home.resolve() / ".hermes/skills"

    # 4. Specialist skill dirs are derived cleanly for plugin and multi-root harnesses
    ag_paths = resolve_harness_paths("antigravity", home=home, env={}, platform="linux")
    assert ag_paths.global_dir == home.resolve() / ".gemini/config/plugins/stewardkit"
    assert ag_paths.specialist_skill_dirs == (home.resolve() / ".gemini/config/skills",)

    codex_paths = resolve_harness_paths("codex", home=home, env={}, platform="linux")
    assert codex_paths.specialist_skill_dirs == (
        home.resolve() / ".agents/skills",
        home.resolve() / ".codex/skills",
    )

    windsurf_paths = resolve_harness_paths("windsurf", home=home, env={}, platform="linux")
    assert windsurf_paths.global_dir == home.resolve() / ".codeium/windsurf/skills"
    assert windsurf_paths.global_alt_dir == home.resolve() / ".windsurf/skills"
    assert windsurf_paths.global_rules_path == (
        home.resolve() / ".codeium/windsurf/memories/global_rules.md"
    )
    assert windsurf_paths.specialist_skill_dirs == (
        home.resolve() / ".codeium/windsurf/skills",
        home.resolve() / ".windsurf/skills",
    )


def test_resolve_harness_paths_contains_ambient_env_inside_custom_home_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    custom_home = tmp_path / "sandbox_home"
    custom_home.mkdir()
    outside_xdg = tmp_path / "dotfiles" / "xdg"
    outside_appdata = tmp_path / "redirected" / "AppData" / "Roaming"
    outside_hermes = tmp_path / "redirected" / "hermes_home"

    # 1. External ambient XDG_CONFIG_HOME / HERMES_HOME is ignored when custom home is supplied (env=None)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(outside_xdg))
    monkeypatch.setenv("HERMES_HOME", str(outside_hermes))
    for harness in ("opencode", "goose", "amp"):
        resolved = resolve_harness_paths(harness, home=custom_home, platform="linux")
        assert resolved.global_dir == custom_home.resolve() / ".config" / harness / "skills"
        assert resolved.global_rules_path == custom_home.resolve() / ".config" / harness / "AGENTS.md"
    hermes_ext = resolve_harness_paths("hermes", home=custom_home, platform="linux")
    assert hermes_ext.global_dir == custom_home.resolve() / ".hermes/skills"
    assert hermes_ext.global_rules_path == custom_home.resolve() / ".hermes/SOUL.md"

    # 2. External ambient APPDATA / HERMES_HOME is ignored on Windows when custom home is supplied (env=None)
    monkeypatch.setenv("APPDATA", str(outside_appdata))
    for harness in ("opencode", "goose", "amp"):
        resolved = resolve_harness_paths(harness, home=custom_home, platform="win32")
        assert resolved.global_dir == custom_home.resolve() / ".config" / harness / "skills"
        assert resolved.global_rules_path == custom_home.resolve() / ".config" / harness / "AGENTS.md"
    hermes_ext_win = resolve_harness_paths("hermes", home=custom_home, platform="win32")
    assert hermes_ext_win.global_dir == custom_home.resolve() / ".hermes/skills"
    assert hermes_ext_win.global_rules_path == custom_home.resolve() / ".hermes/SOUL.md"

    # 3. Symlink inside custom_home pointing outside custom_home (or cyclic symlink) is also ignored
    escaping_link = custom_home / "xdg_link"
    escaping_link.symlink_to(outside_xdg)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(escaping_link))
    esc_resolved = resolve_harness_paths("opencode", home=custom_home, platform="linux")
    assert esc_resolved.global_dir == custom_home.resolve() / ".config/opencode/skills"
    esc_amp = resolve_harness_paths("amp", home=custom_home, platform="linux")
    assert esc_amp.global_dir == custom_home.resolve() / ".config/amp/skills"

    hermes_escaping_link = custom_home / "hermes_link"
    hermes_escaping_link.symlink_to(outside_hermes)
    monkeypatch.setenv("HERMES_HOME", str(hermes_escaping_link))
    esc_hermes = resolve_harness_paths("hermes", home=custom_home, platform="linux")
    assert esc_hermes.global_dir == custom_home.resolve() / ".hermes/skills"
    assert esc_hermes.global_rules_path == custom_home.resolve() / ".hermes/SOUL.md"

    cyc_a = custom_home / "cyc_a"
    cyc_b = custom_home / "cyc_b"
    cyc_a.symlink_to(cyc_b)
    cyc_b.symlink_to(cyc_a)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(cyc_a))
    cyc_resolved = resolve_harness_paths("goose", home=custom_home, platform="linux")
    assert cyc_resolved.global_dir == custom_home.resolve() / ".config/goose/skills"
    cyc_amp = resolve_harness_paths("amp", home=custom_home, platform="linux")
    assert cyc_amp.global_dir == custom_home.resolve() / ".config/amp/skills"

    monkeypatch.setenv("HERMES_HOME", str(cyc_a))
    hermes_cyc = resolve_harness_paths("hermes", home=custom_home, platform="linux")
    assert hermes_cyc.global_dir == custom_home.resolve() / ".hermes/skills"

    # 4. Ambient XDG_CONFIG_HOME / APPDATA / HERMES_HOME strictly inside custom_home IS honored
    inside_xdg = custom_home / "custom_xdg"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(inside_xdg))
    in_resolved = resolve_harness_paths("opencode", home=custom_home, platform="linux")
    assert in_resolved.global_dir == inside_xdg / "opencode" / "skills"
    in_amp = resolve_harness_paths("amp", home=custom_home, platform="linux")
    assert in_amp.global_dir == inside_xdg / "amp" / "skills"

    inside_appdata = custom_home / "Roaming"
    monkeypatch.setenv("APPDATA", str(inside_appdata))
    in_win = resolve_harness_paths("goose", home=custom_home, platform="win32")
    assert in_win.global_dir == inside_appdata / "Block" / "goose" / "config" / "skills"
    in_amp_win = resolve_harness_paths("amp", home=custom_home, platform="win32")
    assert in_amp_win.global_dir == inside_appdata / "amp" / "skills"

    inside_hermes = custom_home / "my_hermes"
    monkeypatch.setenv("HERMES_HOME", str(inside_hermes))
    in_hermes = resolve_harness_paths("hermes", home=custom_home, platform="linux")
    assert in_hermes.global_dir == inside_hermes / "skills"
    assert in_hermes.global_rules_path == inside_hermes / "SOUL.md"

    # 5. Explicitly passed env mapping is always honored even when pointing outside custom_home
    explicit_xdg = resolve_harness_paths(
        "opencode",
        home=custom_home,
        env={"XDG_CONFIG_HOME": str(outside_xdg)},
        platform="linux",
    )
    assert explicit_xdg.global_dir == outside_xdg / "opencode" / "skills"
    explicit_amp = resolve_harness_paths(
        "amp",
        home=custom_home,
        env={"XDG_CONFIG_HOME": str(outside_xdg)},
        platform="linux",
    )
    assert explicit_amp.global_dir == outside_xdg / "amp" / "skills"

    explicit_win = resolve_harness_paths(
        "goose",
        home=custom_home,
        env={"APPDATA": str(outside_appdata)},
        platform="win32",
    )
    assert explicit_win.global_dir == outside_appdata / "Block" / "goose" / "config" / "skills"

    explicit_hermes = resolve_harness_paths(
        "hermes",
        home=custom_home,
        env={"HERMES_HOME": str(outside_hermes)},
        platform="linux",
    )
    assert explicit_hermes.global_dir == outside_hermes / "skills"
    assert explicit_hermes.global_rules_path == outside_hermes / "SOUL.md"


def test_schema_version_validation_forward_compatibility_warnings_and_local_lock(
    tmp_path: Path,
) -> None:
    assert CURRENT_SCHEMA_VERSION == 1
    cfg = WorkflowConfig()
    assert cfg.schema_version == 1
    assert cfg.config_warnings == []
    dumped = dump_config(cfg)
    assert "schema_version = 1\n" in dumped
    assert "config_warnings" not in dumped

    # Reject non-int, bool, or < 1 schema_version
    for bad_sv in ("schema_version = 0", "schema_version = -2", "schema_version = true", 'schema_version = "2"', "schema_version = 1.5"):
        bad_dir = tmp_path / f"bad_{abs(hash(bad_sv))}"
        bad_dir.mkdir()
        (bad_dir / CONFIG_FILENAME).write_text(f"[stewardkit]\n{bad_sv}\n", encoding="utf-8")
        with pytest.raises(ConfigError, match="schema_version"):
            load_config(bad_dir)

    # schema_version is locked to shared config and rejected in .stewardkit.local.toml
    lock_dir = tmp_path / "lock_dir"
    lock_dir.mkdir()
    write_config(lock_dir, WorkflowConfig())
    (lock_dir / LOCAL_CONFIG_FILENAME).write_text("[stewardkit]\nschema_version = 2\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="locked"):
        load_config(lock_dir)

    # schema_version = 1 keeps strict unknown key rejection
    strict_v1 = tmp_path / "strict_v1"
    strict_v1.mkdir()
    (strict_v1 / CONFIG_FILENAME).write_text(
        "[stewardkit]\nschema_version = 1\nfuture_knob = true\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="unknown"):
        load_config(strict_v1)

    # schema_version = 2 records forward-compat warnings for unknown keys/tables while loading known keys
    future_v2 = tmp_path / "future_v2"
    future_v2.mkdir()
    (future_v2 / CONFIG_FILENAME).write_text(
        "top_level_future = 1\n"
        "[stewardkit]\n"
        "schema_version = 2\n"
        'profile = "strict"\n'
        'future_root_knob = "v2"\n'
        "[stewardkit.future_table]\n"
        "x = 1\n"
        "[stewardkit.git]\n"
        'default_branch = "trunk"\n'
        "future_git_opt = true\n",
        encoding="utf-8",
    )
    (future_v2 / LOCAL_CONFIG_FILENAME).write_text(
        '[stewardkit.docs]\nclock_format = "24h"\n',
        encoding="utf-8",
    )
    loaded_v2, sources_v2 = resolve_config_with_sources(future_v2)
    assert loaded_v2.schema_version == 2
    assert loaded_v2.profile == "strict"
    assert loaded_v2.git.default_branch == "trunk"
    assert loaded_v2.docs.clock_format == "24h"
    assert sources_v2["schema_version"] == "shared"
    joined_warnings = "\n".join(loaded_v2.config_warnings)
    assert "schema_version = 2" in joined_warnings
    assert "top_level_future" in joined_warnings
    assert "future_root_knob" in joined_warnings
    assert "future_table" in joined_warnings
    assert "future_git_opt" in joined_warnings
    assert "config_warnings" not in dump_config(loaded_v2)


def test_find_repo_root_walks_up_to_config_and_stops_at_git_boundary(tmp_path: Path) -> None:
    # 1. Walks up from nested directory and file path to nearest .stewardkit.toml
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    write_config(repo, WorkflowConfig())
    deep_file = repo / "src" / "pkg" / "mod.py"
    deep_file.parent.mkdir(parents=True)
    deep_file.write_text("# mod\n", encoding="utf-8")

    assert find_repo_root(deep_file.parent) == repo.resolve()
    assert find_repo_root(deep_file) == repo.resolve()

    # 2. Stops at inner .git directory boundary and never escapes to parent .stewardkit.toml
    inner_dir_git = repo / "sub_git"
    (inner_dir_git / ".git").mkdir(parents=True)
    inner_nested = inner_dir_git / "a" / "b"
    inner_nested.mkdir(parents=True)
    assert find_repo_root(inner_nested) == inner_nested.resolve()

    # 3. Stops at .git file boundary (worktrees / submodules)
    inner_wt = repo / "worktree"
    inner_wt.mkdir()
    (inner_wt / ".git").write_text("gitdir: ../.git/worktrees/wt\n", encoding="utf-8")
    wt_nested = inner_wt / "pkg"
    wt_nested.mkdir()
    assert find_repo_root(wt_nested) == wt_nested.resolve()

    # 4. Symlinked .stewardkit.toml file argument stays in repo (does not follow outside)
    outside = tmp_path / "outside"
    outside.mkdir()
    ext_toml = outside / "ext.toml"
    ext_toml.write_text("[stewardkit]\n", encoding="utf-8")
    sym_repo = tmp_path / "sym_repo"
    sym_repo.mkdir()
    sym_cfg = sym_repo / CONFIG_FILENAME
    sym_cfg.symlink_to(ext_toml)
    assert find_repo_root(sym_cfg) == sym_repo.resolve()

    # Symlinked .stewardkit.toml pointing to an external directory also stays in repo
    dir_cfg_repo = tmp_path / "dir_cfg_repo"
    dir_cfg_repo.mkdir()
    dir_cfg = dir_cfg_repo / CONFIG_FILENAME
    dir_cfg.symlink_to(outside)
    assert find_repo_root(dir_cfg) == dir_cfg_repo.resolve()

    # 5. Nonexistent paths and dangling non-config symlinks NEVER walk up to parent repo
    typo_path = repo / "nonexistent_typo"
    assert find_repo_root(typo_path) == typo_path.resolve()
    assert find_repo_root(typo_path / "nested") == (typo_path / "nested").resolve()

    broken_link = repo / "broken_symlink"
    broken_link.symlink_to(tmp_path / "missing_symlink_target")
    resolved_broken = find_repo_root(broken_link)
    assert resolved_broken != repo.resolve()
    assert not resolved_broken.exists()

    # 6. Dangling config symlinks stay anchored in their repository directory
    dangling_cfg_repo = tmp_path / "dangling_cfg_repo"
    dangling_cfg_repo.mkdir()
    dangling_cfg = dangling_cfg_repo / CONFIG_FILENAME
    dangling_cfg.symlink_to(tmp_path / "missing.toml")
    assert find_repo_root(dangling_cfg) == dangling_cfg_repo.resolve()

    dangling_local = dangling_cfg_repo / LOCAL_CONFIG_FILENAME
    dangling_local.symlink_to(tmp_path / "missing.local.toml")
    assert find_repo_root(dangling_local) == dangling_cfg_repo.resolve()


def test_detect_installed_harnesses_respects_xdg_appdata_and_never_creates_dirs(
    tmp_path: Path,
) -> None:
    empty_home = tmp_path / "empty"
    empty_home.mkdir()
    assert detect_installed_harnesses(home=empty_home, env={}, platform="linux") == []
    assert list(empty_home.iterdir()) == []

    home = tmp_path / "populated"
    xdg = tmp_path / "xdg"
    appdata = tmp_path / "appdata"
    hermes_custom = tmp_path / "hermes_custom"
    for d in (
        home / ".gemini" / "config",
        home / ".codex",
        home / ".pi",
        home / ".dsh",
        home / ".cursor",
        home / ".cline",
        home / ".roo",
        home / ".kiro",
        home / ".factory",
        xdg / "opencode",
        xdg / "amp",
        appdata / "Block" / "goose" / "config",
        appdata / "amp",
        hermes_custom,
    ):
        d.mkdir(parents=True)

    # Broken symlink for ~/.claude is safely ignored
    (home / ".claude").symlink_to(tmp_path / "nonexistent_claude")

    linux_detected = detect_installed_harnesses(
        home=home,
        env={"XDG_CONFIG_HOME": str(xdg), "HERMES_HOME": str(hermes_custom)},
        platform="linux",
    )
    assert linux_detected == [
        "antigravity",
        "codex",
        "opencode",
        "pi",
        "deepseek",
        "hermes",
        "cursor",
        "cline",
        "roo",
        "amp",
        "kiro",
        "factory",
    ]

    win_detected = detect_installed_harnesses(
        home=home,
        env={"APPDATA": str(appdata)},
        platform="win32",
    )
    assert win_detected == [
        "antigravity",
        "codex",
        "pi",
        "deepseek",
        "goose",
        "cursor",
        "cline",
        "roo",
        "amp",
        "kiro",
        "factory",
    ]

    win_hermes_detected = detect_installed_harnesses(
        home=home,
        env={"APPDATA": str(appdata), "HERMES_HOME": str(hermes_custom)},
        platform="win32",
    )
    assert "hermes" in win_hermes_detected


def test_detect_installed_harnesses_disambiguates_antigravity_and_gemini_and_windsurf_dual_roots(
    tmp_path: Path,
) -> None:
    # 1. Bare empty ~/.gemini detects neither Antigravity nor Gemini CLI
    bare = tmp_path / "bare_gemini"
    (bare / ".gemini").mkdir(parents=True)
    assert detect_installed_harnesses(home=bare, env={}, platform="linux") == []

    # 2. Antigravity-only markers (~/.gemini/config or ~/.gemini/antigravity) detect only antigravity
    for ag_subdir in ("config", "antigravity"):
        h = tmp_path / f"ag_{ag_subdir}"
        (h / ".gemini" / ag_subdir).mkdir(parents=True)
        assert detect_installed_harnesses(home=h, env={}, platform="linux") == ["antigravity"]

    # 3. Gemini-CLI-only markers (dirs: skills, extensions; files: settings.json, GEMINI.md) detect only gemini
    for dir_marker in ("skills", "extensions"):
        h = tmp_path / f"gem_dir_{dir_marker}"
        (h / ".gemini" / dir_marker).mkdir(parents=True)
        assert detect_installed_harnesses(home=h, env={}, platform="linux") == ["gemini"]
    for file_marker in ("settings.json", "GEMINI.md"):
        h = tmp_path / f"gem_file_{file_marker.replace('.', '_')}"
        (h / ".gemini").mkdir(parents=True)
        (h / ".gemini" / file_marker).write_text("{}", encoding="utf-8")
        assert detect_installed_harnesses(home=h, env={}, platform="linux") == ["gemini"]

    # 4. Coexisting Antigravity + Gemini CLI markers detect both in canonical order
    both = tmp_path / "both_gemini"
    (both / ".gemini" / "config").mkdir(parents=True)
    (both / ".gemini" / "settings.json").write_text("{}", encoding="utf-8")
    assert detect_installed_harnesses(home=both, env={}, platform="linux") == [
        "antigravity",
        "gemini",
    ]

    # 5. Broken symlinks for Antigravity and Gemini CLI markers are safely ignored
    broken = tmp_path / "broken_gemini"
    (broken / ".gemini").mkdir(parents=True)
    for name in ("config", "antigravity", "skills", "extensions", "settings.json", "GEMINI.md"):
        (broken / ".gemini" / name).symlink_to(tmp_path / f"missing_{name}")
    assert detect_installed_harnesses(home=broken, env={}, platform="linux") == []

    # 6. Windsurf detects from either ~/.windsurf or ~/.codeium/windsurf, but NOT bare ~/.codeium
    bare_codeium = tmp_path / "bare_codeium"
    (bare_codeium / ".codeium").mkdir(parents=True)
    assert detect_installed_harnesses(home=bare_codeium, env={}, platform="linux") == []

    ws_alt = tmp_path / "ws_alt"
    (ws_alt / ".windsurf").mkdir(parents=True)
    assert detect_installed_harnesses(home=ws_alt, env={}, platform="linux") == ["windsurf"]

    ws_primary = tmp_path / "ws_primary"
    (ws_primary / ".codeium" / "windsurf").mkdir(parents=True)
    assert detect_installed_harnesses(home=ws_primary, env={}, platform="linux") == ["windsurf"]


def test_docs_findings_opt_out_and_directory_paths_in_docs_config(tmp_path: Path) -> None:
    # 1. findings = "" round-trips cleanly and is omitted from default bar.exempt_review_files
    cfg_no_findings = WorkflowConfig(docs=DocsConfig(findings=""))
    assert cfg_no_findings.docs.findings == ""
    write_config(tmp_path, cfg_no_findings)
    assert load_config(tmp_path).docs.findings == ""

    omitted_repo = tmp_path / "omitted"
    omitted_repo.mkdir()
    (omitted_repo / CONFIG_FILENAME).write_text(
        '[stewardkit.docs]\nfindings = ""\n',
        encoding="utf-8",
    )
    loaded_omitted = load_config(omitted_repo)
    assert loaded_omitted.docs.findings == ""
    assert loaded_omitted.bar.exempt_review_files == ["docs/nits"]

    both_empty = tmp_path / "both_empty"
    both_empty.mkdir()
    (both_empty / CONFIG_FILENAME).write_text(
        '[stewardkit.docs]\nfindings = ""\nnits_dir = ""\n',
        encoding="utf-8",
    )
    assert load_config(both_empty).bar.exempt_review_files == []

    with pytest.raises(ConfigError, match="docs.findings"):
        DocsConfig(findings=123)  # type: ignore[arg-type]

    # 2. Directory paths without .md suffix normalize cleanly across all doc fields
    dir_docs = DocsConfig(
        intent="./docs/decisions/",
        how_it_works="docs/architecture/",
        tests="./docs/tests/",
        findings="docs/findings/",
    )
    assert dir_docs.intent == "docs/decisions"
    assert dir_docs.how_it_works == "docs/architecture"
    assert dir_docs.tests == "docs/tests"
    assert dir_docs.findings == "docs/findings"


def test_user_config_path_and_external_state_dir_across_os_env_and_custom_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "home"
    xdg_cfg = tmp_path / "xdg_cfg"
    xdg_state = tmp_path / "xdg_state"
    appdata = tmp_path / "AppData" / "Roaming"
    localappdata = tmp_path / "AppData" / "Local"

    # 1. POSIX defaults & explicit XDG env vars (relative values ignored)
    assert user_config_path(home=home, env={}, platform="linux") == (
        home.resolve() / ".config" / "stewardkit" / USER_CONFIG_FILENAME
    )
    assert user_config_path(
        home=home, env={"XDG_CONFIG_HOME": str(xdg_cfg)}, platform="darwin"
    ) == xdg_cfg / "stewardkit" / USER_CONFIG_FILENAME
    assert user_config_path(
        home=home, env={"XDG_CONFIG_HOME": "relative/cfg"}, platform="linux"
    ) == home.resolve() / ".config" / "stewardkit" / USER_CONFIG_FILENAME

    # 2. Windows %APPDATA% & fallback
    assert user_config_path(
        home=home, env={"APPDATA": str(appdata)}, platform="win32"
    ) == appdata / "stewardkit" / USER_CONFIG_FILENAME
    assert user_config_path(home=home, env={}, platform="win32") == (
        home.resolve() / "AppData" / "Roaming" / "stewardkit" / USER_CONFIG_FILENAME
    )

    # 3. Ambient env outside custom `home` is ignored; inside `home` is honored
    ext_cfg = tmp_path / "ambient_outside_cfg"
    ext_state = tmp_path / "ambient_outside_state"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(ext_cfg))
    monkeypatch.setenv("XDG_STATE_HOME", str(ext_state))
    monkeypatch.setenv("APPDATA", str(ext_cfg))
    monkeypatch.setenv("LOCALAPPDATA", str(ext_state))

    assert user_config_path(home=home, platform="linux") == (
        home.resolve() / ".config" / "stewardkit" / USER_CONFIG_FILENAME
    )
    assert user_config_path(home=home, platform="win32") == (
        home.resolve() / "AppData" / "Roaming" / "stewardkit" / USER_CONFIG_FILENAME
    )

    in_home_cfg = home / "my_xdg"
    in_home_state = home / "my_state"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(in_home_cfg))
    monkeypatch.setenv("XDG_STATE_HOME", str(in_home_state))
    assert user_config_path(home=home, platform="linux") == (
        in_home_cfg / "stewardkit" / USER_CONFIG_FILENAME
    )

    # 4. external_state_dir: deterministic slug, OS env vars, custom-home containment, zero writes
    repo = tmp_path / "My Repo @ 2026!"
    repo.mkdir()
    expected_digest = hashlib.sha256(repo.resolve().as_posix().encode("utf-8")).hexdigest()[:12]
    expected_slug = f"My-Repo-2026-{expected_digest}"

    state_posix = external_state_dir(repo, home=home, env={}, platform="linux")
    assert state_posix == home.resolve() / ".local" / "state" / "stewardkit" / "repos" / expected_slug
    assert not state_posix.exists()
    assert not (home / ".local").exists()

    assert external_state_dir(
        repo, home=home, env={"XDG_STATE_HOME": str(xdg_state)}, platform="linux"
    ) == xdg_state / "stewardkit" / "repos" / expected_slug
    assert external_state_dir(repo, home=home, platform="linux") == (
        in_home_state / "stewardkit" / "repos" / expected_slug
    )
    assert external_state_dir(
        repo, home=home, env={"LOCALAPPDATA": str(localappdata)}, platform="win32"
    ) == localappdata / "stewardkit" / "repos" / expected_slug
    assert external_state_dir(repo, home=home, env={}, platform="win32") == (
        home.resolve() / "AppData" / "Local" / "stewardkit" / "repos" / expected_slug
    )
    # Ambient LOCALAPPDATA outside custom home is ignored
    assert external_state_dir(repo, home=home, platform="win32") == (
        home.resolve() / "AppData" / "Local" / "stewardkit" / "repos" / expected_slug
    )


def test_user_config_schema_validation_symlinks_write_safety_and_projectless_isolation(
    tmp_path: Path,
) -> None:
    # 1. ProjectlessConfig validation and is_path_excluded
    with pytest.raises(ConfigError, match="state_mode"):
        ProjectlessConfig(state_mode="invalid")
    with pytest.raises(ConfigError, match="NUL"):
        ProjectlessConfig(exclude_paths=["/tmp/bad\x00path"])
    with pytest.raises(ConfigError, match="non-empty"):
        ProjectlessConfig(exclude_paths=["   "])

    scratch_root = tmp_path / "scratch"
    nested = scratch_root / "sub" / "demo"
    nested.mkdir(parents=True)
    other = tmp_path / "other"
    other.mkdir()
    assert is_path_excluded(scratch_root, [str(scratch_root)]) is True
    assert is_path_excluded(nested, [str(scratch_root)]) is True
    assert is_path_excluded(other, [str(scratch_root)]) is False

    # 2. write_user_config: fail closed unless force=True, preserves mode, refuses symlinks
    home = tmp_path / "home"
    uc_file = user_config_path(home=home, env={}, platform="linux")
    written = write_user_config(
        uc_file,
        profile="strict",
        orchestration_mode="single-agent",
        delivery_mode="direct-merge",
        timezone="America/Chicago",
        clock_format="24h",
        min_free_disk_gb=12.5,
        state_mode="external",
        exclude_paths=[str(scratch_root)],
    )
    assert written == uc_file
    assert uc_file.is_file()
    if os.name != "nt":
        os.chmod(uc_file, 0o600)

    with pytest.raises(ConfigError, match="already exists"):
        write_user_config(uc_file, profile="light")

    write_user_config(uc_file, profile="light", force=True)
    if os.name != "nt":
        assert stat.S_IMODE(uc_file.lstat().st_mode) == 0o600

    # Reading via symlink (dotfiles workflow) succeeds; writing to symlink ALWAYS fails closed
    dotfiles_cfg = tmp_path / "dotfiles_config.toml"
    dotfiles_cfg.write_text(dump_user_config(profile="strict", state_mode="external"), encoding="utf-8")
    home_sym = tmp_path / "home_sym"
    sym_uc = user_config_path(home=home_sym, env={}, platform="linux")
    sym_uc.parent.mkdir(parents=True)
    sym_uc.symlink_to(dotfiles_cfg)

    loaded_sym = load_user_config_data(home_dir=home_sym, env={}, platform="linux")
    assert loaded_sym is not None
    assert loaded_sym.wk["profile"] == "strict"
    assert loaded_sym.projectless.state_mode == "external"

    with pytest.raises(ConfigError, match="symlink"):
        write_user_config(sym_uc, profile="light", force=True)

    # Broken symlink, cyclic symlink, directory, and invalid TOML all raise ConfigError
    sym_uc.unlink()
    sym_uc.symlink_to(tmp_path / "missing_dotfiles.toml")
    with pytest.raises(ConfigError):
        load_user_config_data(home_dir=home_sym, env={}, platform="linux")

    sym_uc.unlink()
    cyc = sym_uc.parent / "cyc.toml"
    sym_uc.symlink_to(cyc)
    cyc.symlink_to(sym_uc)
    with pytest.raises(ConfigError):
        load_user_config_data(home_dir=home_sym, env={}, platform="linux")
    sym_uc.unlink()
    cyc.unlink()

    sym_uc.mkdir()
    with pytest.raises(ConfigError, match="regular file"):
        load_user_config_data(home_dir=home_sym, env={}, platform="linux")
    sym_uc.rmdir()

    sym_uc.write_text("bad = [toml", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_user_config_data(home_dir=home_sym, env={}, platform="linux")

    # 3. Repo-only keys rejected for schema_version <= 1, warned for schema_version > 1
    disallowed_payloads = [
        '[stewardkit]\nharnesses = ["claude"]\n',
        '[stewardkit]\nantigravity_file = "GEMINI.md"\n',
        '[stewardkit]\ncopilot_apply_to = "src/**"\n',
        "[stewardkit]\njunie_legacy_guidelines = true\n",
        '[stewardkit]\nskills_mode = "global"\n',
        "[stewardkit.bar]\nreal_cases_only = true\n",
        '[stewardkit.tests]\nroots = ["tests"]\n',
        '[stewardkit.docs]\nintent = "docs/intent.md"\n',
        '[stewardkit.git]\ndefault_branch = "trunk"\n',
        '[stewardkit.git]\nmerge_strategy = "squash"\n',
        "[stewardkit]\nunknown_key = true\n",
    ]
    for raw_toml in disallowed_payloads:
        sym_uc.write_text(raw_toml, encoding="utf-8")
        with pytest.raises(ConfigError):
            load_user_config_data(home_dir=home_sym, env={}, platform="linux")

    sym_uc.write_text(
        "[stewardkit]\nschema_version = 2\nfuture_flag = true\n"
        '[stewardkit.projectless]\nstate_mode = "external"\nfuture_opt = 1\n',
        encoding="utf-8",
    )
    future_uc = load_user_config_data(home_dir=home_sym, env={}, platform="linux")
    assert future_uc is not None
    assert future_uc.schema_version == 2
    assert len(future_uc.warnings) >= 3

    # 4. [stewardkit.projectless] is user-config-only (rejected in repo & local configs)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / CONFIG_FILENAME).write_text(
        '[stewardkit]\nprofile = "standard"\n[stewardkit.projectless]\nstate_mode = "external"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="projectless"):
        load_config(repo, include_user=False)

    write_config(repo, WorkflowConfig())
    (repo / LOCAL_CONFIG_FILENAME).write_text(
        '[stewardkit.projectless]\nstate_mode = "external"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="projectless"):
        load_config(repo, include_user=False)


def test_four_layer_config_precedence_project_global_excluded_and_detect_git_context(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    excl_dir = tmp_path / "excluded_area"
    excl_sub = excl_dir / "toy"
    excl_sub.mkdir(parents=True)
    proj_in_excl = excl_dir / "real_project"
    proj_in_excl.mkdir()

    # User config sets ALL allowed keys (including light profile, direct-merge, custom globs,
    # exclude_paths covering excl_dir, and personal preferences)
    uc_file = user_config_path(home=home, env={}, platform="linux")
    write_user_config(
        uc_file,
        profile="light",
        orchestration_mode="single-agent",
        recommended_specialist_catalog="",
        delivery_mode="direct-merge",
        blocked_staged_globs=["*.secret"],
        min_free_disk_gb=20.0,
        disk_check_path=str(tmp_path),
        max_followups_before_checkin=0,
        allow_overnight_loops=True,
        timezone="America/Chicago",
        clock_format="24h",
        state_mode="external",
        exclude_paths=[str(excl_dir)],
    )

    # 1. Project Mode: sparse .stewardkit.toml with profile="strict" and explicit docs.clock_format="12h"
    #    - Mode stays "project" even though proj_in_excl is under exclude_paths!
    #    - User config fills ONLY the 7 personal/machine keys omitted by shared config.
    #    - Team Bar, Git, profile, and max_followups_before_checkin are NEVER weakened by user config.
    #    - Local config (Layer 4) wins over user config and shared config.
    (proj_in_excl / CONFIG_FILENAME).write_text(
        "[stewardkit]\n"
        'profile = "strict"\n'
        "[stewardkit.docs]\n"
        'clock_format = "12h"\n',
        encoding="utf-8",
    )
    (proj_in_excl / LOCAL_CONFIG_FILENAME).write_text(
        "[stewardkit.docs]\n"
        'timezone = "UTC"\n',
        encoding="utf-8",
    )

    proj_cfg, proj_sources = resolve_config_with_sources(
        proj_in_excl, home_dir=home, env={}, platform="linux"
    )
    assert proj_cfg.mode == "project"
    assert proj_cfg.user_config_path == str(uc_file)
    assert proj_cfg.profile == "strict"
    assert proj_sources["profile"] == "shared"
    # Team policies stay strictly profile/default (never weakened by user's light/direct-merge)
    assert proj_cfg.git.delivery_mode == "pull-request"
    assert proj_sources["git.delivery_mode"] == "profile"
    assert proj_cfg.git.blocked_staged_globs == list(DEFAULT_BLOCKED_STAGED_GLOBS)
    assert proj_cfg.bar.require_tests_doc_parity is True
    assert proj_cfg.hygiene.max_followups_before_checkin == 2
    assert proj_sources["hygiene.max_followups_before_checkin"] == "profile"
    # Explicit shared key beats user config
    assert proj_cfg.docs.clock_format == "12h"
    assert proj_sources["docs.clock_format"] == "shared"
    # Omitted personal/machine keys fall back to user config
    assert proj_cfg.orchestration_mode == "single-agent"
    assert proj_sources["orchestration_mode"] == "user"
    assert proj_cfg.recommended_specialist_catalog == ""
    assert proj_sources["recommended_specialist_catalog"] == "user"
    assert proj_cfg.hygiene.min_free_disk_gb == 20.0
    assert proj_sources["hygiene.min_free_disk_gb"] == "user"
    assert proj_cfg.hygiene.disk_check_path == str(tmp_path)
    assert proj_sources["hygiene.disk_check_path"] == "user"
    assert proj_cfg.hygiene.allow_overnight_loops is True
    assert proj_sources["hygiene.allow_overnight_loops"] == "user"
    # Layer 4 local override beats user config and removes key from user_overrides
    assert proj_cfg.docs.timezone == "UTC"
    assert proj_sources["docs.timezone"] == "local"
    assert proj_cfg.local_overrides == ["docs.timezone"]
    assert "docs.timezone" not in proj_cfg.user_overrides
    assert "hygiene.disk_check_path" in proj_cfg.user_overrides

    # dump_config never serializes runtime-only fields
    dumped = dump_config(proj_cfg)
    for forbidden in ("projectless", "user_config_path", "user_overrides", 'mode = "project"'):
        assert forbidden not in dumped

    # 2. Automatic Global Mode: uninitialized git repo on `master` + local override
    global_repo = tmp_path / "global_master_repo"
    global_repo.mkdir()
    subprocess.run(["git", "init", "-b", "master", str(global_repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(global_repo), "config", "user.email", "t@e.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(global_repo), "config", "user.name", "Test"], check=True, capture_output=True)
    (global_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(global_repo), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(global_repo), "commit", "-m", "init"], check=True, capture_output=True)
    (global_repo / LOCAL_CONFIG_FILENAME).write_text(
        "[stewardkit.hygiene]\nmin_free_disk_gb = 0.0\n", encoding="utf-8"
    )

    g_cfg, g_sources = resolve_config_with_sources(
        global_repo, home_dir=home, env={}, platform="linux"
    )
    assert g_cfg.mode == "global"
    assert g_cfg.profile == "light"
    assert g_sources["profile"] == "user"
    assert g_cfg.git.default_branch == "master"
    assert g_cfg.git.delivery_mode == "direct-merge"
    assert g_sources["git.delivery_mode"] == "user"
    assert g_cfg.git.blocked_staged_globs == ["*.secret"]
    assert g_sources["git.blocked_staged_globs"] == "user"
    assert g_cfg.hygiene.min_free_disk_gb == 0.0
    assert g_sources["hygiene.min_free_disk_gb"] == "local"
    assert g_cfg.local_overrides == ["hygiene.min_free_disk_gb"]
    assert "hygiene.min_free_disk_gb" not in g_cfg.user_overrides
    assert g_cfg.projectless.state_mode == "external"

    # 3. Excluded Mode: directory under projectless.exclude_paths without .stewardkit.toml
    excl_cfg, _excl_sources = resolve_config_with_sources(
        excl_sub, home_dir=home, env={}, platform="linux"
    )
    assert excl_cfg.mode == "excluded"

    # 4. detect_git_context: origin/HEAD, local master, and non-git scratch folder
    assert detect_git_context(global_repo) == (True, "master")
    assert detect_git_context(excl_sub) == (False, "main")

    # Create remote bare repo with default branch "develop" and clone to verify origin/HEAD detection
    bare_origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", "-b", "develop", str(bare_origin)], check=True, capture_output=True)
    seed_repo = tmp_path / "seed"
    subprocess.run(["git", "init", "-b", "develop", str(seed_repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed_repo), "config", "user.email", "t@e.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed_repo), "config", "user.name", "Test"], check=True, capture_output=True)
    (seed_repo / "f.txt").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(seed_repo), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed_repo), "commit", "-m", "seed"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed_repo), "remote", "add", "origin", str(bare_origin)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(seed_repo), "push", "-u", "origin", "develop"], check=True, capture_output=True)
    cloned = tmp_path / "cloned_develop"
    subprocess.run(["git", "clone", str(bare_origin), str(cloned)], check=True, capture_output=True)
    assert detect_git_context(cloned) == (True, "develop")

    # 5. Nonexistent directory and missing explicit .toml file still fail closed
    with pytest.raises(ConfigError):
        resolve_config_with_sources(tmp_path / "no_such_dir", home_dir=home, env={}, platform="linux")
    with pytest.raises(ConfigError):
        load_config(tmp_path / "missing.toml", home_dir=home, env={}, platform="linux")


def test_exclude_paths_rejects_relative_and_expands_tilde_under_custom_home(
    tmp_path: Path,
) -> None:
    # 1. ProjectlessConfig rejects relative, drive-relative, root-relative, and ~otheruser paths
    for bad_path in (".", "./scratch", "scratch", "../outside", "C:relative", "\\rooted", "~otheruser/scratch"):
        with pytest.raises(ConfigError, match="exclude_paths"):
            ProjectlessConfig(exclude_paths=[bad_path])

    # Valid tilde-home and absolute POSIX/Windows entries are accepted
    valid_proj = ProjectlessConfig(
        exclude_paths=["~", "~/scratch", "~\\win_scratch", "/var/tmp/scratch", "C:\\Users\\dev\\scratch"]
    )
    assert len(valid_proj.exclude_paths) == 5

    # 2. is_path_excluded expands ~/... and ~\... against explicit home_dir, not process HOME
    custom_home = tmp_path / "custom_home"
    scratch_dir = custom_home / "scratch"
    nested_repo = scratch_dir / "toy_app"
    nested_repo.mkdir(parents=True)
    outside_repo = tmp_path / "outside_app"
    outside_repo.mkdir()

    assert is_path_excluded(nested_repo, ["~/scratch"], home_dir=custom_home) is True
    assert is_path_excluded(nested_repo, ["~\\scratch"], home_dir=custom_home) is True
    assert is_path_excluded(outside_repo, ["~/scratch"], home_dir=custom_home) is False
    # Direct calls safely ignore unanchored relative entries rather than matching against CWD
    assert is_path_excluded(nested_repo, [".", "scratch"], home_dir=custom_home) is False

    # 3. Nonexistent target and nonexistent exclusion paths resolve cleanly without raising
    future_excl = custom_home / "future_scratch"
    future_target = future_excl / "pending_demo"
    assert is_path_excluded(future_target, ["~/future_scratch"], home_dir=custom_home) is True
    assert is_path_excluded(tmp_path / "not_created_yet", ["~/future_scratch"], home_dir=custom_home) is False

    # 4. Symlinked repo pointing into an excluded directory is excluded (and vice versa for symlinked excl)
    symlinked_repo = tmp_path / "link_to_scratch_app"
    symlinked_repo.symlink_to(nested_repo)
    assert is_path_excluded(symlinked_repo, ["~/scratch"], home_dir=custom_home) is True

    real_excl_target = tmp_path / "real_external_scratch"
    real_excl_child = real_excl_target / "demo"
    real_excl_child.mkdir(parents=True)
    symlinked_excl = custom_home / "linked_scratch"
    symlinked_excl.symlink_to(real_excl_target)
    assert is_path_excluded(real_excl_child, ["~/linked_scratch"], home_dir=custom_home) is True

    # 5. resolve_config_with_sources passes home_dir into is_path_excluded for "~/scratch"
    uc_file = user_config_path(home=custom_home, env={}, platform="linux")
    write_user_config(uc_file, exclude_paths=["~/scratch"])
    excl_cfg, _ = resolve_config_with_sources(
        nested_repo, home_dir=custom_home, env={}, platform="linux"
    )
    assert excl_cfg.mode == "excluded"
    global_cfg, _ = resolve_config_with_sources(
        outside_repo, home_dir=custom_home, env={}, platform="linux"
    )
    assert global_cfg.mode == "global"


def test_load_user_config_data_fails_closed_on_broken_cyclic_or_file_parent_dir(
    tmp_path: Path,
) -> None:
    # 1. Cyclic symlink at ~/.config/stewardkit raises ConfigError (never silent None)
    home_cyc = tmp_path / "home_cyc"
    cfg_root_cyc = home_cyc / ".config"
    cfg_root_cyc.mkdir(parents=True)
    wk_cyc = cfg_root_cyc / "stewardkit"
    other_cyc = cfg_root_cyc / "stewardkit-loop"
    wk_cyc.symlink_to(other_cyc)
    other_cyc.symlink_to(wk_cyc)
    with pytest.raises(ConfigError):
        load_user_config_data(home_dir=home_cyc, env={}, platform="linux")

    # 2. Broken/dangling symlink at ~/.config/stewardkit raises ConfigError
    home_broken = tmp_path / "home_broken"
    cfg_root_broken = home_broken / ".config"
    cfg_root_broken.mkdir(parents=True)
    (cfg_root_broken / "stewardkit").symlink_to(tmp_path / "nonexistent_dotfiles_dir")
    with pytest.raises(ConfigError, match="broken symlink"):
        load_user_config_data(home_dir=home_broken, env={}, platform="linux")

    # 3. Broken/dangling symlink higher up at ~/.config also raises ConfigError
    home_broken_top = tmp_path / "home_broken_top"
    home_broken_top.mkdir()
    (home_broken_top / ".config").symlink_to(tmp_path / "nonexistent_xdg_root")
    with pytest.raises(ConfigError, match="broken symlink"):
        load_user_config_data(home_dir=home_broken_top, env={}, platform="linux")

    # 4. Regular file at ~/.config/stewardkit raises ConfigError
    home_file = tmp_path / "home_file"
    cfg_root_file = home_file / ".config"
    cfg_root_file.mkdir(parents=True)
    (cfg_root_file / "stewardkit").write_text("not a directory\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_user_config_data(home_dir=home_file, env={}, platform="linux")

    # 5. Valid symlinked parent directory with absent config.toml still returns None cleanly
    home_ok_link = tmp_path / "home_ok_link"
    (home_ok_link / ".config").mkdir(parents=True)
    real_dotfiles_dir = tmp_path / "real_dotfiles_wk"
    real_dotfiles_dir.mkdir()
    (home_ok_link / ".config" / "stewardkit").symlink_to(real_dotfiles_dir)
    assert load_user_config_data(home_dir=home_ok_link, env={}, platform="linux") is None


def test_windows_drive_and_root_relative_appdata_env_vars_fall_back_safely(
    tmp_path: Path,
) -> None:
    home = tmp_path / "win_home"
    home.mkdir()
    repo = tmp_path / "repo"
    repo.mkdir()
    expected_digest = hashlib.sha256(repo.resolve().as_posix().encode("utf-8")).hexdigest()[:12]
    expected_slug = f"repo-{expected_digest}"

    expected_uc_fallback = home.resolve() / "AppData" / "Roaming" / "stewardkit" / USER_CONFIG_FILENAME
    expected_state_fallback = (
        home.resolve() / "AppData" / "Local" / "stewardkit" / "repos" / expected_slug
    )

    for bad_env in ("C:relative", "D:foo\\bar", "\\relative", "\\", "relative\\appdata"):
        assert (
            user_config_path(home=home, env={"APPDATA": bad_env}, platform="win32")
            == expected_uc_fallback
        )
        assert (
            external_state_dir(repo, home=home, env={"LOCALAPPDATA": bad_env}, platform="win32")
            == expected_state_fallback
        )
        for harness in ("opencode", "goose", "amp"):
            h_paths = resolve_harness_paths(
                harness, home=home, env={"APPDATA": bad_env}, platform="win32"
            )
            assert h_paths.global_dir == home.resolve() / ".config" / harness / "skills"
        hermes_bad = resolve_harness_paths(
            "hermes", home=home, env={"HERMES_HOME": bad_env}, platform="win32"
        )
        assert hermes_bad.global_dir == home.resolve() / ".hermes/skills"

    # Truly absolute Windows paths (drive+root and UNC) are honored
    win_appdata = "C:\\Users\\dev\\AppData\\Roaming"
    win_local = "C:\\Users\\dev\\AppData\\Local"
    win_hermes = "C:\\Users\\dev\\.hermes-custom"
    assert (
        user_config_path(home=home, env={"APPDATA": win_appdata}, platform="win32")
        == Path(win_appdata) / "stewardkit" / USER_CONFIG_FILENAME
    )
    assert (
        external_state_dir(repo, home=home, env={"LOCALAPPDATA": win_local}, platform="win32")
        == Path(win_local) / "stewardkit" / "repos" / expected_slug
    )
    oc_win = resolve_harness_paths("opencode", home=home, env={"APPDATA": win_appdata}, platform="win32")
    assert oc_win.global_dir == Path(win_appdata) / "opencode" / "skills"
    amp_win = resolve_harness_paths("amp", home=home, env={"APPDATA": win_appdata}, platform="win32")
    assert amp_win.global_dir == Path(win_appdata) / "amp" / "skills"
    assert amp_win.global_rules_path == Path(win_appdata) / "amp" / "AGENTS.md"
    hermes_win_abs = resolve_harness_paths(
        "hermes", home=home, env={"HERMES_HOME": win_hermes}, platform="win32"
    )
    assert hermes_win_abs.global_dir == Path(win_hermes) / "skills"
    assert hermes_win_abs.global_rules_path == Path(win_hermes) / "SOUL.md"


def test_resolve_path_strict_cycles_rejects_loops_and_resolves_dangling_and_missing_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = tmp_path / "sandbox"
    base.mkdir()
    existing_file = base / "real.txt"
    existing_file.write_text("ok\n", encoding="utf-8")

    # 1. Existing, non-existent, relative, and genuine dangling symlinks resolve cleanly
    assert resolve_path_strict_cycles(existing_file) == existing_file.resolve()
    existing_dir = base / "sub" / "leaf"
    existing_dir.mkdir(parents=True)
    assert resolve_path_strict_cycles(existing_dir / "..") == existing_dir.parent.resolve()
    link_to_leaf = base / "link_to_leaf"
    link_to_leaf.symlink_to(existing_dir)
    assert resolve_path_strict_cycles(link_to_leaf / "..") == existing_dir.parent.resolve()
    assert resolve_path_strict_cycles(base / "missing_dir" / "..") == base.resolve()
    missing_nested = base / "missing" / "nested.txt"
    assert resolve_path_strict_cycles(missing_nested) == base.resolve() / "missing" / "nested.txt"

    dangling = base / "dangling"
    dangling_target = base / "missing_target"
    dangling.symlink_to(dangling_target)
    assert resolve_path_strict_cycles(dangling) == base.resolve() / "missing_target"
    assert resolve_path_strict_cycles(dangling / "sub") == base.resolve() / "missing_target" / "sub"

    monkeypatch.chdir(base)
    assert resolve_path_strict_cycles(Path("real.txt")) == existing_file.resolve()
    assert resolve_path_strict_cycles(Path("missing/file")) == base.resolve() / "missing" / "file"

    # 2. Direct self-loop, mutual loop, relative loop, growing loop, and trailing segments raise ELOOP
    self_loop = base / "self_loop"
    self_loop.symlink_to(self_loop)

    loop_a = base / "loop_a"
    loop_b = base / "loop_b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)

    rel_dir = base / "rel"
    rel_dir.mkdir()
    rel_a = rel_dir / "rel_a"
    rel_b = rel_dir / "rel_b"
    rel_a.symlink_to(Path("..") / "rel" / "rel_b")
    rel_b.symlink_to(Path(".") / "rel_a")

    grow_a = base / "grow_a"
    grow_b = base / "grow_b"
    grow_a.symlink_to(grow_b / "child")
    grow_b.symlink_to(grow_a)

    for cyclic in (
        self_loop,
        self_loop / "sub",
        loop_a,
        loop_a / "sub",
        loop_a / "..",
        Path("loop_a/sub"),
        rel_a,
        rel_a / "sub",
        grow_a,
        grow_a / "sub",
    ):
        with pytest.raises(OSError) as exc_info:
            resolve_path_strict_cycles(cyclic)
        assert exc_info.value.errno == errno.ELOOP, (cyclic, exc_info.value)

    # 3. Even if Path.resolve(strict=True) raises FileNotFoundError (Windows/3.13 fallback path),
    #    the bounded component walker still raises ELOOP on loop_a/sub
    orig_resolve = Path.resolve

    def _fake_resolve(self: Path, strict: bool = False) -> Path:
        if strict:
            raise FileNotFoundError(errno.ENOENT, "simulated missing", str(self))
        return orig_resolve(self, strict=False)

    monkeypatch.setattr(Path, "resolve", _fake_resolve)
    with pytest.raises(OSError) as fallback_exc:
        resolve_path_strict_cycles(loop_a / "sub")
    assert fallback_exc.value.errno == errno.ELOOP
    assert resolve_path_strict_cycles(dangling / "sub") == base.resolve() / "missing_target" / "sub"
    monkeypatch.setattr(Path, "resolve", orig_resolve)

    # 3b. Simulate Win32 GetFullPathNameW lexical collapse of `loop_a/..` on strict=True
    def _win32_lexical_collapse_resolve(self: Path, strict: bool = False) -> Path:
        if strict and self == loop_a / "..":
            return tmp_path
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", _win32_lexical_collapse_resolve)
    with pytest.raises(OSError) as win_dotdot_exc:
        resolve_path_strict_cycles(loop_a / "..")
    assert win_dotdot_exc.value.errno == errno.ELOOP
    monkeypatch.setattr(Path, "resolve", orig_resolve)

    # 4. Windows ERROR_CANT_RESOLVE_FILENAME (winerror == 1921) is classified as a symlink loop
    win_err = OSError(errno.EINVAL, "cant resolve")
    setattr(win_err, "winerror", 1921)
    assert _is_symlink_loop_error(win_err) is True

    # 5. Seatbelt-style EPERM on an ancestor during fallback walk does not falsely fail
    orig_lstat = os.lstat

    def _eperm_on_missing(p: object, *args: object, **kwargs: object) -> os.stat_result:
        if str(p).endswith("seatbelt_blocked"):
            raise PermissionError(errno.EPERM, "Operation not permitted", str(p))
        return orig_lstat(p, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "lstat", _eperm_on_missing)
    seatbelt_target = base / "seatbelt_blocked" / "child"
    assert resolve_path_strict_cycles(seatbelt_target) == base.resolve() / "seatbelt_blocked" / "child"


def test_assert_contained_path_rejects_foreign_windows_drives_and_unc_without_probing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()

    probed: list[str] = []
    orig_is_symlink = Path.is_symlink

    def _spy_is_symlink(self: Path) -> bool:
        probed.append(str(self))
        return orig_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", _spy_is_symlink)

    foreign_drive = "Z:" if repo.resolve().drive.casefold() == "d:" else "D:"
    for foreign in (f"{foreign_drive}\\foo\\bar.txt", r"\\server\share\repo\file.txt"):
        probed.clear()
        with pytest.raises(ConfigError, match="escapes repository root"):
            assert_contained_path(Path(foreign), repo)
        assert not any(
            "server" in p.lower() or p.lower().startswith(foreign_drive.lower()) for p in probed
        ), probed


def test_blocked_staged_globs_default_order_preservation_and_empty_negation_rejection(
    tmp_path: Path,
) -> None:
    # 1. Default blocked_staged_globs includes "!.env.example" immediately after ".env.*"
    env_glob_idx = DEFAULT_BLOCKED_STAGED_GLOBS.index(".env.*")
    assert DEFAULT_BLOCKED_STAGED_GLOBS[env_glob_idx + 1] == "!.env.example"

    # 2. GitConfig and TOML round-trips preserve ordered duplicates (no silent deduplication)
    ordered_rules = [".env.*", "!.env.example", ".env.*"]
    git_cfg = GitConfig(blocked_staged_globs=ordered_rules)
    assert git_cfg.blocked_staged_globs == ordered_rules

    repo = tmp_path / "repo"
    write_config(repo, WorkflowConfig(git=git_cfg))
    loaded = load_config(repo, include_user=False)
    assert loaded.git.blocked_staged_globs == ordered_rules

    home = tmp_path / "home"
    uc_file = user_config_path(home=home, env={}, platform="linux")
    write_user_config(uc_file, blocked_staged_globs=ordered_rules)
    uc_data = load_user_config_data(home_dir=home, env={}, platform="linux")
    assert uc_data is not None
    assert uc_data.git["blocked_staged_globs"] == ordered_rules

    # 3. Empty, whitespace-only, and anchor/dot-only negation or positive patterns raise ConfigError
    empty_negations = ("!", "!   ", "!/", "!\\", "!///", "!./", "!.", "!/./")
    empty_positives = ("/", "\\", "///", "./", ".", "/.")

    for idx, bad_pattern in enumerate(empty_negations):
        with pytest.raises(ConfigError, match="negation pattern must not be empty"):
            GitConfig(blocked_staged_globs=[".env.*", bad_pattern])

        bad_repo = tmp_path / f"bad_neg_repo_{idx}"
        bad_repo.mkdir()
        (bad_repo / CONFIG_FILENAME).write_text(
            "[stewardkit]\n[stewardkit.git]\n"
            f"blocked_staged_globs = [\".env.*\", {json.dumps(bad_pattern)}]\n",
            encoding="utf-8",
        )
        with pytest.raises(ConfigError, match="negation pattern must not be empty"):
            load_config(bad_repo, include_user=False)

    for idx, bad_pattern in enumerate(empty_positives):
        with pytest.raises(ConfigError, match="pattern must not be empty"):
            GitConfig(blocked_staged_globs=[".env.*", bad_pattern])

        bad_repo = tmp_path / f"bad_pos_repo_{idx}"
        bad_repo.mkdir()
        (bad_repo / CONFIG_FILENAME).write_text(
            "[stewardkit]\n[stewardkit.git]\n"
            f"blocked_staged_globs = [\".env.*\", {json.dumps(bad_pattern)}]\n",
            encoding="utf-8",
        )
        with pytest.raises(ConfigError, match="pattern must not be empty"):
            load_config(bad_repo, include_user=False)

    # User-level config rejects bare, whitespace, and anchor/dot-only entries (negated & positive)
    for idx, (bad_pattern, expected_msg) in enumerate(
        (
            ("!", "negation pattern must not be empty"),
            ("!   ", "negation pattern must not be empty"),
            ("!/", "negation pattern must not be empty"),
            ("!./", "negation pattern must not be empty"),
            ("/", "pattern must not be empty"),
            ("./", "pattern must not be empty"),
        )
    ):
        bad_home = tmp_path / f"bad_home_{idx}"
        bad_uc = user_config_path(home=bad_home, env={}, platform="linux")
        with pytest.raises(ConfigError, match=expected_msg):
            write_user_config(bad_uc, blocked_staged_globs=[".env.*", bad_pattern])
        bad_uc.parent.mkdir(parents=True, exist_ok=True)
        bad_uc.write_text(
            "[stewardkit]\n[stewardkit.git]\n"
            f"blocked_staged_globs = [\".env.*\", {json.dumps(bad_pattern)}]\n",
            encoding="utf-8",
        )
        with pytest.raises(ConfigError, match=expected_msg):
            load_user_config_data(home_dir=bad_home, env={}, platform="linux")


def test_require_specialist_skills_profile_defaults_validation_local_lock_and_user_config(
    tmp_path: Path,
) -> None:
    # 1. Profile defaults: light=False, standard=False, strict=True
    assert PROFILE_DEFAULTS["light"]["require_specialist_skills"] is False
    assert PROFILE_DEFAULTS["standard"]["require_specialist_skills"] is False
    assert PROFILE_DEFAULTS["strict"]["require_specialist_skills"] is True
    assert WorkflowConfig.for_profile("light").require_specialist_skills is False
    assert WorkflowConfig.for_profile("standard").require_specialist_skills is False
    assert WorkflowConfig.for_profile("strict").require_specialist_skills is True

    # 2. Minimal dump_config omits profile-matching values, emits overrides & full=True, and switches with profile
    std_toml = dump_config(WorkflowConfig.for_profile("standard"))
    assert "require_specialist_skills" not in std_toml
    strict_toml = dump_config(WorkflowConfig.for_profile("strict"))
    assert "require_specialist_skills" not in strict_toml
    assert "require_specialist_skills = true" in dump_config(
        WorkflowConfig.for_profile("strict"), full=True
    )

    override_cfg = WorkflowConfig.for_profile("standard")
    override_cfg.require_specialist_skills = True
    assert "require_specialist_skills = true" in dump_config(override_cfg)

    repo = tmp_path / "repo"
    write_config(repo, WorkflowConfig.for_profile("standard"))
    cfg_std, src_std = resolve_config_with_sources(repo, include_user=False)
    assert cfg_std.require_specialist_skills is False
    assert src_std["require_specialist_skills"] == "profile"

    # Switching profile line to strict automatically flips require_specialist_skills to True
    cfg_path = repo / CONFIG_FILENAME
    cfg_path.write_text(
        cfg_path.read_text(encoding="utf-8").replace('profile = "standard"', 'profile = "strict"'),
        encoding="utf-8",
    )
    cfg_strict, src_strict = resolve_config_with_sources(repo, include_user=False)
    assert cfg_strict.require_specialist_skills is True
    assert src_strict["require_specialist_skills"] == "profile"

    # Explicit shared override reports "shared" source
    override_repo = tmp_path / "override_repo"
    write_config(override_repo, override_cfg)
    cfg_shared, src_shared = resolve_config_with_sources(override_repo, include_user=False)
    assert cfg_shared.require_specialist_skills is True
    assert src_shared["require_specialist_skills"] == "shared"

    # 3. Non-boolean values fail closed across WorkflowConfig, shared TOML, and user config
    for bad in ("true", 1, 0, None):
        with pytest.raises(ConfigError, match="require_specialist_skills must be a boolean"):
            WorkflowConfig(require_specialist_skills=bad)  # type: ignore[arg-type]

    bad_repo = tmp_path / "bad_repo"
    bad_repo.mkdir()
    (bad_repo / CONFIG_FILENAME).write_text(
        '[stewardkit]\nrequire_specialist_skills = "yes"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="require_specialist_skills must be a boolean"):
        load_config(bad_repo, include_user=False)

    with pytest.raises(ConfigError, match="require_specialist_skills must be a boolean"):
        dump_user_config(require_specialist_skills="yes")  # type: ignore[arg-type]

    # 4. Locked out of .stewardkit.local.toml (shared policy cannot be weakened locally)
    (repo / LOCAL_CONFIG_FILENAME).write_text(
        "[stewardkit]\nrequire_specialist_skills = false\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="locked"):
        load_config(repo, include_user=False)
    (repo / LOCAL_CONFIG_FILENAME).unlink()

    # Valid local overrides preserve base require_specialist_skills
    (repo / LOCAL_CONFIG_FILENAME).write_text(
        '[stewardkit]\norchestration_mode = "single-agent"\n',
        encoding="utf-8",
    )
    preserved = load_config(repo, include_user=False)
    assert preserved.require_specialist_skills is True
    assert preserved.orchestration_mode == "single-agent"
    (repo / LOCAL_CONFIG_FILENAME).unlink()

    # 5. User config applies in Global Mode ("user" source), but is ignored in Project Mode
    home = tmp_path / "home"
    uc_file = user_config_path(home=home, env={}, platform="linux")
    write_user_config(uc_file, profile="standard", require_specialist_skills=True)
    uc_data = load_user_config_data(home_dir=home, env={}, platform="linux")
    assert uc_data is not None
    assert uc_data.wk["require_specialist_skills"] is True
    assert uc_data.to_dict()["require_specialist_skills"] is True

    global_dir = tmp_path / "global_dir"
    global_dir.mkdir()
    g_cfg, g_src = resolve_config_with_sources(
        global_dir, home_dir=home, env={}, platform="linux"
    )
    assert g_cfg.mode == "global"
    assert g_cfg.require_specialist_skills is True
    assert g_src["require_specialist_skills"] == "user"
    assert "require_specialist_skills" in g_cfg.user_overrides

    proj_std = tmp_path / "proj_std"
    write_config(proj_std, WorkflowConfig.for_profile("standard"))
    p_cfg, p_src = resolve_config_with_sources(
        proj_std, home_dir=home, env={}, platform="linux"
    )
    assert p_cfg.mode == "project"
    assert p_cfg.require_specialist_skills is False
    assert p_src["require_specialist_skills"] == "profile"
    assert "require_specialist_skills" not in p_cfg.user_overrides

    # Invalid type in user config TOML raises ConfigError
    uc_file.write_text('[stewardkit]\nrequire_specialist_skills = "true"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="require_specialist_skills must be a boolean"):
        load_user_config_data(home_dir=home, env={}, platform="linux")


def test_harnesses_all_shorthand_validation_round_trip_and_legacy_detection(
    tmp_path: Path,
) -> None:
    # 1. Default WorkflowConfig and "all" / ["all"] normalize to VALID_HARNESSES and dump as "all"
    default_cfg = WorkflowConfig()
    assert default_cfg.harnesses == list(VALID_HARNESSES)
    assert f'harnesses = "{HARNESSES_ALL}"' in dump_config(default_cfg)

    for raw_val in (
        "all",
        " ALL ",
        ["all"],
        ["ALL", "all"],
        list(VALID_HARNESSES),
        sorted(VALID_HARNESSES),
        list(reversed(VALID_HARNESSES)),
    ):
        cfg = WorkflowConfig(harnesses=raw_val)  # type: ignore[arg-type]
        assert cfg.harnesses == list(VALID_HARNESSES)
        assert f'harnesses = "{HARNESSES_ALL}"' in dump_config(cfg)
        repo = tmp_path / f"rt_{abs(hash(str(raw_val)))}"
        write_config(repo, cfg)
        loaded = load_config(repo, include_user=False)
        assert loaded == cfg
        assert dump_config(loaded) == dump_config(cfg)

    # Defense-in-depth: post-construction reorder containing all VALID_HARNESSES still dumps as "all"
    mutated_all = WorkflowConfig()
    mutated_all.harnesses = sorted(VALID_HARNESSES)
    assert f'harnesses = "{HARNESSES_ALL}"' in dump_config(mutated_all)

    # Explicit subset round-trips as a TOML array (not "all")
    subset_cfg = WorkflowConfig(harnesses=["claude", "codex"])
    subset_dumped = dump_config(subset_cfg)
    assert 'harnesses = ["claude", "codex"]' in subset_dumped
    subset_repo = tmp_path / "subset_repo"
    write_config(subset_repo, subset_cfg)
    assert load_config(subset_repo, include_user=False) == subset_cfg

    # 2. Invalid string values, empty lists, non-strings, and mixed "all" lists fail closed
    for bad_val in ("claude", "", "   ", [], [123], ["all", "claude"], ["claude", "all"], ["all", "bogus"]):
        with pytest.raises(ConfigError):
            WorkflowConfig(harnesses=bad_val)  # type: ignore[arg-type]

    for idx, toml_snippet in enumerate(
        (
            '[stewardkit]\nharnesses = "claude"\n',
            '[stewardkit]\nharnesses = ""\n',
            "[stewardkit]\nharnesses = []\n",
            '[stewardkit]\nharnesses = ["all", "claude"]\n',
            '[stewardkit]\nharnesses = ["claude", "ALL"]\n',
            '[stewardkit]\nharnesses = ["all", "unknown_agent"]\n',
        )
    ):
        bad_dir = tmp_path / f"bad_harnesses_{idx}"
        bad_dir.mkdir()
        (bad_dir / CONFIG_FILENAME).write_text(toml_snippet, encoding="utf-8")
        with pytest.raises(ConfigError):
            load_config(bad_dir, include_user=False)

    # 3. is_legacy_default_harnesses recognizes historical + current full lists only
    assert len(HISTORICAL_DEFAULT_HARNESS_SETS) >= 3
    for hist_set in HISTORICAL_DEFAULT_HARNESS_SETS:
        assert is_legacy_default_harnesses(sorted(hist_set)) is True
        assert is_legacy_default_harnesses([h.upper() for h in sorted(hist_set, reverse=True)]) is True
    assert is_legacy_default_harnesses(list(VALID_HARNESSES)) is True

    # Non-legacy values: omitted, "all", ["all"], invalid types, and custom subsets
    for non_legacy in (
        None,
        "all",
        " ALL ",
        ["all"],
        ["ALL"],
        [],
        123,
        ["claude", "codex"],
        [h for h in sorted(HISTORICAL_DEFAULT_HARNESS_SETS[1]) if h != "copilot"],
    ):
        assert is_legacy_default_harnesses(non_legacy) is False


def test_replace_toml_harnesses_with_all_preserves_formatting_comments_and_crlf() -> None:
    # 1. Single-line array with comments and inline comment preserved byte-for-byte
    single_line = (
        "# Top comment\n"
        "[stewardkit]\n"
        'profile = "strict"\n'
        '# Keep this note\n'
        'harnesses = ["antigravity", "claude", "codex", "copilot", "junie"]  # legacy list\n'
        'antigravity_file = "AGENTS.md"\n'
    )
    single_expected = single_line.replace(
        '["antigravity", "claude", "codex", "copilot", "junie"]',
        '"all"',
    )
    assert replace_toml_harnesses_with_all(single_line) == single_expected

    # 2. Multiline array with CRLF line endings and internal comments preserved
    multiline_crlf = (
        "# Header\r\n"
        "[stewardkit]\r\n"
        "harnesses = [\r\n"
        '  "antigravity", # first\r\n'
        '  "claude",\r\n'
        '  "codex",\r\n'
        '  "copilot",\r\n'
        '  "junie",\r\n'
        "] # trailing comment\r\n"
        "\r\n"
        "[stewardkit.git]\r\n"
        'default_branch = "main"\r\n'
    )
    multiline_out = replace_toml_harnesses_with_all(multiline_crlf)
    assert multiline_out == (
        "# Header\r\n"
        "[stewardkit]\r\n"
        'harnesses = "all" # trailing comment\r\n'
        "\r\n"
        "[stewardkit.git]\r\n"
        'default_branch = "main"\r\n'
    )
    assert "\n" not in multiline_out.replace("\r\n", "")

    # 3. Dotted top-level key and decoy multiline strings / other tables are handled safely
    dotted = (
        'stewardkit.profile = "standard"\n'
        'stewardkit.harnesses = ["antigravity", "claude", "codex", "copilot", "junie"]\n'
    )
    assert replace_toml_harnesses_with_all(dotted) == (
        'stewardkit.profile = "standard"\n'
        'stewardkit.harnesses = "all"\n'
    )

    with_multiline_decoy = (
        "[other]\n"
        'doc = """\n'
        "[stewardkit]\n"
        'harnesses = ["claude"]\n'
        '"""\n'
        "raw = '''\n"
        "[stewardkit]\n"
        'harnesses = ["codex"]\n'
        "'''\n"
        "\n"
        "[stewardkit]\n"
        'harnesses = ["antigravity", "claude", "codex", "copilot", "junie"]\n'
    )
    rewritten_decoy = replace_toml_harnesses_with_all(with_multiline_decoy)
    assert 'doc = """\n[stewardkit]\nharnesses = ["claude"]\n"""' in rewritten_decoy
    assert "raw = '''\n[stewardkit]\nharnesses = [\"codex\"]\n'''" in rewritten_decoy
    assert rewritten_decoy.endswith('[stewardkit]\nharnesses = "all"\n')

    # 4. Missing key or invalid TOML fails closed with ConfigError
    with pytest.raises(ConfigError):
        replace_toml_harnesses_with_all('[stewardkit]\nprofile = "standard"\n')
    with pytest.raises(ConfigError):
        replace_toml_harnesses_with_all("not = [valid toml")


def test_tests_command_config_validation_serialization_and_local_lock(tmp_path: Path) -> None:
    # 1. Default tests.command is empty tuple; omitted in dump_config, empty list in config_to_dict
    default_cfg = WorkflowConfig()
    assert default_cfg.tests.command == ()
    assert config_to_dict(default_cfg)["tests"]["command"] == []
    dumped_default = dump_config(default_cfg)
    assert "command =" not in dumped_default

    # 2. Valid command list preserves exact order & duplicates, serializes cleanly, and round-trips
    cmd_args = [".venv/bin/pytest", "-q", "-o", "a=1", "-o", "b=2"]
    cfg_with_cmd = WorkflowConfig(tests=TestsConfig(command=cmd_args))  # type: ignore[arg-type]
    assert cfg_with_cmd.tests.command == tuple(cmd_args)
    assert config_to_dict(cfg_with_cmd)["tests"]["command"] == cmd_args
    dumped_cmd = dump_config(cfg_with_cmd)
    assert 'command = [".venv/bin/pytest", "-q", "-o", "a=1", "-o", "b=2"]' in dumped_cmd

    repo = tmp_path / "repo"
    write_config(repo, cfg_with_cmd)
    loaded, sources = resolve_config_with_sources(repo, include_user=False)
    assert loaded.tests.command == tuple(cmd_args)
    assert sources["tests.command"] == "shared"

    # Empty list in TOML normalizes to ()
    empty_repo = tmp_path / "empty_cmd_repo"
    empty_repo.mkdir()
    (empty_repo / CONFIG_FILENAME).write_text(
        "[stewardkit]\n[stewardkit.tests]\ncommand = []\n",
        encoding="utf-8",
    )
    loaded_empty = load_config(empty_repo, include_user=False)
    assert loaded_empty.tests.command == ()

    # 3. Validation rejects strings, non-lists, empty/whitespace items, non-string items, and NUL bytes
    bad_direct_values: list[object] = [
        "pytest -q",
        123,
        [""],
        ["   "],
        ["pytest", 42],
        ["pytest", "arg\x00evil"],
    ]
    for bad_val in bad_direct_values:
        with pytest.raises(ConfigError, match="tests.command"):
            TestsConfig(command=bad_val)  # type: ignore[arg-type]

    for idx, toml_snippet in enumerate(
        (
            '[stewardkit]\n[stewardkit.tests]\ncommand = "pytest -q"\n',
            '[stewardkit]\n[stewardkit.tests]\ncommand = ["pytest", ""]\n',
            '[stewardkit]\n[stewardkit.tests]\ncommand = ["pytest", "   "]\n',
            '[stewardkit]\n[stewardkit.tests]\ncommand = ["pytest", 1]\n',
            '[stewardkit]\n[stewardkit.tests]\ncommand = ["pytest\\u0000bad"]\n',
        )
    ):
        bad_repo = tmp_path / f"bad_cmd_{idx}"
        bad_repo.mkdir()
        (bad_repo / CONFIG_FILENAME).write_text(toml_snippet, encoding="utf-8")
        with pytest.raises(ConfigError, match="tests.command"):
            load_config(bad_repo, include_user=False)

    # 4. .stewardkit.local.toml cannot override [stewardkit.tests].command (locked table)
    (repo / LOCAL_CONFIG_FILENAME).write_text(
        '[stewardkit.tests]\ncommand = ["echo", "override"]\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="locked"):
        load_config(repo, include_user=False)

    # 5. User-level config cannot set [stewardkit.tests].command (repo-only table)
    home = tmp_path / "home"
    uc_file = user_config_path(home=home, env={}, platform="linux")
    uc_file.parent.mkdir(parents=True, exist_ok=True)
    uc_file.write_text(
        '[stewardkit.tests]\ncommand = ["pytest"]\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):
        load_user_config_data(home_dir=home, env={}, platform="linux")


def test_bar_audit_toggles_defaults_validation_serialization_local_lock_and_user_isolation(
    tmp_path: Path,
) -> None:
    # 1. Defaults are True across all 3 profiles and present in config_to_dict
    for prof in ("light", "standard", "strict"):
        cfg = WorkflowConfig.for_profile(prof)
        assert cfg.bar.security_audit is True
        assert cfg.bar.performance_audit is True
        as_dict = config_to_dict(cfg)
        assert as_dict["bar"]["security_audit"] is True
        assert as_dict["bar"]["performance_audit"] is True

    # 2. Strict boolean validation rejects non-bool values in BarConfig, repo TOML, and user TOML
    for bad_val in ("false", 0, 1, None, ["true"]):
        with pytest.raises(ConfigError, match="bar.security_audit"):
            BarConfig(security_audit=bad_val)  # type: ignore[arg-type]
        with pytest.raises(ConfigError, match="bar.performance_audit"):
            BarConfig(performance_audit=bad_val)  # type: ignore[arg-type]

    for idx, bad_toml in enumerate(
        (
            '[stewardkit]\n[stewardkit.bar]\nsecurity_audit = "false"\n',
            "[stewardkit]\n[stewardkit.bar]\nsecurity_audit = 0\n",
            '[stewardkit]\n[stewardkit.bar]\nperformance_audit = "true"\n',
            "[stewardkit]\n[stewardkit.bar]\nperformance_audit = 1\n",
        )
    ):
        bad_repo = tmp_path / f"bad_audit_repo_{idx}"
        bad_repo.mkdir()
        (bad_repo / CONFIG_FILENAME).write_text(bad_toml, encoding="utf-8")
        with pytest.raises(ConfigError, match="boolean"):
            load_config(bad_repo, include_user=False)

    # 3. dump_config omits defaults (True), serializes False, and emits both with full=True
    default_dumped = dump_config(WorkflowConfig())
    assert "security_audit" not in default_dumped
    assert "performance_audit" not in default_dumped

    full_dumped = dump_config(WorkflowConfig(), full=True)
    assert "security_audit = true" in full_dumped
    assert "performance_audit = true" in full_dumped

    disabled_cfg = WorkflowConfig(
        bar=BarConfig(security_audit=False, performance_audit=False)
    )
    disabled_dumped = dump_config(disabled_cfg)
    assert "security_audit = false" in disabled_dumped
    assert "performance_audit = false" in disabled_dumped

    # 4. .stewardkit.local.toml cannot override bar.security_audit or bar.performance_audit
    local_repo = tmp_path / "local_lock_repo"
    local_repo.mkdir()
    write_config(local_repo, WorkflowConfig())
    for key in ("security_audit", "performance_audit"):
        (local_repo / LOCAL_CONFIG_FILENAME).write_text(
            f"[stewardkit.bar]\n{key} = false\n",
            encoding="utf-8",
        )
        with pytest.raises(ConfigError, match="locked"):
            load_config(local_repo, include_user=False)
    (local_repo / LOCAL_CONFIG_FILENAME).unlink()

    # 5. User config allows ONLY bar.security_audit and bar.performance_audit; rejects repo-only bar keys
    home = tmp_path / "home"
    uc_file = user_config_path(home=home, env={}, platform="linux")
    uc_file.parent.mkdir(parents=True, exist_ok=True)
    for repo_only_snippet in (
        "[stewardkit.bar]\nreal_cases_only = true\n",
        "[stewardkit.bar]\nno_test_figures_in_docs = false\n",
        "[stewardkit.bar]\nrequire_tests_doc_parity = true\n",
        '[stewardkit.bar]\nprotected_files = ["docs/intent.md"]\n',
        '[stewardkit.bar]\nexempt_review_files = ["docs/nits"]\n',
        '[stewardkit.bar]\nsecurity_audit = "false"\n',
        "[stewardkit.bar]\nperformance_audit = 0\n",
    ):
        uc_file.write_text(repo_only_snippet, encoding="utf-8")
        with pytest.raises(ConfigError):
            load_user_config_data(home_dir=home, env={}, platform="linux")

    write_user_config(
        uc_file,
        security_audit=False,
        performance_audit=False,
        force=True,
    )
    uc_data = load_user_config_data(home_dir=home, env={}, platform="linux")
    assert uc_data is not None
    assert uc_data.bar == {"security_audit": False, "performance_audit": False}
    assert uc_data.to_dict()["bar"] == {"security_audit": False, "performance_audit": False}

    # 6. Global Mode applies user-config bar.security_audit / bar.performance_audit with "user" provenance
    global_dir = tmp_path / "global_repo"
    global_dir.mkdir()
    g_cfg, g_sources = resolve_config_with_sources(
        global_dir, home_dir=home, env={}, platform="linux"
    )
    assert g_cfg.mode == "global"
    assert g_cfg.bar.security_audit is False
    assert g_cfg.bar.performance_audit is False
    assert g_sources["bar.security_audit"] == "user"
    assert g_sources["bar.performance_audit"] == "user"
    assert "bar.security_audit" in g_cfg.user_overrides
    assert "bar.performance_audit" in g_cfg.user_overrides

    # 7. CRITICAL INVARIANT: Project Mode NEVER weakens bar.security_audit / bar.performance_audit from user config
    proj_repo = tmp_path / "project_repo"
    proj_repo.mkdir()
    (proj_repo / CONFIG_FILENAME).write_text(
        '[stewardkit]\nprofile = "standard"\n',
        encoding="utf-8",
    )
    p_cfg, p_sources = resolve_config_with_sources(
        proj_repo, home_dir=home, env={}, platform="linux"
    )
    assert p_cfg.mode == "project"
    assert p_cfg.bar.security_audit is True
    assert p_cfg.bar.performance_audit is True
    assert p_sources["bar.security_audit"] == "default"
    assert p_sources["bar.performance_audit"] == "default"
    assert "bar.security_audit" not in p_cfg.user_overrides
    assert "bar.performance_audit" not in p_cfg.user_overrides

    # Explicit shared .stewardkit.toml opt-out takes effect with "shared" provenance
    write_config(proj_repo, disabled_cfg)
    p_dis_cfg, p_dis_sources = resolve_config_with_sources(
        proj_repo, home_dir=home, env={}, platform="linux"
    )
    assert p_dis_cfg.bar.security_audit is False
    assert p_dis_cfg.bar.performance_audit is False
    assert p_dis_sources["bar.security_audit"] == "shared"
    assert p_dis_sources["bar.performance_audit"] == "shared"
