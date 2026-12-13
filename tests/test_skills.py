"""Unit tests for specialist skill discovery, matching, and `stewardkit skills` CLI."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import time
import pytest

from stewardkit.cli import _emit_json, _sanitize_terminal_text, main
from stewardkit.config import (
    DEFAULT_SPECIALIST_CATALOG,
    user_config_path,
    write_user_config,
)
from stewardkit.harnesses import HARNESS_SPECS
from stewardkit.installer import MANAGED_SKILL_NAMES, init_repo
from stewardkit.skills import (
    _MAX_SKILL_READ_BYTES,
    DiffSkillRouting,
    DiscoveredSkill,
    DomainSkillMatch,
    SkillsError,
    SkillsInventory,
    _parse_frontmatter,
    discover_skills,
    infer_domains_from_paths,
    match_skills,
    match_skills_from_diff,
    match_skills_from_paths,
)


def _write_skill(
    root: Path,
    rel_dir: str,
    *,
    name: str | None = None,
    description: str | None = None,
    raw_content: str | None = None,
) -> Path:
    skill_dir = root / rel_dir
    skill_dir.mkdir(parents=True, exist_ok=True)
    skill_md = skill_dir / "SKILL.md"
    if raw_content is not None:
        skill_md.write_text(raw_content, encoding="utf-8")
        return skill_md
    lines = ["---"]
    if name is not None:
        lines.append(f"name: {name}")
    if description is not None:
        lines.append(f"description: {description}")
    lines.extend(["---", "", f"# {name or skill_dir.name}", ""])
    skill_md.write_text("\n".join(lines), encoding="utf-8")
    return skill_md


def test_discover_skills_flat_nested_hidden_and_managed_filtering(tmp_path: Path) -> None:
    home = tmp_path / "home"
    ag_dir = home / ".gemini" / "config" / "skills"
    claude_dir = home / ".claude" / "skills"

    _write_skill(
        ag_dir,
        "backend-architect",
        name="agency-backend-architect",
        description="Designs resilient backend systems",
    )
    _write_skill(
        claude_dir,
        "security/appsec-engineer",
        name="agency-appsec-engineer",
        description="Performs application security reviews",
    )
    # Hidden directory and hidden category must be skipped
    _write_skill(ag_dir, ".hidden-skill", name="hidden-skill", description="Should be ignored")
    _write_skill(
        claude_dir,
        ".hidden-cat/visible-sub",
        name="hidden-cat-skill",
        description="Should be ignored",
    )
    # Plain file directly under skills dir must be ignored without warning
    (ag_dir / "README.txt").write_text("not a skill dir", encoding="utf-8")
    # Managed skills (by dir_name and by frontmatter name)
    _write_skill(
        claude_dir,
        MANAGED_SKILL_NAMES[0],
        name=MANAGED_SKILL_NAMES[0],
        description="Managed onboarding skill",
    )
    _write_skill(
        ag_dir,
        "custom-wrapper",
        name=MANAGED_SKILL_NAMES[1],
        description="Managed orchestration wrapper",
    )

    inv = discover_skills(home_dir=home, include_managed=False)
    assert inv.harnesses_scanned == tuple(HARNESS_SPECS)
    assert inv.require_specialist_skills is False
    assert inv.recommended_specialist_catalog == DEFAULT_SPECIALIST_CATALOG
    assert inv.warnings == []
    assert [s.name for s in inv.skills] == [
        "agency-appsec-engineer",
        "agency-backend-architect",
    ]
    appsec, backend = inv.skills
    assert appsec.dir_name == "appsec-engineer"
    assert appsec.category == "security"
    assert appsec.harnesses == ("claude",)
    assert appsec.managed is False
    assert backend.dir_name == "backend-architect"
    assert backend.category is None
    assert backend.harnesses == ("antigravity",)
    assert backend.managed is False

    inv_all = discover_skills(home_dir=home, include_managed=True)
    by_name = {s.name: s for s in inv_all.skills}
    assert MANAGED_SKILL_NAMES[0] in by_name
    assert by_name[MANAGED_SKILL_NAMES[0]].managed is True
    assert MANAGED_SKILL_NAMES[1] in by_name
    assert by_name[MANAGED_SKILL_NAMES[1]].managed is True


def test_discover_skills_deduplicates_canonical_symlink_across_harnesses(tmp_path: Path) -> None:
    home = tmp_path / "home"
    shared_source = tmp_path / "shared-catalog" / "security-auditor"
    canonical_md = _write_skill(
        tmp_path / "shared-catalog",
        "security-auditor",
        name="agency-security-auditor",
        description="Audits security posture",
    ).resolve()

    link_targets = [
        home / ".claude" / "skills" / "security-auditor",
        home / ".gemini" / "config" / "skills" / "security-auditor",
        home / ".agents" / "skills" / "security-auditor",
        home / ".codeium" / "windsurf" / "skills" / "security-auditor",
        home / ".windsurf" / "skills" / "security-auditor",
    ]
    for link in link_targets:
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(shared_source, target_is_directory=True)

    inv = discover_skills(
        harnesses=["windsurf", "codex", "claude", "antigravity", "claude"],
        home_dir=home,
    )
    assert inv.harnesses_scanned == ("antigravity", "claude", "codex", "windsurf")
    assert inv.warnings == []
    assert len(inv.skills) == 1
    skill = inv.skills[0]
    assert skill.name == "agency-security-auditor"
    assert skill.path == canonical_md
    assert skill.harnesses == ("antigravity", "claude", "codex", "windsurf")


def test_discover_skills_frontmatter_variants_and_fallbacks(tmp_path: Path) -> None:
    home = tmp_path / "home"
    sdir = home / ".claude" / "skills"

    _write_skill(
        sdir,
        "folded-skill",
        raw_content=(
            "\ufeff---\n"
            "name: folded-skill\n"
            "description: >-\n"
            "  First folded line\n"
            "  second folded line.\n"
            "tags:\n"
            "  - security\n"
            "  - audit\n"
            "---\n# Body\n"
        ),
    )
    _write_skill(
        sdir,
        "literal-skill",
        raw_content=(
            "---\n"
            "name: 'literal-skill'\n"
            "description: |-\n"
            "  Line one.\n"
            "  Line two.\n"
            "---\n"
        ),
    )
    _write_skill(
        sdir,
        "quoted-skill",
        raw_content=(
            "---\n"
            'name: "quoted-skill"\n'
            'description: "Handles \\"quoted\\" & single\'s values"\n'
            "---\n"
        ),
    )
    _write_skill(
        sdir,
        "single-quoted-skill",
        raw_content=(
            "---\n"
            "name: 'single-quoted-skill'\n"
            "description: 'Architect''s toolkit'\n"
            "---\n"
        ),
    )
    _write_skill(
        sdir,
        "missing-fm-skill",
        raw_content="# No frontmatter here\nJust markdown body.\n",
    )
    _write_skill(
        sdir,
        "malformed-fm-skill",
        raw_content="---\nnot a key value line\n---\n",
    )
    _write_skill(
        sdir,
        "unclosed-fm-skill",
        raw_content="---\nname: unclosed\ndescription: never closed\n",
    )

    # Also verify _parse_frontmatter direct folded/literal behavior, column-0 closing ---,
    # and quote preservation on multi-quoted invalid YAML scalars
    parsed_folded = _parse_frontmatter("---\nname: a\ndescription: >\n  hello\n  world\n---\n")
    assert parsed_folded == {"name": "a", "description": "hello world"}
    parsed_literal = _parse_frontmatter("---\nname: a\ndescription: |\n  line1\n  line2\n---\n")
    assert parsed_literal == {"name": "a", "description": "line1\nline2"}
    parsed_indented_sep = _parse_frontmatter(
        "---\nname: divider\ndescription: |\n  above\n  ---\n  below\n---\n# Body\n"
    )
    assert parsed_indented_sep == {"name": "divider", "description": "above\n---\nbelow"}
    parsed_multiquote = _parse_frontmatter(
        '---\nname: mq\ndesc_dbl: "foo" and "bar"\ndesc_sgl: \'foo\' and \'bar\'\n---\n'
    )
    assert parsed_multiquote == {
        "name": "mq",
        "desc_dbl": '"foo" and "bar"',
        "desc_sgl": "'foo' and 'bar'",
    }

    inv = discover_skills(harnesses=["claude"], home_dir=home)
    by_dir = {s.dir_name: s for s in inv.skills}

    assert by_dir["folded-skill"].description == "First folded line second folded line."
    assert by_dir["literal-skill"].description == "Line one.\nLine two."
    assert by_dir["quoted-skill"].description == 'Handles "quoted" & single\'s values'
    assert by_dir["single-quoted-skill"].description == "Architect's toolkit"

    for bad_dir in ("missing-fm-skill", "malformed-fm-skill", "unclosed-fm-skill"):
        assert by_dir[bad_dir].name == bad_dir
        assert by_dir[bad_dir].description == ""

    assert len(inv.warnings) == 3
    assert all("frontmatter" in w for w in inv.warnings)


def test_discover_skills_resilient_to_broken_cyclic_symlinks_and_bad_utf8(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "home"
    sdir = home / ".claude" / "skills"
    sdir.mkdir(parents=True)

    # Healthy skill
    _write_skill(sdir, "healthy-skill", name="healthy-skill", description="Works reliably")

    # Broken directory symlink
    broken_dir = sdir / "broken-dir"
    broken_dir.symlink_to(tmp_path / "does-not-exist", target_is_directory=True)

    # Cyclic directory symlinks (a -> b -> a)
    loop_a = sdir / "loop-a"
    loop_b = sdir / "loop-b"
    loop_a.symlink_to(loop_b, target_is_directory=True)
    loop_b.symlink_to(loop_a, target_is_directory=True)

    # Broken SKILL.md symlink inside a real dir
    broken_md_dir = sdir / "broken-md-skill"
    broken_md_dir.mkdir()
    (broken_md_dir / "SKILL.md").symlink_to(tmp_path / "missing-skill.md")

    # Invalid UTF-8 bytes
    bad_utf8_dir = sdir / "bad-utf8"
    bad_utf8_dir.mkdir()
    (bad_utf8_dir / "SKILL.md").write_bytes(b"---\nname: bad\n---\n\xff\xfe\x00")

    # Short file ending with incomplete UTF-8 sequence (must warn, not silently trim)
    short_trunc_dir = sdir / "short-incomplete-utf8"
    short_trunc_dir.mkdir()
    (short_trunc_dir / "SKILL.md").write_bytes(b"---\nname: short-bad\n---\n\xe2\x82")

    inv = discover_skills(harnesses=["claude"], home_dir=home)
    assert [s.name for s in inv.skills] == ["healthy-skill"]
    assert len(inv.warnings) >= 5
    joined = "\n".join(inv.warnings)
    assert "broken-dir" in joined
    assert "loop-a" in joined
    assert "broken-md-skill" in joined
    assert "bad-utf8" in joined
    assert "short-incomplete-utf8" in joined

    # Simulated Windows broken NTFS junction (is_symlink() False, _is_symlink_or_junction() True) emits warning
    fake_junc = sdir / "broken-junction"
    real_is_sym_or_junc = __import__(
        "stewardkit.skills", fromlist=["_is_symlink_or_junction"]
    )._is_symlink_or_junction
    real_iterdir = Path.iterdir

    def _iterdir_with_junc(self: Path):  # type: ignore[no-untyped-def]
        entries = list(real_iterdir(self))
        if self == sdir:
            entries.append(fake_junc)
        return iter(entries)

    def _fake_junction(p: Path) -> bool:
        if p == fake_junc:
            return True
        return real_is_sym_or_junc(p)

    monkeypatch.setattr(Path, "iterdir", _iterdir_with_junc)
    monkeypatch.setattr("stewardkit.skills._is_symlink_or_junction", _fake_junction)
    inv_junc = discover_skills(harnesses=["claude"], home_dir=home)
    assert any("broken-junction" in w and "broken symlink" in w for w in inv_junc.warnings)


def test_discover_skills_64kib_multibyte_utf8_truncation_safety(tmp_path: Path) -> None:
    home = tmp_path / "home"
    sdir = home / ".claude" / "skills"

    # 1. Valid >64 KiB file with a 3-byte UTF-8 character ('€' = \xe2\x82\xac) straddling byte 65,536
    header_3 = b"---\nname: large-euro\ndescription: Handles euro currency\n---\n"
    pad_len_3 = (_MAX_SKILL_READ_BYTES - 1) - len(header_3)
    euro_dir = sdir / "large-euro"
    euro_dir.mkdir(parents=True)
    (euro_dir / "SKILL.md").write_bytes(header_3 + (b"a" * pad_len_3) + "€tail".encode("utf-8"))

    # 2. Valid >64 KiB file with a 4-byte UTF-8 emoji ('🚀' = \xf0\x9f\x9a\x80) straddling byte 65,536
    header_4 = b"---\nname: large-rocket\ndescription: Launches rockets\n---\n"
    pad_len_4 = (_MAX_SKILL_READ_BYTES - 2) - len(header_4)
    rocket_dir = sdir / "large-rocket"
    rocket_dir.mkdir(parents=True)
    (rocket_dir / "SKILL.md").write_bytes(header_4 + (b"b" * pad_len_4) + "🚀more".encode("utf-8"))

    # 3. >64 KiB file with invalid 0xFF right at byte 65,535 must still trigger invalid UTF-8 warning
    header_bad = b"---\nname: large-corrupt\ndescription: Bad tail byte\n---\n"
    pad_len_bad = (_MAX_SKILL_READ_BYTES - 1) - len(header_bad)
    corrupt_dir = sdir / "large-corrupt"
    corrupt_dir.mkdir(parents=True)
    (corrupt_dir / "SKILL.md").write_bytes(header_bad + (b"c" * pad_len_bad) + b"\xfftrailing")

    inv = discover_skills(harnesses=["claude"], home_dir=home)
    assert [s.name for s in inv.skills] == ["large-euro", "large-rocket"]
    assert len(inv.warnings) == 1
    assert "large-corrupt" in inv.warnings[0]
    assert "invalid UTF-8" in inv.warnings[0]


def test_discover_skills_skips_non_regular_skill_md_without_blocking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "home"
    sdir = home / ".claude" / "skills"
    _write_skill(sdir, "healthy", name="healthy", description="Regular file skill")

    # 1. Cross-platform mocked stat returning FIFO mode
    _write_skill(
        sdir,
        "mocked-fifo",
        name="mocked-fifo",
        description="Should never be opened",
    )
    real_stat = os.stat

    class _FakeStat:
        st_mode = stat.S_IFIFO | 0o600

    def _guarded_stat(path: os.PathLike[str] | str, *args: object, **kwargs: object) -> object:
        if not isinstance(path, int):
            p = Path(path)
            if p.name == "SKILL.md" and p.parent.name == "mocked-fifo":
                return _FakeStat()
        return real_stat(path, *args, **kwargs)  # type: ignore[arg-type]

    # 2. Real POSIX FIFO when available (would hang forever if opened blocking!)
    has_real_fifo = hasattr(os, "mkfifo")
    if has_real_fifo:
        fifo_dir = sdir / "real-fifo"
        fifo_dir.mkdir(parents=True)
        os.mkfifo(fifo_dir / "SKILL.md")

    monkeypatch.setattr(os, "stat", _guarded_stat)
    inv = discover_skills(harnesses=["claude"], home_dir=home)
    assert [s.name for s in inv.skills] == ["healthy"]
    assert any("mocked-fifo" in w and "non-regular" in w for w in inv.warnings)
    if has_real_fifo:
        assert any("real-fifo" in w and "non-regular" in w for w in inv.warnings)


def test_match_skills_ranking_coverage_prefix_stopwords_and_determinism(tmp_path: Path) -> None:
    def _skill(
        name: str,
        description: str,
        *,
        dir_name: str | None = None,
        category: str | None = None,
    ) -> DiscoveredSkill:
        dn = dir_name or name
        return DiscoveredSkill(
            name=name,
            description=description,
            dir_name=dn,
            category=category,
            path=tmp_path / dn / "SKILL.md",
            harnesses=("claude",),
            managed=False,
        )

    inv = SkillsInventory(
        skills=[
            _skill(
                "agency-api-tester",
                "Expert API testing and contract validation specialist",
                category="testing",
            ),
            _skill(
                "agency-backend-architect",
                "Senior backend architecture specialist with security best practices",
                category="engineering",
            ),
            _skill(
                "agency-code-reviewer",
                "Expert code review specialist focusing on correctness and maintainability",
                category="engineering",
            ),
            _skill(
                "agency-cpp-specialist",
                "Systems developer proficient in C++, C#, CI/CD pipelines, and Node.js",
                category="engineering",
            ),
            _skill(
                "agency-rapid-prototyper",
                "Builds fast MVP prototypes and quick proof-of-concept demos",
                category="engineering",
            ),
            _skill(
                "agency-security-auditor",
                "Security compliance auditor performing threat modeling and audit checks",
                category="security",
            ),
            _skill(
                "agency-security-ops",
                "Cloud security operations engineer",
                category="operations",
            ),
            _skill(
                "alpha-tied",
                "Specialized widget handler for the platform",
            ),
            _skill(
                "beta-tied",
                "Specialized widget handler for the platform",
            ),
        ],
        harnesses_scanned=("claude",),
        require_specialist_skills=False,
        recommended_specialist_catalog=DEFAULT_SPECIALIST_CATALOG,
        warnings=[],
    )

    # 1. Exact name match beats description-only match
    sec_matches = match_skills("security", inv, limit=5)
    assert sec_matches[0].skill.name in {"agency-security-auditor", "agency-security-ops"}
    names = [m.skill.name for m in sec_matches]
    assert names.index("agency-security-auditor") < names.index("agency-backend-architect")

    # 2. Multi-word coverage bonus: matching both 'security' and 'audit' beats 'security' alone
    audit_matches = match_skills("security audit", inv, limit=5)
    assert audit_matches[0].skill.name == "agency-security-auditor"
    assert audit_matches[0].matched_tokens == ("security", "audit")
    assert audit_matches[0].score > audit_matches[1].score

    # 3. Prefix/stem matching: 'review' <-> 'reviewer', 'architect' <-> 'architecture'
    review_matches = match_skills("review", inv, limit=3)
    assert review_matches[0].skill.name == "agency-code-reviewer"
    arch_matches = match_skills("architecture", inv, limit=3)
    assert arch_matches[0].skill.name == "agency-backend-architect"

    # 4. Short phrase boundary guard: 'api' matches api-tester and NOT rapid-prototyper
    api_matches = match_skills("api", inv, limit=5)
    assert api_matches[0].skill.name == "agency-api-tester"
    assert all(m.skill.name != "agency-rapid-prototyper" for m in api_matches)

    # 5. Special symbols and compounds: C++, C#, CI/CD, Node.js
    for query in ("c++", "c#", "ci/cd", "node.js"):
        sym_matches = match_skills(query, inv, limit=3)
        assert sym_matches and sym_matches[0].skill.name == "agency-cpp-specialist"

    # 6. Stopword filtering and all-stopword fallback
    with_stop = match_skills("the security for an audit", inv, limit=3)
    assert with_stop[0].skill.name == "agency-security-auditor"
    assert with_stop[0].matched_tokens == ("security", "audit")

    all_stop = match_skills("the", inv, limit=5)
    assert {m.skill.name for m in all_stop} == {"alpha-tied", "beta-tied"}

    # 7. Limit cap and deterministic tie-breaking
    tied = match_skills("widget handler", inv, limit=2)
    assert [m.skill.name for m in tied] == ["alpha-tied", "beta-tied"]
    assert tied[0].score == tied[1].score
    capped = match_skills("widget handler", inv, limit=1)
    assert [m.skill.name for m in capped] == ["alpha-tied"]

    # 8. Zero-match and punctuation-only queries return []
    assert match_skills("quantum underwater basket weaving", inv) == []
    assert match_skills("---", inv) == []


def test_skills_validation_and_error_handling(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    empty_inv = SkillsInventory(
        skills=[],
        harnesses_scanned=("claude",),
        require_specialist_skills=False,
        recommended_specialist_catalog=DEFAULT_SPECIALIST_CATALOG,
        warnings=[],
    )

    with pytest.raises(SkillsError, match="unknown harness"):
        discover_skills(harnesses=["nonexistent"], home_dir=tmp_path)
    with pytest.raises(SkillsError, match="at least one harness"):
        discover_skills(harnesses=[], home_dir=tmp_path)
    with pytest.raises(SkillsError, match="does not exist"):
        discover_skills(repo_root=tmp_path / "missing-repo", home_dir=tmp_path)

    file_not_dir = tmp_path / "plain.txt"
    file_not_dir.write_text("hi", encoding="utf-8")
    with pytest.raises(SkillsError, match="not a directory"):
        discover_skills(repo_root=file_not_dir, home_dir=tmp_path)

    with pytest.raises(SkillsError, match="non-empty"):
        match_skills("   ", empty_inv)
    with pytest.raises(SkillsError, match="limit"):
        match_skills("security", empty_inv, limit=0)
    with pytest.raises(SkillsError, match="limit"):
        match_skills("security", empty_inv, limit=-3)
    with pytest.raises(SkillsError, match="limit"):
        match_skills("security", empty_inv, limit=True)

    repo = tmp_path / "repo"
    repo.mkdir()

    # CLI error paths (human & JSON)
    rc = main(["skills", "list", str(repo), "--home", str(tmp_path), "--harness", "bogus"])
    assert rc == 1
    assert "unknown harness" in capsys.readouterr().err

    rc = main(
        ["skills", "list", str(tmp_path / "no-such-repo"), "--home", str(tmp_path), "--json"]
    )
    assert rc == 1
    err_payload = json.loads(capsys.readouterr().out)
    assert err_payload["ok"] is False
    assert "does not exist" in err_payload["error"]

    rc = main(["skills", "match", "   ", "--repo", str(repo), "--home", str(tmp_path), "--json"])
    assert rc == 1
    err_payload = json.loads(capsys.readouterr().out)
    assert err_payload["ok"] is False
    assert "non-empty" in err_payload["error"]

    rc = main(["skills", "match", "security", "--limit", "0", "--repo", str(repo), "--home", str(tmp_path)])
    assert rc == 1
    assert "limit" in capsys.readouterr().err

    rc = main(
        [
            "skills",
            "match",
            "security",
            "--repo",
            str(repo),
            "--home",
            str(tmp_path),
            "--harness",
            "bogus",
            "--json",
        ]
    )
    assert rc == 1
    err_payload = json.loads(capsys.readouterr().out)
    assert err_payload["ok"] is False
    assert "unknown harness" in err_payload["error"]


def test_discover_skills_project_and_global_config_integration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "home"
    _write_skill(
        home / ".claude" / "skills",
        "claude-only-skill",
        name="claude-only-skill",
        description="Installed only for Claude",
    )
    _write_skill(
        home / ".gemini" / "config" / "skills",
        "ag-only-skill",
        name="ag-only-skill",
        description="Installed only for Antigravity",
    )

    # 1. Project Mode with .stewardkit.toml restricting harnesses and custom catalog
    project_repo = tmp_path / "project-repo"
    init_repo(
        project_repo,
        harnesses=["claude"],
        require_specialist_skills=True,
        recommended_specialist_catalog="https://example.invalid/project-catalog",
    )
    inv_proj = discover_skills(repo_root=project_repo, home_dir=home)
    assert inv_proj.harnesses_scanned == ("claude",)
    assert inv_proj.require_specialist_skills is True
    assert inv_proj.recommended_specialist_catalog == "https://example.invalid/project-catalog"
    assert [s.name for s in inv_proj.skills] == ["claude-only-skill"]

    # Explicit --harness override bypasses project's harnesses list
    inv_override = discover_skills(
        repo_root=project_repo,
        harnesses=["antigravity"],
        home_dir=home,
    )
    assert inv_override.harnesses_scanned == ("antigravity",)
    assert [s.name for s in inv_override.skills] == ["ag-only-skill"]

    # 2. Global Mode (no .stewardkit.toml) picks up user config.toml under custom home
    #    and ignores ambient XDG_CONFIG_HOME outside custom home.
    outside_xdg = tmp_path / "outside-xdg"
    outside_xdg.mkdir()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(outside_xdg))

    uc_path = user_config_path(home=home)
    write_user_config(
        uc_path,
        profile="strict",
        require_specialist_skills=True,
    )
    # Add a custom recommended_specialist_catalog in user config
    uc_text = uc_path.read_text(encoding="utf-8")
    uc_text = uc_text.replace(
        "require_specialist_skills = true",
        'require_specialist_skills = true\nrecommended_specialist_catalog = "https://example.invalid/user-catalog"',
    )
    uc_path.write_text(uc_text, encoding="utf-8")

    global_repo = tmp_path / "global-repo"
    global_repo.mkdir()
    inv_global = discover_skills(repo_root=global_repo, home_dir=home)
    assert inv_global.require_specialist_skills is True
    assert inv_global.recommended_specialist_catalog == "https://example.invalid/user-catalog"
    assert [s.name for s in inv_global.skills] == ["ag-only-skill", "claude-only-skill"]


def test_cli_skills_list_and_match_human_and_json_output(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "home"
    repo = tmp_path / "repo"
    init_repo(
        repo,
        harnesses=["antigravity", "claude"],
        require_specialist_skills=True,
        recommended_specialist_catalog="https://example.invalid/catalog",
    )

    # 1. Empty inventory: list & match return exit 0 with helpful advisories
    rc = main(["skills", "list", str(repo), "--home", str(home)])
    assert rc == 0
    out_empty_list = capsys.readouterr().out
    assert "no specialist skills found" in out_empty_list
    assert "https://example.invalid/catalog" in out_empty_list

    rc = main(["skills", "match", "security", "audit", "--repo", str(repo), "--home", str(home)])
    assert rc == 0
    out_empty_match = capsys.readouterr().out
    assert "unmatched" in out_empty_match
    assert "require_specialist_skills = true" in out_empty_match
    assert "https://example.invalid/catalog" in out_empty_match

    rc = main(
        [
            "skills",
            "match",
            "security",
            "audit",
            "--repo",
            str(repo),
            "--home",
            str(home),
            "--json",
        ]
    )
    assert rc == 0
    zero_json = json.loads(capsys.readouterr().out)
    assert zero_json["ok"] is True
    assert zero_json["query"] == "security audit"
    assert zero_json["matched"] is False
    assert zero_json["count"] == 0
    assert zero_json["matches"] == []
    assert zero_json["require_specialist_skills"] is True
    assert zero_json["recommended_specialist_catalog"] == "https://example.invalid/catalog"

    # 2. Populate skills (specialist + managed + malformed for WARN row)
    _write_skill(
        home / ".gemini" / "config" / "skills",
        "backend-architect",
        name="agency-backend-architect",
        description="Senior backend architect building scalable, secure APIs and distributed microservices across cloud platforms.",
    )
    _write_skill(
        home / ".claude" / "skills",
        "security/appsec-engineer",
        name="agency-appsec-engineer",
        description="Application security audit and threat modeling specialist",
    )
    _write_skill(
        home / ".claude" / "skills",
        MANAGED_SKILL_NAMES[0],
        name=MANAGED_SKILL_NAMES[0],
        description="StewardKit onboarding",
    )
    _write_skill(
        home / ".claude" / "skills",
        "no-fm-skill",
        raw_content="# Missing frontmatter\n",
    )

    # Human table mode for `skills list`
    rc = main(["skills", "list", str(repo), "--home", str(home)])
    assert rc == 0
    out_list = capsys.readouterr().out
    assert "agency-appsec-engineer" in out_list
    assert "agency-backend-architect" in out_list
    assert "no-fm-skill" in out_list
    assert MANAGED_SKILL_NAMES[0] not in out_list
    assert "WARN" in out_list
    assert "3 skill(s)" in out_list

    # JSON mode for `skills list` with --include-managed and comma-separated --harness
    rc = main(
        [
            "skills",
            "list",
            str(repo),
            "--home",
            str(home),
            "--harness",
            "claude,antigravity",
            "--include-managed",
            "--json",
        ]
    )
    assert rc == 0
    list_json = json.loads(capsys.readouterr().out)
    assert list_json["ok"] is True
    assert list_json["count"] == 4
    assert list_json["harnesses_scanned"] == ["antigravity", "claude"]
    assert list_json["require_specialist_skills"] is True
    assert list_json["recommended_specialist_catalog"] == "https://example.invalid/catalog"
    assert len(list_json["warnings"]) == 1
    assert set(list_json["skills"][0]) == {
        "name",
        "dir_name",
        "category",
        "description",
        "path",
        "harnesses",
        "managed",
    }
    by_name = {item["name"]: item for item in list_json["skills"]}
    assert by_name[MANAGED_SKILL_NAMES[0]]["managed"] is True
    assert by_name["agency-appsec-engineer"]["category"] == "security"

    # Human table mode for `skills match` (multi-word unquoted)
    rc = main(
        [
            "skills",
            "match",
            "security",
            "audit",
            "--repo",
            str(repo),
            "--home",
            str(home),
            "--limit",
            "2",
        ]
    )
    assert rc == 0
    out_match = capsys.readouterr().out
    assert "#1 (" in out_match
    assert "agency-appsec-engineer" in out_match
    assert "SKILL.md" in out_match

    # JSON mode for `skills match`
    rc = main(
        [
            "skills",
            "match",
            "security",
            "audit",
            "--repo",
            str(repo),
            "--home",
            str(home),
            "--limit",
            "2",
            "--json",
        ]
    )
    assert rc == 0
    match_json = json.loads(capsys.readouterr().out)
    assert match_json["ok"] is True
    assert match_json["query"] == "security audit"
    assert match_json["matched"] is True
    assert match_json["limit"] == 2
    assert match_json["count"] >= 1
    assert match_json["harnesses_scanned"] == ["antigravity", "claude"]
    first = match_json["matches"][0]
    assert first["rank"] == 1
    assert first["name"] == "agency-appsec-engineer"
    assert first["score"] > 0
    assert first["matched_tokens"] == ["security", "audit"]
    assert set(first) == {
        "rank",
        "score",
        "matched_tokens",
        "name",
        "dir_name",
        "category",
        "description",
        "path",
        "harnesses",
    }


def test_cli_skills_human_output_sanitizes_terminal_escapes_bidi_and_row_forgery(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "home"
    repo = tmp_path / "repo"
    init_repo(repo, harnesses=["claude"])

    # Inject ANSI escapes and newline row-forgery into .stewardkit.toml catalog URL
    cfg_path = repo / ".stewardkit.toml"
    cfg_text = cfg_path.read_text(encoding="utf-8")
    cfg_text = cfg_text.replace(
        f'recommended_specialist_catalog = "{DEFAULT_SPECIALIST_CATALOG}"',
        'recommended_specialist_catalog = "https://example.invalid/cat\\u001b[31m\\u202e\\nFORGED  col  row"',
    )
    cfg_path.write_text(cfg_text, encoding="utf-8")

    forbidden_chars = (
        "\x1b",
        "\x9b",
        "\x9d",
        "\x90",
        "\x98",
        "\x9e",
        "\x9f",
        "\x07",
        "\x7f",
        "\u2028",
        "\u2029",
        "\u202e",
        "\u2066",
    )

    # 1. Empty inventory human output (list + match with malicious query)
    rc = main(["skills", "list", str(repo), "--home", str(home)])
    assert rc == 0
    out_empty_list = capsys.readouterr().out
    assert len(out_empty_list.splitlines()) == 1
    assert all(ch not in out_empty_list for ch in forbidden_chars)
    assert "https://example.invalid/cat" in out_empty_list

    rc = main(
        [
            "skills",
            "match",
            "unmatched\x1b[31m\u202e\nFORGED",
            "--repo",
            str(repo),
            "--home",
            str(home),
        ]
    )
    assert rc == 0
    out_empty_match = capsys.readouterr().out
    assert len(out_empty_match.splitlines()) == 1
    assert all(ch not in out_empty_match for ch in forbidden_chars)

    # 2. Malicious skill frontmatter + mid-escape 80-char truncation + BiDi warning path
    sdir = home / ".claude" / "skills"
    mid_trunc_desc = (
        "Click \x1b]8;;https://evil.invalid\x07Here\x1b]8;;\x07 "
        "\x1b]52;c;cHduZWQ=\x07\x9d0;evil\x9c\x1bP1$q\x1b\\\u2028"
        + ("a" * 62)
        + "\x1b[31;1;4m"
        + ("z" * 20)
    )
    evil_name = "evil-audit\x1b[31m\u202e\x07\x7f\x9b31m\nFORGED  claude  spoof"
    _write_skill(
        sdir,
        "evil-skill",
        raw_content=(
            "---\n"
            f"name: {json.dumps(evil_name)}\n"
            f"description: {json.dumps(mid_trunc_desc)}\n"
            "---\n# Body\n"
        ),
    )
    # Straddle an ANSI CSI sequence right across raw index 77..80 to verify sanitize-before-truncate
    trunc_escape_desc = ("a" * 76) + "\x1b[31;1;4m" + ("b" * 20)
    _write_skill(
        sdir,
        "trunc-escape-skill",
        raw_content=(
            "---\n"
            "name: trunc-escape-skill\n"
            f"description: {json.dumps(trunc_escape_desc)}\n"
            "---\n# Body\n"
        ),
    )
    # Create a warning whose path contains BiDi override to verify warning sanitization
    _write_skill(
        sdir,
        "warn\u202eskill",
        raw_content="# No frontmatter\n",
    )

    rc = main(["skills", "list", str(repo), "--home", str(home)])
    assert rc == 0
    out_list = capsys.readouterr().out
    # Expect exactly 5 lines: 3 skills + 1 INFO summary + 1 WARN warning (no forged rows)
    assert len(out_list.splitlines()) == 5
    assert all(ch not in out_list for ch in forbidden_chars)
    assert "Click Here" in out_list
    assert "cHduZWQ=" not in out_list
    assert ("a" * 76) + "b..." in out_list

    rc = main(["skills", "match", "evil", "audit", "--repo", str(repo), "--home", str(home)])
    assert rc == 0
    out_match = capsys.readouterr().out
    # Expect exactly 2 lines: 1 matched skill + 1 WARN warning (no forged rows)
    assert len(out_match.splitlines()) == 2
    assert all(ch not in out_match for ch in forbidden_chars)
    assert "Click Here" in out_match
    assert "cHduZWQ=" not in out_match

    # 3. Linear-time ReDoS hardening (CWE-1333) and ESC-aborted OSC payload stripping
    for payload, expected in (
        ("\x9d" * 20_000 + "\x1bX", ""),
        ("\x90" * 20_000 + "\x1bX", ""),
        ("\x1b[" + ("0" * 20_000), "[" + ("0" * 20_000)),
        ("\x9b" + ("0" * 20_000), "0" * 20_000),
    ):
        t0 = time.monotonic()
        assert _sanitize_terminal_text(payload) == expected
        assert time.monotonic() - t0 < 1.0

    assert _sanitize_terminal_text("\x1b]52;c;cHduZWQ=\x1b[31mhi") == "hi"


def test_skills_unpaired_surrogates_safe_in_frontmatter_and_json_output(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "home"
    repo = tmp_path / "repo"
    init_repo(repo, harnesses=["claude"])
    sdir = home / ".claude" / "skills"

    _write_skill(
        sdir,
        "surrogate-skill",
        raw_content=(
            "---\n"
            'name: "surrogate-\\uD800-skill"\n'
            'description: "Contains lone \\uDFFF surrogate audit"\n'
            "---\n# Body\n"
        ),
    )
    _write_skill(
        sdir,
        "rocket-skill",
        raw_content=(
            "---\n"
            'name: "rocket-skill"\n'
            'description: "Valid surrogate pair \\uD83D\\uDE80 launch"\n'
            "---\n# Body\n"
        ),
    )

    inv = discover_skills(harnesses=["claude"], home_dir=home)
    by_dir = {s.dir_name: s for s in inv.skills}
    assert by_dir["surrogate-skill"].name == r"surrogate-\uD800-skill"
    assert by_dir["surrogate-skill"].description == r"Contains lone \uDFFF surrogate audit"
    assert by_dir["rocket-skill"].description == "Valid surrogate pair 🚀 launch"

    for argv in (
        ["skills", "list", str(repo), "--home", str(home)],
        ["skills", "list", str(repo), "--home", str(home), "--json"],
        ["skills", "match", "surrogate", "--repo", str(repo), "--home", str(home)],
        ["skills", "match", "surrogate", "--repo", str(repo), "--home", str(home), "--json"],
    ):
        rc = main(argv)
        assert rc == 0
        out = capsys.readouterr().out
        out.encode("utf-8")
        if "--json" in argv:
            payload = json.loads(out)
            assert payload["ok"] is True

    # Defense-in-depth: _emit_json sanitizes raw lone surrogates (e.g. POSIX surrogateescape paths)
    _emit_json({"ok": True, "path": "/tmp/bad-\ud800-dir/SKILL.md"})
    raw_json_out = capsys.readouterr().out
    raw_json_out.encode("utf-8")
    parsed = json.loads(raw_json_out)
    assert parsed["path"] == "/tmp/bad-\ufffd-dir/SKILL.md"


def test_discover_skills_handles_permission_error_on_exists_without_aborting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "home"
    claude_dir = home / ".claude" / "skills"
    ag_dir = home / ".gemini" / "config" / "skills"

    # 1. Healthy sibling skill under claude
    _write_skill(claude_dir, "healthy-skill", name="healthy-skill", description="Works fine")

    # 2. Skill root symlink for antigravity (sdir.exists() site)
    ag_target = tmp_path / "ag-target"
    ag_target.mkdir(parents=True)
    ag_dir.parent.mkdir(parents=True, exist_ok=True)
    ag_dir.symlink_to(ag_target, target_is_directory=True)

    # 3. Skill directory symlink under claude (entry.exists() site)
    dir_target = tmp_path / "dir-target"
    dir_target.mkdir(parents=True)
    bad_dir_link = claude_dir / "unreadable-dir-link"
    bad_dir_link.symlink_to(dir_target, target_is_directory=True)

    # 4. SKILL.md symlink under claude (canonical.exists() site)
    md_target = tmp_path / "md-target-SKILL.md"
    md_target.write_text("---\nname: target\n---\n", encoding="utf-8")
    bad_md_dir = claude_dir / "unreadable-md-dir"
    bad_md_dir.mkdir(parents=True)
    (bad_md_dir / "SKILL.md").symlink_to(md_target)
    resolved_md_target = md_target.resolve()

    # 5. Unreadable repo root (resolved_repo.exists() site)
    denied_repo = tmp_path / "denied-repo"
    denied_repo.mkdir()
    resolved_denied_repo = denied_repo.resolve()

    real_exists = Path.exists
    denied_paths = {ag_dir, bad_dir_link, resolved_md_target, resolved_denied_repo}

    def _guarded_exists(self: Path, *args: object, **kwargs: object) -> bool:
        if self in denied_paths:
            raise PermissionError(f"permission denied: {self}")
        return real_exists(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "exists", _guarded_exists)

    inv = discover_skills(harnesses=["antigravity", "claude"], home_dir=home)
    assert [s.name for s in inv.skills] == ["healthy-skill"]
    joined = "\n".join(inv.warnings)
    assert str(ag_dir) in joined
    assert str(bad_dir_link) in joined
    assert "unreadable-md-dir" in joined

    with pytest.raises(SkillsError, match="unable to inspect repository directory"):
        discover_skills(repo_root=denied_repo, home_dir=home)


def test_match_skills_phrase_boundaries_and_non_empty_matched_tokens(tmp_path: Path) -> None:
    def _skill(name: str, description: str) -> DiscoveredSkill:
        return DiscoveredSkill(
            name=name,
            description=description,
            dir_name=name,
            category=None,
            path=tmp_path / name / "SKILL.md",
            harnesses=("claude",),
            managed=False,
        )

    greenhouse_only = SkillsInventory(
        skills=[
            _skill(
                "greenhouse-keeper",
                "Manages the apiculture greenhouse and tends the goblin fern",
            ),
        ],
        harnesses_scanned=("claude",),
        require_specialist_skills=False,
        recommended_specialist_catalog=DEFAULT_SPECIALIST_CATALOG,
        warnings=[],
    )

    assert match_skills("the api", greenhouse_only) == []
    assert match_skills("the go", greenhouse_only) == []

    inv = SkillsInventory(
        skills=[
            greenhouse_only.skills[0],
            _skill("api-gateway-helper", "Calls the api endpoint and runs the go binary"),
            _skill("agency-security-auditor", "Security compliance auditor and threat modeler"),
            _skill("agency-code-reviewer", "Expert code review specialist for pull requests"),
        ],
        harnesses_scanned=("claude",),
        require_specialist_skills=False,
        recommended_specialist_catalog=DEFAULT_SPECIALIST_CATALOG,
        warnings=[],
    )

    api_matches = match_skills("the api", inv)
    assert [m.skill.name for m in api_matches] == ["api-gateway-helper"]
    assert api_matches[0].matched_tokens == ("api",)

    go_matches = match_skills("the go", inv)
    assert [m.skill.name for m in go_matches] == ["api-gateway-helper"]
    assert go_matches[0].matched_tokens == ("go",)

    audit_matches = match_skills("security audit", inv)
    assert audit_matches[0].skill.name == "agency-security-auditor"
    assert audit_matches[0].matched_tokens == ("security", "audit")

    review_matches = match_skills("review", inv)
    assert review_matches[0].skill.name == "agency-code-reviewer"
    assert review_matches[0].matched_tokens == ("review",)

    code_review_matches = match_skills("code review", inv)
    assert code_review_matches[0].skill.name == "agency-code-reviewer"
    assert code_review_matches[0].matched_tokens == ("code", "review")


def test_infer_domains_and_match_skills_from_paths_security_and_pause(tmp_path: Path) -> None:
    paths = [
        ".github/workflows/ci.yml",
        "scripts/release.py",
        "Dockerfile.prod",
        "Makefile",
        "docs/guide.md",
        "README.md",
        "tests/test_app.py",
        "src/widget.spec.ts",
        "src/App.tsx",
        "styles/main.scss",
        "migrations/001_init.sql",
        "prisma/schema.prisma",
        "ios/AppDelegate.swift",
        "android/MainActivity.kt",
        "scenes/player.gd",
        "shaders/water.gdshader",
        "skills/custom-skill/SKILL.md",
        "src/server.py",
        "cmd/worker.go",
    ]
    inferred = infer_domains_from_paths(paths, security_sensitive=False, include_code_review=True)
    domain_map = {dom: (query, files) for dom, query, files in inferred}
    assert list(domain_map.keys()) == [
        "devops",
        "documentation",
        "testing",
        "frontend",
        "database",
        "mobile",
        "game-dev",
        "prompt-engineering",
        "backend",
        "code-review",
    ]
    assert domain_map["devops"][1] == (
        ".github/workflows/ci.yml",
        "scripts/release.py",
        "Dockerfile.prod",
        "Makefile",
    )
    assert domain_map["testing"][1] == ("tests/test_app.py", "src/widget.spec.ts")
    assert domain_map["backend"][1] == ("src/server.py", "cmd/worker.go")
    assert domain_map["prompt-engineering"][1] == ("skills/custom-skill/SKILL.md",)

    # Security-sensitive flag adds security-audit scoped to explicit security_files (or all paths)
    with_sec = infer_domains_from_paths(
        ["src/app.py", ".github/workflows/ci.yml"],
        security_sensitive=True,
        security_files=[".github/workflows/ci.yml"],
        include_code_review=False,
    )
    sec_map = {dom: files for dom, _q, files in with_sec}
    assert "code-review" not in sec_map
    assert sec_map["security-audit"] == (".github/workflows/ci.yml",)

    with_sec_fallback = infer_domains_from_paths(
        ["src/auth.py"],
        security_sensitive=True,
        include_code_review=False,
    )
    assert dict((d, f) for d, _q, f in with_sec_fallback)["security-audit"] == ("src/auth.py",)

    # Empty paths without security_sensitive returns []
    assert infer_domains_from_paths([]) == []

    # include_git_workflow and include_triage emit dedicated routing domains
    with_workflow_triage = infer_domains_from_paths(
        ["src/server.py"],
        include_code_review=True,
        include_git_workflow=True,
        include_triage=True,
    )
    wt_map = {dom: (q, files) for dom, q, files in with_workflow_triage}
    assert "git-workflow" in wt_map
    assert wt_map["git-workflow"] == ("git workflow branching commits", ("src/server.py",))
    assert "triage" in wt_map
    assert wt_map["triage"] == ("reality checker evidence verification qa", ("src/server.py",))
    assert infer_domains_from_paths([], include_git_workflow=True, include_triage=True) == []

    # match_skills_from_paths populates matches, unmatched_domains, and pause_required
    def _skill(name: str, desc: str) -> DiscoveredSkill:
        return DiscoveredSkill(
            name=name,
            description=desc,
            dir_name=name,
            category=None,
            path=tmp_path / name / "SKILL.md",
            harnesses=("claude",),
            managed=False,
        )

    inv_strict = SkillsInventory(
        skills=[
            _skill("agency-backend-architect", "Backend software architecture engineering"),
            _skill("agency-code-reviewer", "Code reviewer review correctness"),
            _skill("agency-appsec-engineer", "Application security audit appsec specialist"),
        ],
        harnesses_scanned=("claude",),
        require_specialist_skills=True,
        recommended_specialist_catalog=DEFAULT_SPECIALIST_CATALOG,
        warnings=[],
    )

    routing_strict = match_skills_from_paths(
        ["src/server.py", "scenes/player.gd"],
        inv_strict,
        security_sensitive=True,
        security_files=["src/server.py"],
        limit=2,
    )
    assert isinstance(routing_strict, DiffSkillRouting)
    by_dom = {d.domain: d for d in routing_strict.domains}
    assert isinstance(by_dom["backend"], DomainSkillMatch)
    assert by_dom["backend"].matched is True
    assert by_dom["backend"].matches[0].skill.name == "agency-backend-architect"
    assert by_dom["code-review"].matched is True
    assert by_dom["security-audit"].matched is True
    assert by_dom["game-dev"].matched is False
    assert routing_strict.unmatched_domains == ("game-dev",)
    assert routing_strict.require_specialist_skills is True
    assert routing_strict.pause_required is True

    # When require_specialist_skills is False, unmatched domains do NOT trigger pause_required
    inv_lenient = SkillsInventory(
        skills=inv_strict.skills,
        harnesses_scanned=("claude",),
        require_specialist_skills=False,
        recommended_specialist_catalog=DEFAULT_SPECIALIST_CATALOG,
        warnings=[],
    )
    routing_lenient = match_skills_from_paths(
        ["src/server.py", "scenes/player.gd"],
        inv_lenient,
        security_sensitive=False,
    )
    assert routing_lenient.unmatched_domains == ("game-dev",)
    assert routing_lenient.pause_required is False

    with pytest.raises(SkillsError, match="limit"):
        match_skills_from_paths(["src/server.py"], inv_lenient, limit=0)


def test_skills_match_from_diff_cli_json_and_validation_errors(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "home"
    sdir = home / ".claude" / "skills"
    _write_skill(
        sdir,
        "backend-architect",
        name="agency-backend-architect",
        description="Backend software architecture engineering expert",
    )
    _write_skill(
        sdir,
        "code-reviewer",
        name="agency-code-reviewer",
        description="Code reviewer review correctness expert",
    )
    _write_skill(
        sdir,
        "appsec-engineer",
        name="agency-appsec-engineer",
        description="Application security audit appsec specialist",
    )
    _write_skill(
        sdir,
        "devops-automator",
        name="agency-devops-automator",
        description="Devops ci cd github actions automation engineer",
    )
    _write_skill(
        sdir,
        "git-workflow-master",
        name="agency-git-workflow-master",
        description="Expert in git workflow branching commits and pull requests",
    )
    _write_skill(
        sdir,
        "reality-checker",
        name="agency-reality-checker",
        description="Evidence verification qa reality checker specialist",
    )

    repo = tmp_path / "repo"
    init_repo(
        repo,
        harnesses=["claude"],
        require_specialist_skills=True,
        require_tests_doc_parity=False,
        min_free_disk_gb=0.0,
    )
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("X = 1\n", encoding="utf-8")
    (repo / "docs").mkdir()
    (repo / "docs" / "findings.md").write_text("# Findings\n", encoding="utf-8")

    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "commit.gpgsign", "false"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "initial"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/routing"], check=True, capture_output=True)

    # Committed changes: backend + CI workflow (security trigger) + exempt findings.md
    (repo / "src" / "app.py").write_text("X = 2\n", encoding="utf-8")
    (repo / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
    (repo / "docs" / "findings.md").write_text("# Findings\n- exempt\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "feature changes"], check=True, capture_output=True)

    # Uncommitted working tree change in an unmatched domain (game-dev)
    (repo / "scenes").mkdir()
    (repo / "scenes" / "level.gd").write_text("extends Node\n", encoding="utf-8")

    # 1. include_working_tree=False excludes uncommitted level.gd -> all domains matched, no pause
    paths_committed, routing_committed, _inv = match_skills_from_diff(
        repo, home_dir=home, include_working_tree=False
    )
    assert sorted(paths_committed) == [".github/workflows/ci.yml", "src/app.py"]
    assert "docs/findings.md" not in paths_committed
    committed_domains = {d.domain: d for d in routing_committed.domains}
    assert set(committed_domains) == {
        "devops",
        "backend",
        "code-review",
        "security-audit",
        "git-workflow",
        "triage",
    }
    assert committed_domains["git-workflow"].matches[0].skill.name == "agency-git-workflow-master"
    assert committed_domains["triage"].matches[0].skill.name == "agency-reality-checker"
    assert routing_committed.unmatched_domains == ()
    assert routing_committed.pause_required is False

    # 2. CLI --from-diff --json includes working tree level.gd -> game-dev unmatched -> pause_required=True
    rc = main(["skills", "match", "--from-diff", "--repo", str(repo), "--home", str(home), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["mode"] == "from-diff"
    assert payload["base_ref"] == "main"
    assert routing_committed.base_ref == "main"
    assert "scenes/level.gd" in payload["files"]
    assert "docs/findings.md" not in payload["files"]
    assert payload["unmatched_domains"] == ["game-dev"]
    assert payload["pause_required"] is True
    dom_names = [d["domain"] for d in payload["domains"]]
    assert "security-audit" in dom_names
    assert "backend" in dom_names

    # 2b. Neutral file adding subprocess.run routes security-audit via hunk detection;
    #     exempt docs/findings.md adding subprocess.run does NOT route security-audit.
    hunk_repo = tmp_path / "hunk_repo"
    init_repo(
        hunk_repo,
        harnesses=["claude"],
        require_specialist_skills=False,
        require_tests_doc_parity=False,
        min_free_disk_gb=0.0,
    )
    (hunk_repo / "src").mkdir()
    (hunk_repo / "src" / "runner.py").write_text("def run() -> int:\n    return 0\n", encoding="utf-8")
    (hunk_repo / "docs").mkdir()
    (hunk_repo / "docs" / "findings.md").write_text("# Findings\n", encoding="utf-8")
    subprocess.run(["git", "init", "-b", "main", str(hunk_repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(hunk_repo), "config", "user.email", "t@e.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(hunk_repo), "config", "user.name", "Test"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(hunk_repo), "config", "commit.gpgsign", "false"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(hunk_repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(hunk_repo), "commit", "-m", "initial"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(hunk_repo), "checkout", "-b", "feat/hunk-sec"], check=True, capture_output=True)

    # First: only exempt file mentions subprocess.run -> no security-audit
    (hunk_repo / "docs" / "findings.md").write_text(
        "# Findings\n- subprocess.run(['id'])\n", encoding="utf-8"
    )
    _ex_paths, ex_routing, _ex_inv = match_skills_from_diff(hunk_repo, home_dir=home)
    assert ex_routing.base_ref == "main"
    assert "security-audit" not in {d.domain for d in ex_routing.domains}

    # Next: neutral src/runner.py adds subprocess.run in working tree -> routes security-audit
    (hunk_repo / "src" / "runner.py").write_text(
        "import subprocess\n\ndef run() -> None:\n    subprocess.run(['true'])\n",
        encoding="utf-8",
    )
    wt_paths, wt_routing, _wt_inv = match_skills_from_diff(
        hunk_repo, home_dir=home, include_working_tree=True
    )
    assert wt_paths == ["src/runner.py"]
    wt_doms = {d.domain: d for d in wt_routing.domains}
    assert "security-audit" in wt_doms
    assert wt_doms["security-audit"].files == ("src/runner.py",)
    assert wt_doms["security-audit"].matches[0].skill.name == "agency-appsec-engineer"

    # Committed hunk also routes security-audit via CLI --from-diff --json
    subprocess.run(["git", "-C", str(hunk_repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(hunk_repo), "commit", "-m", "add subprocess in neutral file"], check=True, capture_output=True)
    rc_hunk = main(
        ["skills", "match", "--from-diff", "--repo", str(hunk_repo), "--home", str(home), "--json"]
    )
    assert rc_hunk == 0
    hunk_payload = json.loads(capsys.readouterr().out)
    assert hunk_payload["base_ref"] == "main"
    assert "security-audit" in [d["domain"] for d in hunk_payload["domains"]]

    # 3. CLI --from-diff human table output
    rc_table = main(["skills", "match", "--from-diff", "--base", "main", "--repo", str(repo), "--home", str(home)])
    assert rc_table == 0
    out_table = capsys.readouterr().out
    assert "MATCH" in out_table
    assert "WARN" in out_table
    assert "game-dev" in out_table
    assert "pause" in out_table

    # 4. CLI validation error cases
    for bad_argv, expected_substr in (
        (["skills", "match", "--repo", str(repo), "--home", str(home)], "--from-diff"),
        (["skills", "match", "backend", "--from-diff", "--repo", str(repo), "--home", str(home)], "cannot combine"),
        (["skills", "match", "backend", "--base", "main", "--repo", str(repo), "--home", str(home)], "--base requires --from-diff"),
        (["skills", "match", "--from-diff", "--base=--evil", "--repo", str(repo), "--home", str(home)], "invalid base ref"),
    ):
        rc_bad = main(bad_argv)
        assert rc_bad == 1
        err_text = capsys.readouterr().err
        assert expected_substr in err_text


def test_skills_match_from_diff_performance_routing_and_audit_toggles(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "home"
    sdir = home / ".claude" / "skills"
    _write_skill(
        sdir,
        "backend-architect",
        name="agency-backend-architect",
        description="Backend software architecture engineering",
    )
    _write_skill(
        sdir,
        "code-reviewer",
        name="agency-code-reviewer",
        description="Code reviewer review correctness",
    )
    _write_skill(
        sdir,
        "appsec-engineer",
        name="agency-appsec-engineer",
        description="Application security audit appsec specialist",
    )
    _write_skill(
        sdir,
        "performance-benchmarker",
        name="agency-performance-benchmarker",
        description="Expert performance testing and optimization specialist",
    )
    _write_skill(
        sdir,
        "devops-automator",
        name="agency-devops-automator",
        description="Devops ci cd github actions automation",
    )

    repo = tmp_path / "repo"
    init_repo(
        repo,
        harnesses=["claude"],
        require_specialist_skills=False,
        require_tests_doc_parity=False,
        min_free_disk_gb=0.0,
    )
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("X = 1\n", encoding="utf-8")

    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "commit.gpgsign", "false"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "initial"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "feat/perf-and-sec"], check=True, capture_output=True)

    # Touch both a security-sensitive CI file and a performance-sensitive query engine file
    (repo / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
    (repo / "src" / "query_engine.py").write_text(
        "import re\nPAT = re.compile(r'abc')\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "add ci and query engine"], check=True, capture_output=True)

    # 1. Both toggles enabled by default -> routes both security-audit and performance-audit
    rc = main(["skills", "match", "--from-diff", "--repo", str(repo), "--home", str(home), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    by_dom = {d["domain"]: d for d in payload["domains"]}
    assert "security-audit" in by_dom
    assert by_dom["security-audit"]["matches"][0]["name"] == "agency-appsec-engineer"
    assert "performance-audit" in by_dom
    assert by_dom["performance-audit"]["matches"][0]["name"] == "agency-performance-benchmarker"
    assert by_dom["performance-audit"]["files"] == ["src/query_engine.py"]

    # 2. Disabling bar.security_audit omits security-audit while retaining performance-audit
    init_repo(
        repo,
        harnesses=["claude"],
        require_specialist_skills=False,
        require_tests_doc_parity=False,
        security_audit=False,
        performance_audit=True,
        min_free_disk_gb=0.0,
        force=True,
    )
    _p1, routing_no_sec, _inv1 = match_skills_from_diff(repo, home_dir=home, include_working_tree=False)
    doms_no_sec = {d.domain for d in routing_no_sec.domains}
    assert "security-audit" not in doms_no_sec
    assert "performance-audit" in doms_no_sec

    # 3. Disabling bar.performance_audit omits performance-audit while retaining security-audit
    init_repo(
        repo,
        harnesses=["claude"],
        require_specialist_skills=False,
        require_tests_doc_parity=False,
        security_audit=True,
        performance_audit=False,
        min_free_disk_gb=0.0,
        force=True,
    )
    _p2, routing_no_perf, _inv2 = match_skills_from_diff(repo, home_dir=home, include_working_tree=False)
    doms_no_perf = {d.domain for d in routing_no_perf.domains}
    assert "security-audit" in doms_no_perf
    assert "performance-audit" not in doms_no_perf

    # 4. Disabling BOTH audit toggles skips full unified `git diff` subprocesses entirely
    init_repo(
        repo,
        harnesses=["claude"],
        require_specialist_skills=False,
        require_tests_doc_parity=False,
        security_audit=False,
        performance_audit=False,
        min_free_disk_gb=0.0,
        force=True,
    )
    recorded_cmds: list[list[str]] = []
    orig_subprocess_run = subprocess.run

    def _spy_subprocess_run(cmd, *args, **kwargs):
        if isinstance(cmd, (list, tuple)):
            recorded_cmds.append([str(part) for part in cmd])
        return orig_subprocess_run(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", _spy_subprocess_run)
    p3, routing_none, _inv3 = match_skills_from_diff(repo, home_dir=home, include_working_tree=True)
    monkeypatch.setattr(subprocess, "run", orig_subprocess_run)

    assert "src/query_engine.py" in p3
    doms_none = {d.domain for d in routing_none.domains}
    assert "security-audit" not in doms_none
    assert "performance-audit" not in doms_none
    assert "backend" in doms_none
    assert "code-review" in doms_none
    full_diff_cmds = [
        cmd for cmd in recorded_cmds if "diff" in cmd and "--name-status" not in cmd
    ]
    assert full_diff_cmds == []
