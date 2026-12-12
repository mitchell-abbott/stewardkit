"""Unit and CLI tests for `stewardkit findings {record,drop,complete,archive}`."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import time

import pytest

from stewardkit.cli import main
from stewardkit.config import (
    ConfigError,
    external_state_base,
    external_state_dir,
    user_config_path,
    write_user_config,
)
from stewardkit.findings import (
    FindingsError,
    _H2_RE,
    _build_archive_col_map,
    _reconcile_archive_row,
    archive_findings,
    complete_branch,
    drop_finding,
    record_finding,
    slugify_branch_name,
)
from stewardkit.installer import init_repo


def _init_git_repo(repo: Path, branch: str = "feat/findings-demo") -> None:
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "checkout", "-b", branch], cwd=repo, check=True, capture_output=True)


def test_findings_record_and_drop_single_file_preserves_dropped_and_escapes_gfm(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fixed_now = datetime(2026, 12, 12, 5, 13, 0, tzinfo=timezone.utc)
    home = tmp_path / "home"
    home.mkdir()
    repo = tmp_path / "repo"
    repo.mkdir()
    init_repo(repo, timezone="America/Chicago", clock_format="12h", scaffold_docs=False)
    _init_git_repo(repo, branch="feat/ledger-cli")

    # 1. Auto-scaffolds docs/findings.md, replaces placeholder row, escapes pipes/backticks/newlines
    rec1 = record_finding(
        repo,
        finding_id="F1|a`b",
        status="Open",
        summary="Handle a|b\r\nand c\\|d safely",
        branch_status="In Review (Round 1)",
        step="Round 1 Review",
        home_dir=home,
        now=fixed_now,
    )
    assert rec1.created_file is True
    assert rec1.updated_existing is False
    assert rec1.written is True
    assert rec1.file == "docs/findings.md"

    findings_path = repo / "docs" / "findings.md"
    text1 = findings_path.read_text(encoding="utf-8")
    assert "| \u2014 | \u2014 | None yet |" not in text1
    assert "``F1\\|a`b``" in text1
    assert "Handle a\\|b and c\\|d safely" in text1
    assert "In Review (Round 1)" in text1
    assert "- **Round 1 Review (Dec 11, 2026, 11:13 PM CST):** Handle a|b and c\\|d safely" in text1

    # 2. Updating existing finding ID edits row in place rather than duplicating it
    rec1_update = record_finding(
        repo,
        finding_id="F1|a`b",
        status="Resolved (Round 1 Fix)",
        summary="Fixed pipe|handling across parser",
        home_dir=home,
        now=fixed_now,
    )
    assert rec1_update.updated_existing is True
    text2 = findings_path.read_text(encoding="utf-8")
    assert text2.count("``F1\\|a`b``") == 1
    assert "Resolved (Round 1 Fix)" in text2

    # 3. Dropping an existing finding and a new finding preserves both rows with reasons & timestamps
    rec2 = record_finding(
        repo,
        finding_id="F2",
        status="Open",
        summary="Hypothetical edge case",
        home_dir=home,
        now=fixed_now,
    )
    assert rec2.updated_existing is False

    dropped_existing = drop_finding(
        repo,
        finding_id="F2",
        reason="Outside Bar | no real instance",
        home_dir=home,
        now=fixed_now,
    )
    assert dropped_existing.updated_existing is True
    assert dropped_existing.status == "Dropped"

    dropped_new = drop_finding(
        repo,
        finding_id="F3",
        reason="Style-only nit moved to nits/",
        summary="Naming polish",
        home_dir=home,
        now=fixed_now,
    )
    assert dropped_new.updated_existing is False
    assert dropped_new.status == "Dropped"

    text3 = findings_path.read_text(encoding="utf-8")
    assert "`F2` | Dropped | Hypothetical edge case \u2014 Dropped: Outside Bar \\| no real instance (Dec 11, 2026, 11:13 PM CST)" in text3
    assert "`F3` | Dropped | Naming polish \u2014 Dropped: Style-only nit moved to nits/ (Dec 11, 2026, 11:13 PM CST)" in text3

    # 4. 5-column table layout (`| ID | Triage | Bar | Status | Summary |`) is preserved cleanly
    five_col_path = repo / "docs" / "findings.md"
    five_col_path.write_text(
        "# Findings & Sweep Log\n\n"
        "## Current Branch Overview\n\n"
        "| Branch | Started (CT) | Status | Next Gate |\n"
        "| --- | --- | --- | --- |\n"
        "| `feat/ledger-cli` | Dec 11, 2026, 9:00 PM CST | Active | Review |\n\n"
        "## Active Branch Steps & Kept Findings\n\n"
        "| ID | Triage | Bar | Status | Summary |\n"
        "| --- | --- | --- | --- | --- |\n"
        "| \u2014 | \u2014 | \u2014 | \u2014 | None yet |\n",
        encoding="utf-8",
    )
    assert (
        main(
            [
                "findings",
                "record",
                str(repo),
                "--id",
                "R1-1",
                "--status",
                "Resolved",
                "--triage",
                "Keep",
                "--bar",
                "Bug",
                "--summary",
                "Pinned bug fix",
                "--home",
                str(home),
                "--json",
            ]
        )
        == 0
    )
    cli_rec = json.loads(capsys.readouterr().out)
    assert cli_rec["ok"] is True
    assert "| `R1-1` | Keep | Bug | Resolved | Pinned bug fix |" in five_col_path.read_text(
        encoding="utf-8"
    )

    # 5. Refuses deletion status and empty drop reason
    with pytest.raises(FindingsError, match="never deleted"):
        record_finding(repo, finding_id="R1-1", status="delete", summary="nope", home_dir=home)
    with pytest.raises(FindingsError, match="reason"):
        drop_finding(repo, finding_id="R1-1", reason="   ", home_dir=home)

    # 6. Control / Unicode line-break / BiDi chars in summary, reason, and step never split rows or inject headings
    ctrl_rec = record_finding(
        repo,
        finding_id="R1-CTRL",
        status="Open",
        summary="Alpha\x1c## Injected\x1eBeta\u2028Gamma\u202e\x07",
        step="Step\x1cOne\u202e\x1eCheck",
        home_dir=home,
        now=fixed_now,
    )
    assert "\x1c" not in ctrl_rec.rendered_markdown
    assert "\x1e" not in ctrl_rec.rendered_markdown
    assert "\u2028" not in ctrl_rec.rendered_markdown
    assert "\u202e" not in ctrl_rec.rendered_markdown
    assert "\x07" not in ctrl_rec.rendered_markdown
    assert "\n" not in ctrl_rec.rendered_markdown

    ctrl_drop = drop_finding(
        repo,
        finding_id="R1-CTRL-DROP",
        reason="Reason\x1c## Fake\x1eEnd\u202e",
        home_dir=home,
        now=fixed_now,
    )
    assert "\x1c" not in ctrl_drop.rendered_markdown
    assert "\x1e" not in ctrl_drop.rendered_markdown
    assert "\u202e" not in ctrl_drop.rendered_markdown
    ctrl_text = five_col_path.read_text(encoding="utf-8")
    assert "\n## Injected" not in ctrl_text
    assert "\n## Fake" not in ctrl_text
    assert "- **Step One Check (" in ctrl_text

    # 7. Linear-time _H2_RE sanity check (no O(N^2) backtracking on long whitespace runs)
    long_h2 = "## a" + (" " * 20000) + "b"
    t_start = time.monotonic()
    m_h2 = _H2_RE.match(long_h2)
    elapsed = time.monotonic() - t_start
    assert m_h2 is not None
    assert elapsed < 0.1
    assert _H2_RE.match("##    ") is None


def test_findings_complete_and_archive_single_file_with_keep_recent(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    repo = tmp_path / "repo"
    repo.mkdir()
    init_repo(repo, timezone="America/Chicago", clock_format="24h", scaffold_docs=False)
    _init_git_repo(repo, branch="feat/alpha")

    t1 = datetime(2026, 12, 10, 18, 0, 0, tzinfo=timezone.utc)
    t2 = datetime(2026, 12, 11, 18, 0, 0, tzinfo=timezone.utc)
    t3 = datetime(2026, 12, 12, 5, 13, 0, tzinfo=timezone.utc)

    # Record a dropped finding first to verify completion & archiving NEVER delete Dropped rows
    drop_finding(
        repo,
        finding_id="D-1",
        reason="Intentional design choice",
        home_dir=home,
        now=t1,
    )

    comp1 = complete_branch(
        repo,
        branch="feat/first",
        merge_commit="1111111",
        summary="First branch | pipe",
        home_dir=home,
        now=t1,
    )
    assert comp1.written is True
    assert comp1.timestamp == "Dec 10, 2026, 12:00 CST"

    comp2 = complete_branch(
        repo,
        branch="feat/second",
        merge_commit="2222222",
        summary="Second branch",
        home_dir=home,
        now=t2,
    )
    assert comp2.written is True

    comp3 = complete_branch(
        repo,
        branch="feat/third",
        merge_commit="abcdef1234",
        summary="Third branch",
        home_dir=home,
        now=t3,
    )
    assert comp3.written is True

    findings_path = repo / "docs" / "findings.md"
    before_arch = findings_path.read_text(encoding="utf-8")
    assert "## Completed Branches" in before_arch
    assert "Completed (Dec 11, 2026, 23:13 CST)" in before_arch
    # Newest completed branch is prepended first
    assert before_arch.index("`feat/third`") < before_arch.index("`feat/second`")
    assert before_arch.index("`feat/second`") < before_arch.index("`feat/first`")

    # Dry-run archive with --keep-recent 1 touches nothing
    dry_arch = archive_findings(repo, keep_recent=1, dry_run=True, home_dir=home)
    assert dry_arch.archived_count == 2
    assert dry_arch.written is False
    assert not (repo / "docs" / "findings-archive.md").exists()

    # Real archive with --keep-recent 1 moves the 2 older rows to docs/findings-archive.md
    assert (
        main(
            [
                "findings",
                "archive",
                str(repo),
                "--keep-recent",
                "1",
                "--home",
                str(home),
                "--json",
            ]
        )
        == 0
    )
    arch_payload = json.loads(capsys.readouterr().out)
    assert arch_payload["ok"] is True
    assert arch_payload["archived_count"] == 2
    assert arch_payload["archive_file"] == "docs/findings-archive.md"

    main_after = findings_path.read_text(encoding="utf-8")
    archive_text = (repo / "docs" / "findings-archive.md").read_text(encoding="utf-8")

    # Newest row retained; older rows moved; Dropped finding untouched in main file
    assert "`feat/third`" in main_after
    assert "`feat/second`" not in main_after
    assert "`feat/first`" not in main_after
    assert "`D-1`" in main_after and "Dropped" in main_after

    assert "`feat/second`" in archive_text
    assert "`feat/first`" in archive_text
    assert "First branch \\| pipe" in archive_text

    # Re-completing same row and archiving again deduplicates exact lines in archive
    complete_branch(
        repo,
        branch="feat/second",
        merge_commit="2222222",
        summary="Second branch",
        home_dir=home,
        now=t2,
    )
    archive_findings(repo, keep_recent=0, home_dir=home)
    archive_text_2 = (repo / "docs" / "findings-archive.md").read_text(encoding="utf-8")
    assert archive_text_2.count("`feat/second`") == 1

    # Branch switch updates `Started (CT)` instead of reusing prior branch's Started timestamp
    findings_path.write_text(
        "# Findings & Sweep Log\n\n"
        "## Current Branch Overview\n\n"
        "| Branch | Started (CT) | Status | Next Gate |\n"
        "| --- | --- | --- | --- |\n"
        "| `feat/branch-a` | Dec 10, 2026, 12:00 CST | Active | Sweep |\n\n"
        "## Active Branch Steps & Kept Findings\n\n"
        "| ID | Status | Summary |\n"
        "| --- | --- | --- |\n"
        "| \u2014 | \u2014 | None yet |\n\n"
        "## Completed Branches\n\n"
        "| Branch | Started | Completed | Merge Commit | Summary |\n"
        "| --- | --- | --- | --- | --- |\n"
        "| \u2014 | \u2014 | \u2014 | \u2014 | None yet |\n",
        encoding="utf-8",
    )
    # Switching to branch-b with record --branch-status updates Started to t2
    record_finding(
        repo,
        finding_id="SW-1",
        status="Open",
        summary="Switch test",
        branch="feat/branch-b",
        branch_status="In Review",
        home_dir=home,
        now=t2,
    )
    after_switch = findings_path.read_text(encoding="utf-8")
    assert "| `feat/branch-b` | Dec 11, 2026, 12:00 CST | In Review | Sweep |" in after_switch

    # Completing a different branch-c sets Started to `—` (never copies branch-b's Started!)
    complete_branch(
        repo,
        branch="feat/branch-c",
        summary="Completed branch C",
        merge_commit="3333333",
        home_dir=home,
        now=t3,
    )
    after_comp_c = findings_path.read_text(encoding="utf-8")
    assert "| `feat/branch-c` | \u2014 | Completed (Dec 11, 2026, 23:13 CST) | Completed branch C |" in after_comp_c
    assert "| `feat/branch-c` | \u2014 | Dec 11, 2026, 23:13 CST | `3333333` | Completed branch C |" in after_comp_c

    # Pre-existing findings-archive.md with mismatched column count reconciles cleanly
    narrow_archive = repo / "docs" / "findings-archive.md"
    narrow_archive.write_text(
        "# Archived Completed Branches\n\n"
        "| Branch | Completed | Summary |\n"
        "| --- | --- | --- |\n"
        "| `feat/old` | Dec 9, 2026, 10:00 CST | Prior archived row |\n",
        encoding="utf-8",
    )
    arch_narrow = archive_findings(repo, keep_recent=0, home_dir=home)
    assert arch_narrow.archived_count == 1
    narrow_after = narrow_archive.read_text(encoding="utf-8")
    assert "| `feat/branch-c` | Dec 11, 2026, 23:13 CST | Completed branch C |" in narrow_after

    # Self-overwrite guard: docs.findings named findings-archive.md fails closed without overwriting
    self_repo = tmp_path / "self_archive_repo"
    self_repo.mkdir()
    init_repo(self_repo, docs_findings="docs/findings-archive.md", scaffold_docs=False)
    _init_git_repo(self_repo, branch="feat/self")
    complete_branch(self_repo, branch="feat/self", summary="Keep intact", home_dir=home, now=t3)
    self_file = self_repo / "docs" / "findings-archive.md"
    before_self = self_file.read_text(encoding="utf-8")
    with pytest.raises(FindingsError, match="into itself"):
        archive_findings(self_repo, keep_recent=0, home_dir=home)
    assert self_file.read_text(encoding="utf-8") == before_self

    # Linear-time column reconciliation (no O(R * C_src * C_dst) blowup on wide mismatched headers)
    wide_src_headers = [f"SrcCol{i}" for i in range(500)]
    wide_dst_headers = [f"DstCol{i}" for i in range(500)]
    wide_rows = [[f"v{r}_{c}" for c in range(500)] for r in range(20)]
    t_rec_start = time.monotonic()
    col_map_info = _build_archive_col_map(wide_src_headers, wide_dst_headers)
    assert col_map_info[1] is False
    for wide_row in wide_rows:
        assert (
            _reconcile_archive_row(
                wide_row,
                wide_src_headers,
                wide_dst_headers,
                col_map_info=col_map_info,
            )
            == wide_row
        )
    # Also verify direct _reconcile_archive_row calls without precomputed map remain linear-time
    assert _reconcile_archive_row(wide_rows[0], wide_src_headers, wide_dst_headers) == wide_rows[0]
    rec_elapsed = time.monotonic() - t_rec_start
    assert rec_elapsed < 0.1

    # Positional overflow fallback and semantic/exact mapping invariants preserved
    assert _reconcile_archive_row(
        ["a", "b", "c"],
        ["SrcX", "SrcY", "SrcZ"],
        ["DstP", "DstQ"],
    ) == ["a", "b; c"]
    assert _reconcile_archive_row(
        ["`feat/x`", "t0", "t1", "`abc1234`", "ok"],
        ["Branch", "Started (CT)", "Completed (CT)", "Merge Commit", "Summary"],
        ["SHA", "Started", "Branch", "Notes"],
    ) == ["`abc1234`", "t0", "`feat/x`", "ok"]


def test_findings_per_branch_directory_lifecycle_archive_and_delete(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fixed_now = datetime(2026, 12, 12, 5, 13, 0, tzinfo=timezone.utc)
    home = tmp_path / "home"
    home.mkdir()
    repo = tmp_path / "team_repo"
    repo.mkdir()
    init_repo(
        repo,
        docs_findings="docs/findings",
        timezone="UTC",
        clock_format="24h",
        scaffold_docs=True,
    )
    _init_git_repo(repo, branch="feat/billing/retries_v2")

    assert slugify_branch_name("feat/billing/retries_v2") == "feat-billing-retries_v2"
    for bad_branch in ("README", "archive", "   ", "///"):
        with pytest.raises(FindingsError):
            slugify_branch_name(bad_branch)

    # 1. Record & drop in per-branch file
    rec = record_finding(
        repo,
        finding_id="B1",
        status="Open",
        summary="Retry backoff off by one",
        home_dir=home,
        now=fixed_now,
    )
    assert rec.storage_mode == "per_branch_dir"
    assert rec.file == "docs/findings/feat-billing-retries_v2.md"
    branch_file = repo / "docs" / "findings" / "feat-billing-retries_v2.md"
    assert branch_file.is_file()

    drp = drop_finding(
        repo,
        finding_id="B2",
        reason="Covered by unit test",
        home_dir=home,
        now=fixed_now,
    )
    assert drp.file == rec.file
    text = branch_file.read_text(encoding="utf-8")
    assert "## Dropped Findings" in text
    assert "`B2` | Dropped | Covered by unit test (Dec 12, 2026, 05:13 UTC)" in text

    # 2. Complete branch updates top status table without removing Dropped Findings
    comp = complete_branch(
        repo,
        summary="All checks green",
        merge_commit="deadbeef",
        home_dir=home,
        now=fixed_now,
    )
    assert comp.storage_mode == "per_branch_dir"
    text_after_comp = branch_file.read_text(encoding="utf-8")
    assert "Completed (Dec 12, 2026, 05:13 UTC)" in text_after_comp
    assert "`deadbeef`" in text_after_comp
    assert "`B2`" in text_after_comp

    # 3. Archive moves file atomically into docs/findings/archive/<slug>.md
    arch = archive_findings(repo, home_dir=home)
    assert arch.archived_count == 1
    assert arch.deleted is False
    assert arch.archive_file == "docs/findings/archive/feat-billing-retries_v2.md"
    assert not branch_file.exists()
    assert (repo / "docs" / "findings" / "archive" / "feat-billing-retries_v2.md").is_file()

    # 4. Explicit --delete honors --dry-run first, then deletes branch file via CLI
    record_finding(
        repo,
        finding_id="B3",
        status="Resolved",
        summary="Second branch item",
        branch="chore/cleanup",
        home_dir=home,
        now=fixed_now,
    )
    cleanup_file = repo / "docs" / "findings" / "chore-cleanup.md"
    assert cleanup_file.is_file()

    dry_del = archive_findings(repo, branch="chore/cleanup", delete=True, dry_run=True, home_dir=home)
    assert dry_del.deleted is True
    assert dry_del.written is False
    assert cleanup_file.is_file()

    assert (
        main(
            [
                "findings",
                "archive",
                str(repo),
                "--branch",
                "chore/cleanup",
                "--delete",
                "--home",
                str(home),
                "--json",
            ]
        )
        == 0
    )
    del_payload = json.loads(capsys.readouterr().out)
    assert del_payload["ok"] is True
    assert del_payload["deleted"] is True
    assert not cleanup_file.exists()
    # README.md is never touched or targetable
    assert (repo / "docs" / "findings" / "README.md").is_file()


def test_findings_global_modes_and_security_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fixed_now = datetime(2026, 12, 12, 5, 13, 0, tzinfo=timezone.utc)
    home = tmp_path / "home"
    home.mkdir()

    # 1. Global Mode (chat): zero files written inside repo; returns rendered Markdown
    chat_repo = tmp_path / "global_chat_repo"
    chat_repo.mkdir()
    chat_rec = record_finding(
        chat_repo,
        finding_id="G1",
        status="Open",
        summary="Chat-only finding",
        branch="feat/chat",
        home_dir=home,
        now=fixed_now,
    )
    assert chat_rec.mode == "global"
    assert chat_rec.state_mode == "chat"
    assert chat_rec.written is False
    assert chat_rec.file == ""
    assert "`G1`" in chat_rec.rendered_markdown
    assert list(chat_repo.iterdir()) == []

    chat_drop = drop_finding(
        chat_repo,
        finding_id="G2",
        reason="Out of bar",
        branch="feat/chat",
        home_dir=home,
        now=fixed_now,
    )
    assert chat_drop.written is False
    assert "Dropped" in chat_drop.rendered_markdown
    assert list(chat_repo.iterdir()) == []

    chat_comp = complete_branch(
        chat_repo,
        summary="Done in chat",
        branch="feat/chat",
        merge_commit="1234567",
        home_dir=home,
        now=fixed_now,
    )
    assert chat_comp.written is False
    assert "`1234567`" in chat_comp.rendered_markdown
    assert list(chat_repo.iterdir()) == []

    chat_arch = archive_findings(chat_repo, home_dir=home)
    assert chat_arch.written is False
    assert list(chat_repo.iterdir()) == []

    # 2. Global Mode (external): writes strictly inside external_state_dir(repo)/findings.md
    ext_home = tmp_path / "ext_home"
    ext_home.mkdir()
    write_user_config(
        user_config_path(home=ext_home),
        state_mode="external",
        timezone="UTC",
        clock_format="24h",
        force=True,
    )
    ext_rec = record_finding(
        chat_repo,
        finding_id="E1",
        status="Open",
        summary="External finding",
        branch="feat/ext",
        home_dir=ext_home,
        now=fixed_now,
    )
    assert ext_rec.mode == "global"
    assert ext_rec.state_mode == "external"
    assert ext_rec.written is True
    expected_ext_file = external_state_dir(chat_repo, home=ext_home) / "findings.md"
    assert Path(ext_rec.file) == expected_ext_file
    assert expected_ext_file.is_file()
    assert list(chat_repo.iterdir()) == []

    # 3. Excluded mode fails closed
    excl_home = tmp_path / "excl_home"
    excl_home.mkdir()
    write_user_config(
        user_config_path(home=excl_home),
        exclude_paths=[str(chat_repo)],
        force=True,
    )
    with pytest.raises(FindingsError, match="excluded"):
        record_finding(chat_repo, finding_id="X1", status="Open", summary="No", home_dir=excl_home)

    # 4. Disabled docs.findings = "" fails closed
    disabled_repo = tmp_path / "disabled_repo"
    disabled_repo.mkdir()
    init_repo(disabled_repo, docs_findings="", scaffold_docs=False)
    with pytest.raises(FindingsError, match="disabled"):
        record_finding(disabled_repo, finding_id="X1", status="Open", summary="No", home_dir=home)

    # 5. Security guards: invalid merge-commit SHA, --delete in single-file mode, negative --keep-recent, symlink escape
    sec_repo = tmp_path / "sec_repo"
    sec_repo.mkdir()
    init_repo(sec_repo, scaffold_docs=True)
    _init_git_repo(sec_repo, branch="feat/sec")

    for bad_sha in ("abc123", "zzzzzzz", "deadbeef;rm -rf /", "a" * 65):
        with pytest.raises(FindingsError, match="merge commit SHA"):
            complete_branch(sec_repo, summary="Done", merge_commit=bad_sha, home_dir=home)

    with pytest.raises(FindingsError, match="--delete is not allowed"):
        archive_findings(sec_repo, delete=True, home_dir=home)

    with pytest.raises(FindingsError, match="--keep-recent"):
        archive_findings(sec_repo, keep_recent=-1, home_dir=home)

    # Symlink target rejected
    outside = tmp_path / "outside_findings.md"
    outside.write_text("# Outside\n", encoding="utf-8")
    findings_file = sec_repo / "docs" / "findings.md"
    findings_file.unlink()
    findings_file.symlink_to(outside)
    with pytest.raises(ConfigError, match="symlink"):
        record_finding(sec_repo, finding_id="S1", status="Open", summary="No escape", home_dir=home)

    # CLI error path returns exit 1 and JSON ok=False
    assert (
        main(
            [
                "findings",
                "complete",
                str(sec_repo),
                "--summary",
                "Bad SHA",
                "--merge-commit",
                "not-hex",
                "--home",
                str(home),
                "--json",
            ]
        )
        == 1
    )
    err_payload = json.loads(capsys.readouterr().out)
    assert err_payload["ok"] is False

    # 6. Symlinked intermediate ancestors in Global external state (`stewardkit` or `stewardkit/repos`) fail closed
    outside_ext = tmp_path / "outside_ext_findings"
    outside_ext.mkdir()

    sym_home_1 = tmp_path / "sym_ext_home_1"
    sym_home_1.mkdir()
    write_user_config(user_config_path(home=sym_home_1), state_mode="external", force=True)
    base_1 = external_state_base(home_dir=sym_home_1)
    base_1.mkdir(parents=True)
    (base_1 / "stewardkit").symlink_to(outside_ext)
    with pytest.raises(FindingsError, match="symlink"):
        record_finding(
            chat_repo,
            finding_id="EXT-SYM-1",
            status="Open",
            summary="No escape via stewardkit symlink",
            branch="feat/ext",
            home_dir=sym_home_1,
            now=fixed_now,
        )
    assert list(outside_ext.iterdir()) == []

    sym_home_2 = tmp_path / "sym_ext_home_2"
    sym_home_2.mkdir()
    write_user_config(user_config_path(home=sym_home_2), state_mode="external", force=True)
    base_2 = external_state_base(home_dir=sym_home_2)
    (base_2 / "stewardkit").mkdir(parents=True)
    (base_2 / "stewardkit" / "repos").symlink_to(outside_ext)
    with pytest.raises(FindingsError, match="symlink"):
        record_finding(
            chat_repo,
            finding_id="EXT-SYM-2",
            status="Open",
            summary="No escape via repos symlink",
            branch="feat/ext",
            home_dir=sym_home_2,
            now=fixed_now,
        )
    assert list(outside_ext.iterdir()) == []

    # 7. Windows reserved DOS device stems rejected as branch slug
    for bad_stem in ("con", "CON", "nul", "prn", "aux", "com1", "com9", "lpt1", "lpt9"):
        with pytest.raises(FindingsError, match="reserved"):
            slugify_branch_name(bad_stem)

    # 8. Auto-detected git branch containing Unicode line separator is sanitized
    monkeypatch.setattr(
        "stewardkit.findings._detect_current_git_branch",
        lambda _root: "feat/auto\u2028branch\u202ename",
    )
    auto_comp = complete_branch(
        chat_repo,
        summary="Sanitized auto branch",
        home_dir=home,
        now=fixed_now,
    )
    monkeypatch.undo()
    assert "\u2028" not in auto_comp.branch
    assert "\u202e" not in auto_comp.branch
    assert auto_comp.branch == "feat/auto branchname"
    assert "\n" not in auto_comp.rendered_markdown
