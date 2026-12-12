"""Unit and integration tests for `stewardkit nits` (`archive`, `sync-github`) and `doctor` `nits_hygiene`."""

from __future__ import annotations

from collections import namedtuple
from collections.abc import Sequence
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import time
from typing import Any

import pytest

from stewardkit._time_utils import format_configured_timestamp
from stewardkit.cli import main
from stewardkit.config import (
    ConfigError,
    _is_symlink_or_junction as real_is_symlink_or_junction,
    external_state_base,
    external_state_dir,
    user_config_path,
    write_user_config,
)
from stewardkit.doctor import NITS_ARCHIVE_WARN_THRESHOLD, has_failures, run_doctor
from stewardkit.installer import init_repo, install_global
from stewardkit.nits import (
    NitsError,
    _build_issue_body,
    _build_issue_title,
    _default_runner,
    add_nit,
    archive_nits,
    classify_nit_status,
    compute_nit_fingerprint,
    count_nits,
    discover_nits_files,
    extract_issue_number,
    format_nit_marker,
    parse_github_remote_url,
    parse_nits_text,
    render_nits_file,
    sync_nits_github,
)
from stewardkit.templates import scaffold_nits_readme

_DiskUsage = namedtuple("_DiskUsage", ["total", "used", "free"])


def _init_git_repo(repo: Path, branch: str = "feat/nits-demo") -> None:
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "checkout", "-b", branch], cwd=repo, check=True, capture_output=True)


def _make_fake_kit(tmp_path: Path) -> Path:
    kit = tmp_path / "kit"
    (kit / ".claude-plugin").mkdir(parents=True)
    (kit / "rules").mkdir()
    (kit / "plugin.json").write_text(
        json.dumps(
            {
                "name": "stewardkit",
                "description": "Test kit",
                "suggestedPrompts": ["Prompt 1"],
            }
        ),
        encoding="utf-8",
    )
    (kit / ".claude-plugin" / "plugin.json").write_text(
        json.dumps({"name": "stewardkit", "version": "1.0.0", "skills": "./skills"}),
        encoding="utf-8",
    )
    (kit / "rules" / "AGENTS.md").write_text("# Rules\n", encoding="utf-8")
    for skill in ("steward-init", "steward-orchestrate", "steward-sweep", "steward-intent-bar"):
        sdir = kit / "skills" / skill
        sdir.mkdir(parents=True)
        (sdir / "SKILL.md").write_text(
            f"---\nname: {skill}\ndescription: Test skill\n---\n\n# {skill}\n",
            encoding="utf-8",
        )
    return kit


def test_nits_table_parsing_escaped_pipes_statuses_and_stable_fingerprints(tmp_path: Path) -> None:
    # 1. Status normalization across all documented variants + punctuation delimiters + unknown preservation
    assert classify_nit_status("`Open`") == "open"
    assert classify_nit_status(" open ") == "open"
    for raw in (
        "`Done`",
        "Done: Dec 6",
        "`Resolved`",
        "Resolved: PR #12",
        "Fixed (PR #12)",
        "completed",
    ):
        assert classify_nit_status(raw) == "resolved"
    for raw in (
        "`Wontfix`",
        "Wontfix: out of scope",
        "Won't fix (out of scope)",
        "Won\u2019t fix",
        "`Closed (by design)`",
        "Closed: by design",
        "Dropped",
    ):
        assert classify_nit_status(raw) == "closed"
    for raw in ("`In Progress`", "Deferred", ""):
        assert classify_nit_status(raw) == "unknown"

    # 2. Issue number extraction across `#NN`, markdown link, and full URL
    assert extract_issue_number("#42") == 42
    assert extract_issue_number("`#7`") == 7
    assert extract_issue_number("[#123](https://github.com/acme/demo/issues/123)") == 123
    assert extract_issue_number("https://github.com/acme/demo/issues/456") == 456
    assert (
        extract_issue_number(
            "Notice: #123 is referenced in release notes\nhttps://github.com/acme/demo/issues/456\n"
        )
        == 456
    )
    assert extract_issue_number("—") is None
    assert extract_issue_number("foo#99") is None
    assert extract_issue_number("[#42](https://github.com/o/r/issues/42)") == 42
    assert extract_issue_number("`https://github.com/o/r/issues/42`") == 42

    # 2b. SEC-L-3: `_ISSUE_URL_RE` stays strictly linear on repeated delimiter + scheme prefixes
    for payload in (
        "`https://x" * 10_000,
        "(https://x" * 10_000,
        "[https://x" * 10_000,
    ):
        t_url = time.monotonic()
        assert extract_issue_number(payload) is None
        assert time.monotonic() - t_url < 1.0

    # 2c. SEC-M-1: Large backtick fence in `parse_nits_text` stays strictly linear
    t_fence = time.monotonic()
    parsed_big_fence = parse_nits_text(
        "`" * 40_000 + "\n" + "x\n" * 10_000,
        path=tmp_path / "big_fence.md",
        rel_posix="docs/nits/big_fence.md",
        category="coverage",
    )
    assert time.monotonic() - t_fence < 1.0
    assert not parsed_big_fence.has_table

    # 3. 3-column table with escaped `\|`, prose prefix, and trailing suffix preserved byte-faithfully
    three_col_md = (
        "# Coverage Nits\n\n"
        "Intro paragraph.\n\n"
        "| Status | Location | Note |\n"
        "| --- | --- | --- |\n"
        "| `Open` | `src/ruby.py` | Handle `_is_ruby_cond_opener` after `\\|` (logged Dec 5). |\n"
        "| `Resolved` | `src/cli.py` | Add summary count (logged Dec 5; resolved in PR #9, Dec 6). |\n"
        "| `Closed (by design)` | `src/sql.py` | Intentional prefix (closed by design). |\n"
        "| `In Progress` | `src/wip.py` | Keep unknown status untouched. |\n\n"
        "Trailing notes stay intact.\n"
    )
    parsed3 = parse_nits_text(
        three_col_md,
        path=tmp_path / "coverage.md",
        rel_posix="docs/nits/coverage.md",
        category="coverage",
    )
    assert parsed3.has_table
    assert len(parsed3.rows) == 4
    assert r"after `\|`" in parsed3.rows[0].note
    assert [r.status_bucket for r in parsed3.rows] == ["open", "resolved", "closed", "unknown"]
    assert render_nits_file(parsed3) == three_col_md

    # 3b. Escaped pipes (`\|`) in nit notes/locations unescape cleanly in GitHub Issue title/body
    body_unescaped = _build_issue_body(parsed3, parsed3.rows[0])
    assert "after `|`" in body_unescaped
    assert r"after `\|`" not in body_unescaped
    title_unescaped = _build_issue_title("coverage", parsed3.rows[0])
    assert "after `|`" in title_unescaped
    assert r"after `\|`" not in title_unescaped

    # 3c. Triple-backtick and ~~~ fenced example tables before the real table are skipped
    fenced_md = (
        "# Coverage Nits\n\n"
        "Example backtick table:\n\n"
        "```markdown\n"
        "| Status | Location | Note |\n"
        "| --- | --- | --- |\n"
        "| `Open` | `src/fake1.py` | Ignore backtick example. |\n"
        "```\n\n"
        "Example tilde table:\n\n"
        "~~~\n"
        "| Status | Location | Note |\n"
        "| --- | --- | --- |\n"
        "| `Open` | `src/fake2.py` | Ignore tilde example. |\n"
        "~~~\n\n"
        "| Status | Location | Note |\n"
        "| --- | --- | --- |\n"
        "| `Open` | `src/real.py` | Real nit after fences. |\n"
    )
    parsed_fenced = parse_nits_text(
        fenced_md,
        path=tmp_path / "fenced.md",
        rel_posix="docs/nits/fenced.md",
        category="coverage",
    )
    assert parsed_fenced.has_table
    assert [r.location for r in parsed_fenced.rows] == ["`src/real.py`"]
    assert render_nits_file(parsed_fenced) == fenced_md

    only_fenced_md = (
        "# Docs Only\n\n"
        "```\n"
        "| Status | Location | Note |\n"
        "| --- | --- | --- |\n"
        "| `Open` | `src/fake.py` | Only in fence. |\n"
        "```\n"
    )
    parsed_only_fenced = parse_nits_text(
        only_fenced_md,
        path=tmp_path / "only_fenced.md",
        rel_posix="docs/nits/only_fenced.md",
        category="coverage",
    )
    assert not parsed_only_fenced.has_table
    assert parsed_only_fenced.rows == []

    # 4. 4-column table in non-standard column order
    four_col_md = (
        "# DX Nits\n\n"
        "| Location | Issue | Status | Note |\n"
        "| --- | --- | --- | --- |\n"
        "| `src/cli.py` | [#15](https://github.com/acme/demo/issues/15) | `Open` | Add flag. |\n"
    )
    parsed4 = parse_nits_text(
        four_col_md,
        path=tmp_path / "dx.md",
        rel_posix="docs/nits/dx.md",
        category="dx",
    )
    assert parsed4.has_table
    assert parsed4.issue_col == 1
    assert parsed4.rows[0].issue_number == 15
    assert parsed4.rows[0].status_bucket == "open"
    assert render_nits_file(parsed4) == four_col_md

    # 5. Fingerprints stay stable across standalone, nested-paren, and inline lifecycle clauses,
    #    while preserving hyphenated non-lifecycle descriptors like `(closed-loop)` and `(fixed-width)`
    fp_open = compute_nit_fingerprint(
        "coverage",
        "`src/cli.py`",
        "Add summary count (logged Dec 5, 2026).",
    )
    fp_semi_resolved = compute_nit_fingerprint(
        "COVERAGE",
        "src/cli.py",
        "Add summary count (logged Dec 5, 2026; resolved in PR #9, Dec 6, 2026).",
    )
    fp_semi_fixed_nested = compute_nit_fingerprint(
        "coverage",
        "src/cli.py",
        "Add summary count (logged Dec 5, 2026; fixed via `foo(x)` in PR #12).",
    )
    fp_paren_resolved = compute_nit_fingerprint(
        "coverage",
        "src/cli.py",
        "Add summary count (logged Dec 5, 2026) (resolved via `foo(x)` in PR #9) (verified Dec 6).",
    )
    fp_completed = compute_nit_fingerprint(
        "coverage",
        "src/cli.py",
        "Add summary count (logged Dec 5, 2026) (completed in PR #9).",
    )
    fp_dropped = compute_nit_fingerprint(
        "coverage",
        "src/cli.py",
        "Add summary count (logged Dec 5, 2026; dropped in triage).",
    )
    fp_closed_nested = compute_nit_fingerprint(
        "coverage",
        "src/cli.py",
        "Add summary count (logged Dec 5, 2026) (closed (by design), Dec 6).",
    )
    fp_closed = compute_nit_fingerprint(
        "coverage",
        "src/cli.py",
        "Add summary count (logged Dec 5, 2026; closed by design per owner approval, Dec 6).",
    )
    assert len(fp_open) == 16
    assert (
        fp_open
        == fp_semi_resolved
        == fp_semi_fixed_nested
        == fp_paren_resolved
        == fp_completed
        == fp_dropped
        == fp_closed_nested
        == fp_closed
    )
    assert compute_nit_fingerprint("coverage", "src/a.py", "Control loop (closed-loop).") != (
        compute_nit_fingerprint("coverage", "src/a.py", "Control loop.")
    )
    assert compute_nit_fingerprint("coverage", "src/a.py", "Format table (fixed-width).") != (
        compute_nit_fingerprint("coverage", "src/a.py", "Format table.")
    )

    # 6. Starter scaffold documents optional Issue column, archive, and sync-github generically
    readme_text = scaffold_nits_readme()
    for token in (
        "[stewardkit.docs].nits_dir",
        "| Status | Issue | Location | Note |",
        "stewardkit nits archive",
        "stewardkit nits sync-github",
        "archive/<category>.md",
        "Open",
        "Resolved",
        "Done",
        "Closed (by design)",
        "Wontfix",
    ):
        assert token in readme_text


def test_nits_archive_moves_resolved_and_closed_rows_idempotently_with_dry_run_and_symlink_guards(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "repo"
    init_repo(repo, scaffold_docs=True)
    nits_dir = repo / "docs" / "nits"
    (nits_dir / "coverage.md").write_text(
        "# Coverage Nits\n\n"
        "| Status | Location | Note |\n"
        "| --- | --- | --- |\n"
        "| `Open` | `src/a.py` | Still open with `\\|` pipe. |\n"
        "| `Resolved` | `src/b.py` | Fixed in PR #1 (resolved in PR #1). |\n"
        "| `Closed (by design)` | `src/c.py` | Intentional (closed by design). |\n"
        "| `Pending Review` | `src/d.py` | Unknown status must stay active. |\n",
        encoding="utf-8",
    )
    (nits_dir / "dx.md").write_text(
        "# DX Nits\n\n"
        "| Status | Issue | Location | Note |\n"
        "| --- | --- | --- | --- |\n"
        "| `Done` | #12 | `src/cli.py` | Added parse_errors count. |\n",
        encoding="utf-8",
    )

    assert count_nits(repo, "docs/nits") == (1, 3)

    # 1. Dry run reports counts without creating archive/ or modifying active files
    before_cov = (nits_dir / "coverage.md").read_text(encoding="utf-8")
    dry = archive_nits(repo, dry_run=True)
    assert dry.dry_run is True
    assert dry.archived_count == 3
    assert dry.open_remaining == 1
    assert dry.by_category == {"coverage": 2, "dx": 1}
    assert not (nits_dir / "archive").exists()
    assert (nits_dir / "coverage.md").read_text(encoding="utf-8") == before_cov

    # 2. Real archive via CLI --json moves resolved/closed rows and preserves active headers + unknown rows
    assert main(["nits", "archive", str(repo), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["archived_count"] == 3
    assert payload["open_remaining"] == 1
    assert set(payload["archive_files_updated"]) == {
        "docs/nits/archive/coverage.md",
        "docs/nits/archive/dx.md",
    }

    active_cov = (nits_dir / "coverage.md").read_text(encoding="utf-8")
    assert "# Coverage Nits" in active_cov
    assert "Still open with `\\|` pipe." in active_cov
    assert "Pending Review" in active_cov
    assert "Fixed in PR #1" not in active_cov
    assert "Intentional" not in active_cov

    arch_cov = (nits_dir / "archive" / "coverage.md").read_text(encoding="utf-8")
    assert "# Archived Coverage Nits" in arch_cov
    assert "Fixed in PR #1" in arch_cov
    assert "Intentional" in arch_cov

    active_dx = (nits_dir / "dx.md").read_text(encoding="utf-8")
    assert active_dx.startswith("# DX Nits\n")
    assert "#12" not in active_dx
    arch_dx = (nits_dir / "archive" / "dx.md").read_text(encoding="utf-8")
    assert "# Archived DX Nits" in arch_dx
    assert "| Status | Issue | Location | Note |" in arch_dx
    assert "#12" in arch_dx

    # 3. Re-running archive when 0 archivable rows exist is a zero-op
    noop = archive_nits(repo)
    assert noop.archived_count == 0
    assert noop.files_updated == []
    assert noop.archive_files_updated == []

    # 4. Re-archiving duplicates deduplicates across issue-linked, fingerprint-only, and cross-key rows
    #    (a) Issue-linked duplicate (#12) + unlinked reverse-direction duplicate into linked archive
    (nits_dir / "dx.md").write_text(
        "# DX Nits\n\n"
        "| Status | Issue | Location | Note |\n"
        "| --- | --- | --- | --- |\n"
        "| `Done` | #12 | `src/cli.py` | Added parse_errors count. |\n"
        "| `Done` | | `src/cli.py` | Added parse_errors count. |\n",
        encoding="utf-8",
    )
    #    (b) Unlinked fingerprint-only duplicate + cross-key (#77) backfill into unlinked archive row
    (nits_dir / "coverage.md").write_text(
        "# Coverage Nits\n\n"
        "| Status | Issue | Location | Note |\n"
        "| --- | --- | --- | --- |\n"
        "| `Resolved` | | `src/b.py` | Fixed in PR #1 (resolved in PR #1). |\n"
        "| `Resolved` | #77 | `src/b.py` | Fixed in PR #1 (resolved in PR #1). |\n",
        encoding="utf-8",
    )
    dedup = archive_nits(repo)
    assert dedup.archived_count == 4
    assert dedup.deduplicated_count == 4
    dx_arch_after = (nits_dir / "archive" / "dx.md").read_text(encoding="utf-8")
    assert dx_arch_after.count("#12") == 1
    assert dx_arch_after.count("Added parse_errors count.") == 1
    cov_arch_after = (nits_dir / "archive" / "coverage.md").read_text(encoding="utf-8")
    assert "| Status | Issue | Location | Note |" in cov_arch_after
    assert cov_arch_after.count("Fixed in PR #1") == 1
    assert cov_arch_after.count("#77") == 1
    assert "docs/nits/archive/coverage.md" in dedup.archive_files_updated

    # 5. Symlinked category file, symlinked archive dir, and escaping --nits-dir are blocked
    outside = tmp_path / "outside.md"
    outside.write_text("# Outside\n", encoding="utf-8")
    (nits_dir / "evil.md").symlink_to(outside)
    with pytest.raises(ConfigError, match="symlink"):
        archive_nits(repo)
    (nits_dir / "evil.md").unlink()

    sym_arch_repo = tmp_path / "sym_archive_repo"
    init_repo(sym_arch_repo, scaffold_docs=True)
    outside_arch_dir = tmp_path / "outside_archive_dir"
    outside_arch_dir.mkdir()
    (sym_arch_repo / "docs" / "nits" / "archive").symlink_to(
        outside_arch_dir, target_is_directory=True
    )
    with pytest.raises(ConfigError, match="symlink"):
        archive_nits(sym_arch_repo)

    with pytest.raises(ConfigError):
        archive_nits(repo, nits_dir="../outside")

    # 6. I-1: Mocked Windows NTFS junctions fail closed for BOTH a broken `docs/nits/archive`
    #    junction and a live `.md`-named directory junction (under `docs/nits/` and `docs/nits/archive/`)
    junc_repo = tmp_path / "ntfs_junction_repo"
    init_repo(junc_repo, scaffold_docs=True)
    junc_nits = junc_repo / "docs" / "nits"

    # 6a. Broken `docs/nits/archive` junction (does not exist(), is_symlink() is False, only junction helper True)
    broken_archive_junc = junc_nits / "archive"
    assert not broken_archive_junc.exists()
    assert not broken_archive_junc.is_symlink()

    def _fake_broken_archive_junc(p: Path) -> bool:
        if p == broken_archive_junc or p == broken_archive_junc.resolve():
            return True
        return real_is_symlink_or_junction(p)

    monkeypatch.setattr("stewardkit.nits._is_symlink_or_junction", _fake_broken_archive_junc)
    monkeypatch.setattr("stewardkit.config._is_symlink_or_junction", _fake_broken_archive_junc)
    with pytest.raises(ConfigError, match="junction"):
        discover_nits_files(junc_repo, junc_nits, include_archive=True)
    monkeypatch.undo()

    # 6b. Live `.md`-named directory junction under `docs/nits/` (`is_dir()` True, `is_symlink()` False)
    live_md_dir_junc = junc_nits / "evil_dir.md"
    live_md_dir_junc.mkdir()
    assert live_md_dir_junc.is_dir() and not live_md_dir_junc.is_symlink()

    def _fake_live_md_dir_junc(p: Path) -> bool:
        if p == live_md_dir_junc or p == live_md_dir_junc.resolve():
            return True
        return real_is_symlink_or_junction(p)

    monkeypatch.setattr("stewardkit.nits._is_symlink_or_junction", _fake_live_md_dir_junc)
    monkeypatch.setattr("stewardkit.config._is_symlink_or_junction", _fake_live_md_dir_junc)
    with pytest.raises(ConfigError, match="junction"):
        discover_nits_files(junc_repo, junc_nits, include_archive=False)
    with pytest.raises(ConfigError, match="junction"):
        archive_nits(junc_repo)
    monkeypatch.undo()
    live_md_dir_junc.rmdir()

    # 6c. Live `.md`-named directory junction under `docs/nits/archive/`
    (junc_nits / "archive").mkdir()
    live_arch_md_junc = junc_nits / "archive" / "evil_arch.md"
    live_arch_md_junc.mkdir()

    def _fake_live_arch_md_junc(p: Path) -> bool:
        if p == live_arch_md_junc or p == live_arch_md_junc.resolve():
            return True
        return real_is_symlink_or_junction(p)

    monkeypatch.setattr("stewardkit.nits._is_symlink_or_junction", _fake_live_arch_md_junc)
    monkeypatch.setattr("stewardkit.config._is_symlink_or_junction", _fake_live_arch_md_junc)
    with pytest.raises(ConfigError, match="junction"):
        discover_nits_files(junc_repo, junc_nits, include_archive=True)
    monkeypatch.undo()


def test_nits_sync_github_creates_links_closes_backfills_and_supports_no_write_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Remote URL parser supports HTTPS, SCP-style SSH, and ssh:// URLs; rejects non-GitHub
    assert parse_github_remote_url("https://github.com/acme/steward.git") == "acme/steward"
    assert parse_github_remote_url("https://github.com/acme/steward/") == "acme/steward"
    assert parse_github_remote_url("git@github.com:acme/steward.git") == "acme/steward"
    assert parse_github_remote_url("ssh://git@github.com/acme/steward.git") == "acme/steward"
    assert parse_github_remote_url("https://gitlab.com/acme/steward.git") is None

    repo = tmp_path / "sync_repo"
    init_repo(repo, scaffold_docs=True)
    nits_dir = repo / "docs" / "nits"

    fp_relink = compute_nit_fingerprint("coverage", "`src/relink.py`", "Already on GitHub.")
    fp_mismatch = compute_nit_fingerprint("coverage", "`src/mismatch.py`", "Closed upstream.")
    fp_close_res = compute_nit_fingerprint("coverage", "`src/done.py`", "Done locally.")
    fp_close_wontfix = compute_nit_fingerprint("coverage", "`src/wontfix.py`", "Not planned.")

    (nits_dir / "coverage.md").write_text(
        "# Coverage Nits\n\n"
        "| Status | Location | Note |\n"
        "| --- | --- | --- |\n"
        "| `Open` | `src/new.py` | Brand new open nit. |\n"
        "| `Open` | `src/relink.py` | Already on GitHub. |\n"
        "| `Open` | `src/mismatch.py` | Closed upstream. |\n"
        "| `Resolved` | `src/done.py` | Done locally (resolved in PR #4). |\n"
        "| `Closed (by design)` | `src/wontfix.py` | Not planned (closed by design). |\n"
        "| `Resolved` | `src/unlinked_done.py` | Old resolved nit without issue. |\n",
        encoding="utf-8",
    )
    (nits_dir / "archive").mkdir()
    (nits_dir / "archive" / "dx.md").write_text(
        "# Archived DX Nits\n\n"
        "| Status | Issue | Location | Note |\n"
        "| --- | --- | --- | --- |\n"
        "| `Resolved` | #50 | `src/cli.py` | Archived nit still open on GitHub. |\n"
        "| `Closed (by design)` | | `src/old.py` | Archived unlinked closed nit. |\n",
        encoding="utf-8",
    )

    class FakeGH:
        def __init__(self) -> None:
            self.next_num = 100
            self.labels: set[str] = {"bug"}
            self.issues: dict[int, dict[str, Any]] = {
                10: {
                    "number": 10,
                    "state": "OPEN",
                    "stateReason": None,
                    "title": "[nit/coverage] relink",
                    "body": f"Body\n{format_nit_marker(fp_relink)}\n",
                },
                11: {
                    "number": 11,
                    "state": "CLOSED",
                    "stateReason": "COMPLETED",
                    "title": "[nit/coverage] mismatch",
                    "body": f"Body\n{format_nit_marker(fp_mismatch)}\n",
                },
                12: {
                    "number": 12,
                    "state": "OPEN",
                    "stateReason": None,
                    "title": "[nit/coverage] done",
                    "body": f"Body\n{format_nit_marker(fp_close_res)}\n",
                },
                13: {
                    "number": 13,
                    "state": "OPEN",
                    "stateReason": None,
                    "title": "[nit/coverage] wontfix",
                    "body": f"Body\n{format_nit_marker(fp_close_wontfix)}\n",
                },
                # Issue #50 intentionally lacks `nit` label to exercise `gh issue view` fallback
                50: {
                    "number": 50,
                    "state": "OPEN",
                    "stateReason": None,
                    "title": "Archived DX issue",
                    "body": "Manually linked",
                    "no_nit_label": True,
                },
            }
            self.calls: list[list[str]] = []
            self.fail_on_create_count: int | None = None
            self.create_calls = 0

        def __call__(self, cmd: Sequence[str], cwd: Path) -> subprocess.CompletedProcess[str]:
            del cwd
            args = list(cmd)
            self.calls.append(args)
            if args[:4] == ["git", "remote", "get-url", "origin"]:
                return subprocess.CompletedProcess(args, 0, "git@github.com:acme/demo.git\n", "")
            if args[:3] == ["gh", "issue", "list"]:
                visible = [v for v in self.issues.values() if not v.get("no_nit_label")]
                return subprocess.CompletedProcess(args, 0, json.dumps(visible), "")
            if args[:3] == ["gh", "label", "list"]:
                data = [{"name": n} for n in sorted(self.labels)]
                return subprocess.CompletedProcess(args, 0, json.dumps(data), "")
            if args[:3] == ["gh", "label", "create"]:
                self.labels.add(args[3])
                return subprocess.CompletedProcess(args, 0, "", "")
            if args[:3] == ["gh", "issue", "view"]:
                num = int(args[3])
                item = self.issues.get(num)
                if item is None:
                    return subprocess.CompletedProcess(args, 1, "", f"issue #{num} not found")
                return subprocess.CompletedProcess(args, 0, json.dumps(item), "")
            if args[:3] == ["gh", "issue", "create"]:
                self.create_calls += 1
                if self.fail_on_create_count is not None and self.create_calls == self.fail_on_create_count:
                    return subprocess.CompletedProcess(args, 1, "", "simulated rate limit")
                num = self.next_num
                self.next_num += 1
                title = args[args.index("--title") + 1]
                body = args[args.index("--body") + 1]
                self.issues[num] = {
                    "number": num,
                    "state": "OPEN",
                    "stateReason": None,
                    "title": title,
                    "body": body,
                }
                return subprocess.CompletedProcess(
                    args,
                    0,
                    f"Notice: related to #999\nhttps://github.com/acme/demo/issues/{num}\n",
                    "",
                )
            if args[:3] == ["gh", "issue", "close"]:
                num = int(args[3])
                reason = args[args.index("--reason") + 1]
                self.issues[num]["state"] = "CLOSED"
                self.issues[num]["stateReason"] = reason.upper().replace(" ", "_")
                return subprocess.CompletedProcess(args, 0, "", "")
            return subprocess.CompletedProcess(args, 1, "", f"unexpected cmd: {args}")

    gh = FakeGH()

    # 2. Dry-run performs zero mutating `gh` calls and zero file writes
    cov_before = (nits_dir / "coverage.md").read_text(encoding="utf-8")
    dry_res = sync_nits_github(repo, dry_run=True, runner=gh)
    assert dry_res.github_repo == "acme/demo"
    assert dry_res.labels_ensured == ["nit", "nit:coverage"]
    assert len(dry_res.created) == 1
    assert len(dry_res.linked) == 4
    assert len(dry_res.closed) == 2
    assert len(dry_res.state_mismatches) == 1
    assert dry_res.skipped_unlinked_closed == 1
    assert dry_res.files_updated == []
    assert not any(c[:3] in (["gh", "issue", "create"], ["gh", "issue", "close"], ["gh", "label", "create"]) for c in gh.calls)
    assert (nits_dir / "coverage.md").read_text(encoding="utf-8") == cov_before

    # 3. Real sync with --no-write creates/closes issues on GitHub without editing Markdown
    gh.calls.clear()
    no_write_res = sync_nits_github(repo, no_write=True, runner=gh)
    assert no_write_res.files_updated == []
    assert len(no_write_res.created) == 1
    assert "#100" in no_write_res.created[0]
    assert len(no_write_res.closed) == 2
    assert gh.issues[12]["stateReason"] == "COMPLETED"
    assert gh.issues[13]["stateReason"] == "NOT_PLANNED"
    assert gh.issues[11]["state"] == "CLOSED"  # mismatch NOT auto-reopened
    assert (nits_dir / "coverage.md").read_text(encoding="utf-8") == cov_before

    # 4. Full sync (writing back `#NN` + upgrading 3-col -> 4-col) with --include-archive & --backfill-closed
    #    First re-run links #100/#10/#11/#12/#13 via fingerprint (0 duplicate creations for open nit!),
    #    closes archived #50 via `gh issue view`, and backfills the 2 unlinked closed nits.
    gh.calls.clear()
    full_res = sync_nits_github(
        repo,
        include_archive=True,
        backfill_closed=True,
        runner=gh,
    )
    assert len(full_res.created) == 2  # only the 2 unlinked closed nits backfilled (#101, #102)
    assert len(full_res.linked) == 5  # #100, #10, #11, #12, #13 re-linked by fingerprint!
    assert len(full_res.closed) == 3  # #50 + #101 + #102
    assert gh.issues[50]["state"] == "CLOSED"
    assert gh.issues[101]["state"] == "CLOSED"
    assert gh.issues[101]["stateReason"] == "COMPLETED"
    assert gh.issues[102]["state"] == "CLOSED"
    assert gh.issues[102]["stateReason"] == "NOT_PLANNED"
    assert set(full_res.files_updated) == {"docs/nits/coverage.md", "docs/nits/archive/dx.md"}

    upgraded_cov = (nits_dir / "coverage.md").read_text(encoding="utf-8")
    assert "| Status | Issue | Location | Note |" in upgraded_cov
    for num in ("#100", "#10", "#11", "#12", "#13", "#101"):
        assert num in upgraded_cov

    # 5. Re-running via CLI `stewardkit nits sync-github --json` is idempotent (0 creates, 0 closes)
    monkeypatch.setattr("stewardkit.nits._default_runner", gh)
    assert main(["nits", "sync-github", str(repo), "--include-archive", "--json"]) == 0
    cli_payload = json.loads(capsys.readouterr().out)
    assert cli_payload["ok"] is True
    assert cli_payload["created"] == []
    assert cli_payload["linked"] == []
    assert cli_payload["closed"] == []
    assert len(cli_payload["state_mismatches"]) == 1

    # 6. Incremental write-back preserves first created `#NN` link when a subsequent `gh issue create` fails
    (nits_dir / "style.md").write_text(
        "# Style Nits\n\n"
        "| Status | Location | Note |\n"
        "| --- | --- | --- |\n"
        "| `Open` | `src/first.py` | First open nit. |\n"
        "| `Open` | `src/second.py` | Second open nit triggers failure. |\n",
        encoding="utf-8",
    )
    gh.create_calls = 0
    gh.fail_on_create_count = 2
    with pytest.raises(NitsError, match="simulated rate limit"):
        sync_nits_github(repo, github_repo="acme/demo", runner=gh)
    style_after = (nits_dir / "style.md").read_text(encoding="utf-8")
    assert "#103" in style_after  # first link persisted incrementally before second call failed!

    # 7. _default_runner passes explicit UTF-8 + errors='replace' to subprocess.run
    seen_kwargs: dict[str, Any] = {}

    def _fake_subprocess_run(cmd: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen_kwargs.update(kwargs)
        return subprocess.CompletedProcess(list(cmd), 0, "ok\n", "")

    monkeypatch.setattr("stewardkit.nits.subprocess.run", _fake_subprocess_run)
    _default_runner(["git", "--version"], repo)
    assert seen_kwargs["encoding"] == "utf-8"
    assert seen_kwargs["errors"] == "replace"

    # 8. Truncated `gh issue list` hitting _GH_ISSUE_LIST_LIMIT fails closed before creating duplicates
    monkeypatch.setattr("stewardkit.nits._GH_ISSUE_LIST_LIMIT", 2)
    with pytest.raises(NitsError, match="limit 2"):
        sync_nits_github(repo, github_repo="acme/demo", runner=gh)
    monkeypatch.setattr("stewardkit.nits._GH_ISSUE_LIST_LIMIT", 1000)

    # 9. Invalid --repo values and non-list `gh label list` JSON fail closed cleanly
    for bad_repo in ("../evil", "foo/..", "-owner/repo", "owner/-repo"):
        assert parse_github_remote_url(f"https://github.com/{bad_repo}.git") is None
        with pytest.raises(ConfigError, match="invalid GitHub repository"):
            sync_nits_github(repo, github_repo=bad_repo, runner=gh)

    assert main(["nits", "sync-github", str(repo), "--repo=-owner/repo", "--json"]) == 1
    bad_cli = json.loads(capsys.readouterr().out)
    assert bad_cli["ok"] is False
    assert "invalid GitHub repository" in bad_cli["error"]

    def _bad_labels_runner(cmd: Sequence[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        if list(cmd)[:3] == ["gh", "label", "list"]:
            return subprocess.CompletedProcess(list(cmd), 0, '{"not": "a list"}', "")
        return gh(cmd, cwd)

    with pytest.raises(NitsError, match="unexpected non-list JSON returned by `gh label list`"):
        sync_nits_github(repo, github_repo="acme/demo", runner=_bad_labels_runner)

    # 10. Dry-run deduplicates identical unlinked rows in the same run (open & backfilled closed),
    #     and created issue bodies unescape Markdown table-escaped `\|` pipes
    dup_repo = tmp_path / "dup_dry_run_repo"
    init_repo(dup_repo, scaffold_docs=True)
    dup_nits = dup_repo / "docs" / "nits"
    (dup_nits / "coverage.md").write_text(
        "# Coverage Nits\n\n"
        "| Status | Location | Note |\n"
        "| --- | --- | --- |\n"
        "| `Open` | `src/pipe.py` | Handle `a \\| b` token. |\n"
        "| `Open` | `src/pipe.py` | Handle `a \\| b` token. |\n"
        "| `Resolved` | `src/dup_closed.py` | Closed duplicate (resolved in PR #2). |\n"
        "| `Resolved` | `src/dup_closed.py` | Closed duplicate (resolved in PR #2). |\n",
        encoding="utf-8",
    )
    dup_gh = FakeGH()
    dup_gh.issues.clear()
    dup_dry = sync_nits_github(
        dup_repo,
        github_repo="acme/demo",
        backfill_closed=True,
        dry_run=True,
        runner=dup_gh,
    )
    assert len(dup_dry.created) == 2  # 1 open + 1 backfilled closed (never 4!)
    assert len(dup_dry.linked) == 2
    assert len(dup_dry.closed) == 1
    assert dup_dry.unchanged == 2

    dup_real = sync_nits_github(
        dup_repo,
        github_repo="acme/demo",
        backfill_closed=True,
        runner=dup_gh,
    )
    assert len(dup_real.created) == 2
    created_open_issue = dup_gh.issues[100]
    assert "Handle `a | b` token." in created_open_issue["body"]
    assert r"\|" not in created_open_issue["body"]


def test_doctor_nits_hygiene_warns_when_resolved_nits_exceed_threshold_and_blocks_symlinks(
    tmp_path: Path,
) -> None:
    kit = _make_fake_kit(tmp_path)
    home = tmp_path / "home"
    install_global(kit_root=kit, home_dir=home, mode="symlink", install_all=True)
    disk_ok = lambda _p: _DiskUsage(100 * 1024**3, 50 * 1024**3, 50 * 1024**3)

    # 1. Missing nits_dir -> PASS ("no nits directory yet")
    repo = tmp_path / "repo"
    init_repo(repo, profile="standard", scaffold_docs=False)
    _init_git_repo(repo, branch="feat/nits-check")
    res_none = run_doctor(repo_root=repo, home_dir=home, kit_root=kit, disk_usage_fn=disk_ok)
    hyg_none = next(r for r in res_none if r.name == "nits_hygiene")
    assert hyg_none.status == "PASS"
    assert "no nits directory yet" in hyg_none.detail

    # 2. Below threshold (NITS_ARCHIVE_WARN_THRESHOLD - 1 resolved rows) -> PASS
    nits_dir = repo / "docs" / "nits"
    nits_dir.mkdir(parents=True)
    below_rows = [
        f"| `Resolved` | `src/f{i}.py` | Nit {i}. |"
        for i in range(NITS_ARCHIVE_WARN_THRESHOLD - 1)
    ]
    (nits_dir / "style.md").write_text(
        "# Style Nits\n\n| Status | Location | Note |\n| --- | --- | --- |\n"
        "| `Open` | `src/open.py` | Open nit. |\n"
        + "\n".join(below_rows)
        + "\n",
        encoding="utf-8",
    )
    res_below = run_doctor(repo_root=repo, home_dir=home, kit_root=kit, disk_usage_fn=disk_ok)
    assert not has_failures(res_below)
    hyg_below = next(r for r in res_below if r.name == "nits_hygiene")
    assert hyg_below.status == "PASS"
    assert f"1 open, {NITS_ARCHIVE_WARN_THRESHOLD - 1} resolved/closed" in hyg_below.detail

    # 3. At/above threshold (>= NITS_ARCHIVE_WARN_THRESHOLD) -> advisory WARN (non-blocking)
    at_rows = [
        f"| `Resolved` | `src/f{i}.py` | Nit {i}. |"
        for i in range(NITS_ARCHIVE_WARN_THRESHOLD)
    ]
    (nits_dir / "style.md").write_text(
        "# Style Nits\n\n| Status | Location | Note |\n| --- | --- | --- |\n"
        "| `Open` | `src/open.py` | Open nit. |\n"
        + "\n".join(at_rows)
        + "\n",
        encoding="utf-8",
    )
    res_warn = run_doctor(repo_root=repo, home_dir=home, kit_root=kit, disk_usage_fn=disk_ok)
    assert not has_failures(res_warn)
    hyg_warn = next(r for r in res_warn if r.name == "nits_hygiene")
    assert hyg_warn.status == "WARN"
    assert "stewardkit nits archive" in hyg_warn.detail
    assert f"{NITS_ARCHIVE_WARN_THRESHOLD} resolved/closed" in hyg_warn.detail

    # 4. Symlinked docs/nits -> FAIL
    outside_nits = tmp_path / "outside_nits"
    outside_nits.mkdir()
    (nits_dir / "style.md").unlink()
    nits_dir.rmdir()
    nits_dir.symlink_to(outside_nits)
    res_sym = run_doctor(repo_root=repo, home_dir=home, kit_root=kit, disk_usage_fn=disk_ok)
    hyg_sym = next(r for r in res_sym if r.name == "nits_hygiene")
    assert hyg_sym.status == "FAIL"
    assert "symlink" in hyg_sym.detail


def test_nits_add_creates_appends_escapes_pipes_and_respects_no_new_nits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fixed_now = datetime(2026, 12, 12, 5, 13, 0, tzinfo=timezone.utc)

    # 1. Cross-platform deterministic timestamp formatting (12h, 24h, midnight, fallback)
    assert format_configured_timestamp("America/Chicago", "12h", now=fixed_now) == (
        "Dec 11, 2026, 11:13 PM CST"
    )
    assert format_configured_timestamp("America/Chicago", "24h", now=fixed_now) == (
        "Dec 11, 2026, 23:13 CST"
    )
    naive_midnight = datetime(2026, 1, 5, 0, 7, 0)
    assert format_configured_timestamp("UTC", "12h", now=naive_midnight) == (
        "Jan 5, 2026, 12:07 AM UTC"
    )
    assert format_configured_timestamp("Invalid/No_Such_Zone", "24h", now=naive_midnight) == (
        "Jan 5, 2026, 00:07 UTC"
    )

    # 2. Project Mode: auto-creates 4-col file, escapes GFM pipes, collapses newlines, fences backticks
    home = tmp_path / "home"
    home.mkdir()
    repo = tmp_path / "proj"
    repo.mkdir()
    init_repo(repo, timezone="America/Chicago", clock_format="12h", scaffold_docs=False)
    _init_git_repo(repo, branch="feat/nits-add-demo")

    # Dry-run creates nothing on disk
    dry = add_nit(
        repo,
        category="Style",
        location="src/a`b|c.py:10",
        note="Replace a|b\r\nwith c\\|d and e\\\\|f",
        dry_run=True,
        home_dir=home,
        now=fixed_now,
    )
    assert dry.dry_run is True
    assert dry.written is False
    assert dry.created_file is True
    assert dry.category == "style"
    assert dry.timestamp == "Dec 11, 2026, 11:13 PM CST"
    assert not (repo / "docs" / "nits" / "style.md").exists()

    # Actual write creates clean 4-column category file and parses back with exact 1 row
    created = add_nit(
        repo,
        category="Style",
        location="src/a`b|c.py:10",
        note="Replace a|b\r\nwith c\\|d and e\\\\|f",
        home_dir=home,
        now=fixed_now,
    )
    assert created.created_file is True
    assert created.written is True
    assert created.file == "docs/nits/style.md"
    assert created.mode == "project"
    style_path = repo / "docs" / "nits" / "style.md"
    style_text = style_path.read_text(encoding="utf-8")
    assert "# Style Nits" in style_text
    assert "| Status | Issue | Location | Note |" in style_text
    assert "``src/a`b\\|c.py:10``" in created.rendered_row
    assert "Replace a\\|b with c\\|d and e\\\\\\|f (feat/nits-add-demo, logged Dec 11, 2026, 11:13 PM CST)" in created.rendered_row
    parsed_style = parse_nits_text(style_text, path=style_path, rel_posix="docs/nits/style.md", category="style")
    assert len(parsed_style.rows) == 1
    assert parsed_style.rows[0].status_bucket == "open"

    # 3. Appending to existing 3-column table preserves 3-col layout (and upgrades to 4-col when issue is given)
    dx_path = repo / "docs" / "nits" / "dx.md"
    dx_path.write_text(
        "# DX Nits\n\n| Status | Location | Note |\n| --- | --- | --- |\n"
        "| `Open` | `src/cli.py` | Existing item. |\n\nFooter note.\n",
        encoding="utf-8",
    )
    appended_3col = add_nit(
        repo,
        category="dx",
        location="`backticked`",
        note="Already has provenance (feat/x, logged Dec 11, 2026, 10:00 PM CST).",
        home_dir=home,
        now=fixed_now,
    )
    assert appended_3col.created_file is False
    dx_text_1 = dx_path.read_text(encoding="utf-8")
    assert "| Status | Location | Note |" in dx_text_1
    assert "Footer note." in dx_text_1
    assert "`` `backticked` ``" in dx_text_1
    # Provenance suffix not duplicated when already present
    assert dx_text_1.count("logged ") == 1

    appended_4col = add_nit(
        repo,
        category="dx",
        location="src/cli.py:99",
        note="Track via issue",
        issue="#77",
        home_dir=home,
        now=fixed_now,
    )
    assert appended_4col.issue == "#77"
    dx_text_2 = dx_path.read_text(encoding="utf-8")
    assert "| Status | Issue | Location | Note |" in dx_text_2
    parsed_dx = parse_nits_text(dx_text_2, path=dx_path, rel_posix="docs/nits/dx.md", category="dx")
    assert len(parsed_dx.rows) == 3
    assert parsed_dx.rows[2].issue_number == 77

    # 4. --no-new-nits blocks immediately; invalid/reserved categories, unknown status, and NUL rejected
    with pytest.raises(NitsError, match="--no-new-nits"):
        add_nit(repo, category="style", location="x", note="y", no_new_nits=True, home_dir=home)
    for bad_cat in (
        "readme",
        "README",
        "archive",
        "nits",
        "con",
        "CON",
        "nul",
        "prn",
        "aux",
        "com1",
        "lpt9",
        "../evil",
        "a/b",
        "",
        "-bad",
    ):
        with pytest.raises(NitsError):
            add_nit(repo, category=bad_cat, location="x", note="y", home_dir=home)
    with pytest.raises(NitsError, match="status"):
        add_nit(repo, category="style", location="x", note="y", status="In Progress", home_dir=home)
    with pytest.raises(NitsError, match="NUL"):
        add_nit(repo, category="style", location="x\x00y", note="z", home_dir=home)

    # 5. CLI `stewardkit nits add` JSON + human + --no-new-nits exit code 1
    assert (
        main(
            [
                "nits",
                "add",
                str(repo),
                "--category",
                "wording",
                "--location",
                "src/a.py",
                "--note",
                "Clarify flag help",
                "--home",
                str(home),
                "--json",
            ]
        )
        == 0
    )
    cli_payload = json.loads(capsys.readouterr().out)
    assert cli_payload["ok"] is True
    assert cli_payload["written"] is True
    assert cli_payload["file"] == "docs/nits/wording.md"

    assert (
        main(
            [
                "nits",
                "add",
                str(repo),
                "--category",
                "wording",
                "--location",
                "src/a.py",
                "--note",
                "Blocked",
                "--no-new-nits",
                "--home",
                str(home),
                "--json",
            ]
        )
        == 1
    )
    blocked_payload = json.loads(capsys.readouterr().out)
    assert blocked_payload["ok"] is False

    # 6. Symlink rejection on target file
    outside = tmp_path / "outside.md"
    outside.write_text("# Outside\n", encoding="utf-8")
    sym_cat = repo / "docs" / "nits" / "coverage.md"
    sym_cat.symlink_to(outside)
    with pytest.raises(ConfigError, match="symlink"):
        add_nit(repo, category="coverage", location="src/x.py", note="No escape", home_dir=home)

    # 7. Global Mode: chat (zero writes), external (writes only in external_state_dir), and excluded (error)
    global_repo = tmp_path / "unconfigured_repo"
    global_repo.mkdir()
    chat_res = add_nit(
        global_repo,
        category="refactor",
        location="app.py:4",
        note="Split helper",
        branch="feat/global",
        home_dir=home,
        now=fixed_now,
    )
    assert chat_res.mode == "global"
    assert chat_res.state_mode == "chat"
    assert chat_res.written is False
    assert chat_res.file == ""
    assert "Split helper (feat/global, logged " in chat_res.rendered_row
    assert list(global_repo.iterdir()) == []

    # Global external mode
    ext_home = tmp_path / "ext_home"
    ext_home.mkdir()
    write_user_config(
        user_config_path(home=ext_home),
        state_mode="external",
        timezone="UTC",
        clock_format="24h",
        force=True,
    )
    ext_res = add_nit(
        global_repo,
        category="refactor",
        location="app.py:4",
        note="External nit",
        home_dir=ext_home,
        now=fixed_now,
    )
    assert ext_res.mode == "global"
    assert ext_res.state_mode == "external"
    assert ext_res.written is True
    expected_ext = external_state_dir(global_repo, home=ext_home) / "nits" / "refactor.md"
    assert Path(ext_res.file) == expected_ext
    assert expected_ext.is_file()
    assert list(global_repo.iterdir()) == []

    # Global excluded mode
    excl_home = tmp_path / "excl_home"
    excl_home.mkdir()
    write_user_config(
        user_config_path(home=excl_home),
        exclude_paths=[str(global_repo)],
        force=True,
    )
    with pytest.raises(NitsError, match="excluded"):
        add_nit(global_repo, category="refactor", location="app.py", note="Nope", home_dir=excl_home)

    # 8. Symlinked intermediate ancestors in Global external state (<state_base>/stewardkit or .../repos) fail closed
    outside_ext = tmp_path / "outside_ext_nits"
    outside_ext.mkdir()

    sym_home_1 = tmp_path / "sym_ext_home_1"
    sym_home_1.mkdir()
    write_user_config(
        user_config_path(home=sym_home_1),
        state_mode="external",
        force=True,
    )
    base_1 = external_state_base(home_dir=sym_home_1)
    base_1.mkdir(parents=True)
    (base_1 / "stewardkit").symlink_to(outside_ext)
    with pytest.raises(NitsError, match="symlink"):
        add_nit(
            global_repo,
            category="style",
            location="app.py:1",
            note="Must not escape via stewardkit symlink",
            home_dir=sym_home_1,
            now=fixed_now,
        )
    assert list(outside_ext.iterdir()) == []

    sym_home_2 = tmp_path / "sym_ext_home_2"
    sym_home_2.mkdir()
    write_user_config(
        user_config_path(home=sym_home_2),
        state_mode="external",
        force=True,
    )
    base_2 = external_state_base(home_dir=sym_home_2)
    (base_2 / "stewardkit").mkdir(parents=True)
    (base_2 / "stewardkit" / "repos").symlink_to(outside_ext)
    with pytest.raises(NitsError, match="symlink"):
        add_nit(
            global_repo,
            category="style",
            location="app.py:2",
            note="Must not escape via repos symlink",
            home_dir=sym_home_2,
            now=fixed_now,
        )
    assert list(outside_ext.iterdir()) == []

    # 9. Control / Unicode line-break / BiDi chars in note, location, and auto-detected branch are sanitized
    monkeypatch.setattr(
        "stewardkit.nits._detect_current_git_branch",
        lambda _root: "feat/auto\u2028branch\u202ename",
    )
    ctrl_res = add_nit(
        repo,
        category="security",
        location="src/a\x1cb\u2029c\u202e.py",
        note="Line1\x1cLine2\x1dLine3\x1eLine4\u2028Line5\u2029End\u202e\x07",
        home_dir=home,
        now=fixed_now,
    )
    monkeypatch.undo()
    assert "\x1c" not in ctrl_res.rendered_row
    assert "\x1d" not in ctrl_res.rendered_row
    assert "\x1e" not in ctrl_res.rendered_row
    assert "\u2028" not in ctrl_res.rendered_row
    assert "\u2029" not in ctrl_res.rendered_row
    assert "\u202e" not in ctrl_res.rendered_row
    assert "\x07" not in ctrl_res.rendered_row
    assert "feat/auto branchname" in ctrl_res.rendered_row
    assert "\n" not in ctrl_res.rendered_row
    sec_path = repo / "docs" / "nits" / "security.md"
    sec_text = sec_path.read_text(encoding="utf-8")
    parsed_sec = parse_nits_text(sec_text, path=sec_path, rel_posix="docs/nits/security.md", category="security")
    assert len(parsed_sec.rows) == 1
    assert "Line1 Line2 Line3 Line4 Line5 End" in parsed_sec.rows[0].note
    # parse_nits_text splits strictly on LF/CR, never on raw \x1c/\x1e/\u2028
    raw_table = (
        "# Sec Nits\n\n| Status | Location | Note |\n| --- | --- | --- |\n"
        "| `Open` | `a.py` | Keep\x1c\x1e\u2028on one line |\n"
    )
    parsed_raw = parse_nits_text(raw_table, path=sec_path, rel_posix="docs/nits/security.md", category="security")
    assert len(parsed_raw.rows) == 1

