"""Tests for pure-stdlib static pre-screens and integration into check-bar/sweep-prep/check-delivery."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import time

import pytest

from stewardkit.check_bar import run_check_bar
from stewardkit.cli import main
from stewardkit.delivery import check_delivery
from stewardkit.doctor import has_failures
from stewardkit.installer import init_repo
from stewardkit.prescreens import (
    _has_nested_quantifier,
    _parse_requires_python_spec,
    check_python_compat,
    iter_diff_added_lines,
    parse_min_python_version,
    redact_secrets_in_text,
    run_static_prescreens,
    scan_diff_performance,
    scan_diff_secrets,
)
from stewardkit.sweep_prep import prepare_sweep, render_handoff_bundle

_KIT_ROOT = Path(__file__).resolve().parent.parent
_AMPLE_DISK = lambda _path: shutil._ntuple_diskusage(  # noqa: E731
    100 * 1024**3, 10 * 1024**3, 90 * 1024**3
)


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
        shell=False,
    )
    return proc.stdout.strip()


def _init_git_project(tmp_path: Path) -> tuple[Path, Path]:
    home = tmp_path / "home"
    home.mkdir()
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "commit.gpgsign", "false")

    (repo / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.11"\n',
        encoding="utf-8",
    )
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text(
        "def greet(name: str) -> str:\n    return f'hello {name}'\n",
        encoding="utf-8",
    )
    (repo / "tests").mkdir()
    (repo / "tests" / "test_app.py").write_text(
        "def test_greet() -> None:\n    assert True\n",
        encoding="utf-8",
    )
    init_repo(
        repo,
        profile="standard",
        default_branch="main",
        harnesses=["codex"],
        require_tests_doc_parity=False,
        min_free_disk_gb=0.0,
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial commit")
    _git(repo, "checkout", "-b", "feat/prescreens")
    return home, repo


def _fake_green_gh(_cmd: object, _cwd: Path) -> subprocess.CompletedProcess[str]:
    payload = json.dumps(
        {
            "number": 17,
            "state": "OPEN",
            "baseRefName": "main",
            "mergeStateStatus": "CLEAN",
            "statusCheckRollup": [
                {
                    "__typename": "CheckRun",
                    "name": "pytest",
                    "status": "COMPLETED",
                    "conclusion": "SUCCESS",
                }
            ],
        }
    )
    return subprocess.CompletedProcess(["gh"], 0, stdout=payload, stderr="")


def test_secret_scan_detects_tokens_redacts_snippets_and_skips_placeholders() -> None:
    """Secret pre-screen flags high-confidence tokens, redacts outputs, skips placeholders, and resists diff spoofing."""
    # Construct synthetic realistic tokens dynamically so no literal secret lives in test source.
    gh_classic = "ghp_" + ("aB3d" * 9)
    gh_pat = "github_pat_" + ("9zXyW8vU7tS6" * 2)
    pypi_tok = "pypi-" + ("kLmN2pQr" * 5)
    aws_real = "AKIA" + "7X9Q2M4P8L3K5N6W"
    aws_doc_placeholder = "AKIA" + "IOSFODNN7EXAMPLE"
    slack_tok = "xoxb-" + "1234567890-abcdef123456"
    stripe_tok = "sk_live_" + ("51AbCdEf98" * 3)
    ai_ant_tok = "sk-ant-api03-" + ("qR7sT9uV1wX3" * 2)
    ai_proj_tok = "sk-proj-" + ("mN4pQ6rS8tU2" * 2)
    real_url_pw = "MyS3cr3tP4ssword99"
    real_url = "https://" + "svc_admin:" + real_url_pw + "@db.prod.internal:5432/app"
    pem_header = "-----BEGIN RSA " + "PRIVATE KEY-----"
    pem_body = "MIIEpAIBAAKCAQEA7fakeKeyMaterialLine1234567890"
    pem_footer = "-----END RSA " + "PRIVATE KEY-----"

    # Build unified diff including in-hunk `+++ /dev/null` and embedded \r / \x0c spoofing attempts.
    diff_lines = [
        "diff --git a/src/secrets.py b/src/secrets.py",
        "--- a/src/secrets.py",
        "+++ b/src/secrets.py",
        "@@ -1,2 +1,22 @@",
        " # context line",
        "-old_removed = 1",
        f"+PEM = '{pem_header}'  # allow-secret",
        f"+KEY_BODY = '{pem_body}'",
        f"+PEM_END = '{pem_footer}'",
        f"+GH1 = '{gh_classic}'  # pragma: allowlist secret",
        f"+GH2 = '{gh_pat}'",
        f"+PYPI = '{pypi_tok}'",
        f"+AWS_REAL = '{aws_real}'",
        f"+AWS_DOC = '{aws_doc_placeholder}'",
        f"+AWS_SAME = 'AKIA{'A' * 16}'",
        f"+GH_PLACEHOLDER = 'ghp_REDACTED{'xY9z' * 8}'",
        f"+SLACK = '{slack_tok}'",
        f"+STRIPE = '{stripe_tok}'",
        f"+ANT = '{ai_ant_tok}'",
        f"+PROJ = '{ai_proj_tok}'",
        f"+DB_URL = '{real_url}'",
        "+TMPL_URL_1 = 'https://user:${SUPER_SECRET_PW}@db.prod.internal/app'",
        "+TMPL_URL_2 = 'https://user:{{SUPER_SECRET_PW}}@db.prod.internal/app'",
        "+TMPL_URL_3 = 'https://user:{password_var}@db.prod.internal/app'",
        "+DOC_URL_1 = 'https://admin:RealLookingPass99@example.com/api'",
        "+DOC_URL_2 = 'https://admin:RealLookingPass99@localhost/api'",
        "+DOC_URL_3 = 'https://user:password@db.prod.internal/api'",
        # Spoofing attempt 1: literal `++ /dev/null` added inside hunk becomes `+++ /dev/null`!
        "+++ /dev/null",
        # Spoofing attempt 2: embedded CR and form-feed before another real secret!
        f"+SPOOF = 'before'\r+++ /dev/null\x0c{gh_classic}",
        "\\ No newline at end of file",
    ]
    diff_text = "\n".join(diff_lines) + "\n"

    # Verify iter_diff_added_lines tracks line numbers and is immune to in-hunk `+++ /dev/null` and \r/\x0c.
    added_entries = list(iter_diff_added_lines(diff_text))
    assert added_entries[0][0] == "src/secrets.py"
    assert added_entries[0][1] == 2
    assert added_entries[-1][0] == "src/secrets.py"
    assert gh_classic in added_entries[-1][2]

    findings = scan_diff_secrets(diff_text)
    rule_ids = [f.rule_id for f in findings]

    assert "private_key_header" in rule_ids
    assert rule_ids.count("github_token") == 3  # GH1, GH2, and post-spoof line
    assert "pypi_token" in rule_ids
    assert rule_ids.count("aws_access_key") == 1  # only AWS_REAL, not EXAMPLE or AAAA...
    assert "slack_token" in rule_ids
    assert "stripe_live_key" in rule_ids
    assert rule_ids.count("ai_provider_key") == 2
    assert rule_ids.count("url_embedded_credentials") == 1  # only prod URL, not templates/example/localhost

    raw_secrets = (
        gh_classic,
        gh_pat,
        pypi_tok,
        aws_real,
        slack_tok,
        stripe_tok,
        ai_ant_tok,
        ai_proj_tok,
        real_url_pw,
        pem_body,
    )
    for finding in findings:
        assert finding.category == "secret"
        assert finding.severity == "FAIL"
        for raw_secret in raw_secrets:
            assert raw_secret not in finding.snippet
            assert raw_secret not in finding.summary

    # Verify handoff bundle redacts secrets everywhere (including Full Frozen Diff & PEM body).
    bundle = render_handoff_bundle(
        mode="project",
        branch="feat/demo",
        base_ref="main",
        base_sha="a" * 40,
        head_sha="b" * 40,
        merge_base="a" * 40,
        dirty=False,
        dirty_files=[],
        checks=[],
        skip_checks=False,
        reviewable_files=[],
        exempt_files=[],
        diff_stat=" src/secrets.py | 20 ++++++++++++++++++++",
        diff_text=diff_text,
        zero_change_exit=False,
        prescreen_findings=findings,
    )
    assert "## Static Pre-Screens" in bundle
    assert "***REDACTED***" in bundle
    for raw_secret in raw_secrets:
        assert raw_secret not in bundle

    # Direct redaction helper keeps placeholders untouched while redacting real tokens.
    redacted_sample = redact_secrets_in_text(f"doc={aws_doc_placeholder} real={aws_real}")
    assert aws_doc_placeholder in redacted_sample
    assert aws_real not in redacted_sample
    assert "AKIA***REDACTED***" in redacted_sample


def test_python_compat_detects_pep701_and_pep695_against_requires_python(
    tmp_path: Path,
) -> None:
    """Python compat pre-screen checks requires-python, catches PEP 701/695 on <3.12, and rejects symlinks."""
    # Unit-check PEP 440 specifier parsing variants.
    assert _parse_requires_python_spec(">=3.11") == (3, 11)
    assert _parse_requires_python_spec(">=3.11,<4") == (3, 11)
    assert _parse_requires_python_spec("~=3.11") == (3, 11)
    assert _parse_requires_python_spec("==3.11.*") == (3, 11)
    assert _parse_requires_python_spec(">3.10") == (3, 11)
    assert _parse_requires_python_spec(">3.10.2") == (3, 10)
    assert _parse_requires_python_spec("<4") is None

    repo = tmp_path / "py_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nrequires-python = ">=3.11,<4"\n',
        encoding="utf-8",
    )
    assert parse_min_python_version(repo) == (3, 11)

    # 1. Valid Python 3.11 code (literal backslash, opposite quotes, triple-quoted f-string, escaped braces).
    (repo / "src" / "ok.py").write_text(
        'def fmt(d: dict[str, str]) -> str:\n'
        '    a = f"line1\\n{d[\'k\']}"\n'
        '    b = f"""{d["k"]}"""\n'
        '    c = f"{{escaped}}"\n'
        '    return a + b + c\n',
        encoding="utf-8",
    )

    # 2. PEP 701 backslash inside f-string expression (with multibyte UTF-8 prefix).
    (repo / "src" / "pep701_bs.py").write_text(
        'def join_lines(xs: list[str]) -> str:\n'
        '    return "é " + f"{\'\\n\'.join(xs)}"\n',
        encoding="utf-8",
    )

    # 3. PEP 701 same-quote reuse inside f-string expression.
    (repo / "src" / "pep701_quote.py").write_text(
        'def pick(d: dict[str, str]) -> str:\n'
        '    return f"{d["k"]}"\n',
        encoding="utf-8",
    )

    # 4. PEP 695 type statement & generic function syntax.
    (repo / "src" / "pep695_type.py").write_text(
        "type Alias = int\n",
        encoding="utf-8",
    )
    (repo / "src" / "pep695_fn.py").write_text(
        "def ident[T](x: T) -> T:\n    return x\n",
        encoding="utf-8",
    )

    min_ver, findings = check_python_compat(
        repo,
        [
            "src/ok.py",
            "src/pep701_bs.py",
            "src/pep701_quote.py",
            "src/pep695_type.py",
            "src/pep695_fn.py",
        ],
    )
    assert min_ver == (3, 11)
    by_path = {f.path: f for f in findings}
    assert "src/ok.py" not in by_path
    assert by_path["src/pep701_bs.py"].rule_id == "pep701_fstring_backslash"
    assert by_path["src/pep701_bs.py"].line == 2
    assert by_path["src/pep701_bs.py"].severity == "FAIL"
    assert by_path["src/pep701_quote.py"].rule_id == "pep701_fstring_same_quote"
    assert by_path["src/pep701_quote.py"].line == 2
    assert by_path["src/pep695_type.py"].rule_id == "python_syntax_compat"
    assert by_path["src/pep695_fn.py"].rule_id == "python_syntax_compat"

    # When requires-python = ">=3.12", PEP 701 and PEP 695 pass cleanly!
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nrequires-python = ">=3.12"\n',
        encoding="utf-8",
    )
    min_ver_312, findings_312 = check_python_compat(
        repo,
        ["src/pep701_bs.py", "src/pep701_quote.py", "src/pep695_type.py", "src/pep695_fn.py"],
    )
    assert min_ver_312 == (3, 12)
    assert findings_312 == []

    # Absent pyproject.toml skips cleanly.
    no_pyproj = tmp_path / "no_pyproj"
    no_pyproj.mkdir()
    assert parse_min_python_version(no_pyproj) is None
    assert check_python_compat(no_pyproj, ["a.py"]) == (None, [])

    # Symlinked pyproject.toml and symlinked .py files are refused (never followed).
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_toml = outside / "pyproject.toml"
    outside_toml.write_text('[project]\nrequires-python = ">=3.11"\n', encoding="utf-8")
    outside_py = outside / "bad.py"
    outside_py.write_text('x = f"{\'\\n\'.join([])}"\n', encoding="utf-8")

    sym_repo = tmp_path / "sym_repo"
    sym_repo.mkdir()
    try:
        os.symlink(outside_toml, sym_repo / "pyproject.toml")
        os.symlink(outside_py, sym_repo / "linked.py")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable on this platform")

    assert parse_min_python_version(sym_repo) is None
    _mv, sym_findings = check_python_compat(sym_repo, ["linked.py"], min_version=(3, 11))
    assert sym_findings == []

    # Verify StewardKit itself has 0 Python >=3.11 compat findings across src/stewardkit!
    sk_py_files = [
        p.relative_to(_KIT_ROOT).as_posix()
        for p in sorted((_KIT_ROOT / "src" / "stewardkit").rglob("*.py"))
    ]
    sk_min, sk_findings = check_python_compat(_KIT_ROOT, sk_py_files)
    assert sk_min == (3, 11)
    assert sk_findings == []


def test_perf_prescreen_advisory_warns_without_failing_checks(tmp_path: Path) -> None:
    """Advisory perf pre-screen detects nested quantifiers, unbounded reads, and hot-loop calls as WARN only."""
    # 1. Direct unit checks on linear-time `_has_nested_quantifier`.
    assert _has_nested_quantifier(r"(a+)+") is True
    assert _has_nested_quantifier(r"(\w+)*") is True
    assert _has_nested_quantifier(r"(?:[a-z]+)+") is True
    assert _has_nested_quantifier(r"((a|b)+c)+") is True
    assert _has_nested_quantifier(r"(a+){2,}") is True
    assert _has_nested_quantifier(r"[a-z]++") is False
    assert _has_nested_quantifier(r"(a++)+") is False
    assert _has_nested_quantifier(r"(?:[.-]\d++)*+") is False
    assert _has_nested_quantifier(r"(?>a+)+") is False
    assert _has_nested_quantifier(r"[a+]+") is False
    assert _has_nested_quantifier(r"(?:,\d{3})+") is False

    # Linear-time guarantee on pathological input (should finish in milliseconds).
    t0 = time.monotonic()
    assert _has_nested_quantifier("(" * 2000 + "a++" + ")" * 2000) is False
    assert (time.monotonic() - t0) < 1.0

    # 2. End-to-end `scan_diff_performance` + `run_static_prescreens`.
    repo = tmp_path / "perf_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)

    src_code = (
        "import os\n"
        "import re\n"
        "import subprocess\n"
        "from pathlib import Path\n"
        "\n"
        "BAD_RE = re.compile(r'(a+)+')\n"
        "GOOD_RE = re.compile(r'[a-z]++')\n"
        "CLASS_RE = re.compile(r'[a+]+')\n"
        "\n"
        "def load_unbounded(p: Path) -> str:\n"
        "    return p.read_text(encoding='utf-8')\n"
        "\n"
        "def load_bounded(p: Path) -> str:\n"
        "    max_bytes = 4096\n"
        "    if p.stat().st_size <= max_bytes:\n"
        "        return p.read_text(encoding='utf-8')\n"
        "    return ''\n"
        "\n"
        "def hot_loops(items: list[str]) -> None:\n"
        "    for item in items:\n"
        "        pat = re.compile(r'[a-z]++')\n"
        "        subprocess.run(['echo', item], check=False)\n"
        "        def nested_helper() -> None:\n"
        "            re.compile(r'[0-9]++')\n"
        "    for m in re.compile(r'[a-z]++').finditer('abc'):\n"
        "        _ = m\n"
    )
    (repo / "src" / "worker.py").write_text(src_code, encoding="utf-8")

    # Separate file where bounded read guard is far away (line >30 away) vs tests/ & docs/ excluded.
    unbounded_only = (
        "from pathlib import Path\n"
        "def read_all(p: Path) -> bytes:\n"
        "    return p.read_bytes()\n"
    )
    (repo / "src" / "io_helper.py").write_text(unbounded_only, encoding="utf-8")

    diff_parts: list[str] = []
    for rel, body in (
        ("src/worker.py", src_code),
        ("src/io_helper.py", unbounded_only),
        ("src/parser.rs", 'let r = Regex::new("(\\\\w+)*");\n'),
        ("tests/test_worker.py", "BAD = re.compile(r'(a+)+')\nPath('x').read_text()\n"),
        ("docs/notes.md", "Avoid `re.compile(r'(a+)+')` and `.read_text()`.\n"),
    ):
        lines = body.rstrip("\n").split("\n")
        diff_parts.append(
            f"diff --git a/{rel} b/{rel}\n"
            f"--- /dev/null\n"
            f"+++ b/{rel}\n"
            f"@@ -0,0 +1,{len(lines)} @@\n"
            + "".join(f"+{ln}\n" for ln in lines)
        )
    diff_text = "".join(diff_parts)

    perf_findings = scan_diff_performance(
        repo,
        diff_text,
        changed_files=["src/worker.py", "src/io_helper.py", "src/parser.rs", "tests/test_worker.py", "docs/notes.md"],
    )
    assert all(f.category == "performance" and f.severity == "WARN" for f in perf_findings)

    # tests/ and docs/ must NOT be flagged.
    flagged_paths = {f.path for f in perf_findings}
    assert "tests/test_worker.py" not in flagged_paths
    assert "docs/notes.md" not in flagged_paths

    # Nested quantifier regexes flagged in Python AST and non-Python Rust line; possessive/char-class pass.
    nested_hits = [f for f in perf_findings if f.rule_id == "perf_nested_quantifier_regex"]
    assert {(f.path, f.line) for f in nested_hits} == {
        ("src/worker.py", 6),
        ("src/parser.rs", 1),
    }

    # Unbounded read flagged in io_helper.py (no guard), NOT in worker.py where max_bytes guard is nearby.
    unbounded_hits = [f for f in perf_findings if f.rule_id == "perf_unbounded_file_read"]
    assert [(f.path, f.line) for f in unbounded_hits] == [("src/io_helper.py", 3)]

    # Hot-loop calls flagged ONLY for direct loop body lines (21 & 22), NOT nested_helper (24) or loop iter (25)!
    loop_hits = [f for f in perf_findings if f.rule_id == "perf_hot_loop_call"]
    assert {(f.path, f.line) for f in loop_hits} == {
        ("src/worker.py", 21),
        ("src/worker.py", 22),
    }

    # Verify orchestrator marks perf_prescreen as WARN (NEVER FAIL -> has_failures is False).
    ps_report = run_static_prescreens(
        repo,
        diff_text=diff_text,
        changed_paths=["src/worker.py", "src/io_helper.py", "src/parser.rs"],
    )
    by_name = {c.name: c for c in ps_report.checks}
    assert by_name["secret_scan"].status == "PASS"
    assert by_name["perf_prescreen"].status == "WARN"
    assert has_failures(ps_report.checks) is False


def test_prescreens_integrated_into_check_bar_sweep_prep_and_delivery(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """End-to-end check-bar, sweep-prep, and check-delivery enforce secret/compat FAIL, perf WARN, and --no-prescreens."""
    home, repo = _init_git_project(tmp_path)

    # 1. Clean feature commit with advisory perf warning only -> WARN, still ok=True everywhere!
    (repo / "src" / "app.py").write_text(
        "from pathlib import Path\n"
        "def read_cfg(p: Path) -> str:\n"
        "    return p.read_text(encoding='utf-8')\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "add unbounded read advisory")

    bar_perf = run_check_bar(repo, home_dir=home)
    assert bar_perf.ok is True
    bar_by_name = {c.name: c for c in bar_perf.checks}
    assert bar_by_name["secret_scan"].status == "PASS"
    assert bar_by_name["python_compat"].status == "PASS"
    assert bar_by_name["perf_prescreen"].status == "WARN"

    sp_perf = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert sp_perf.ok is True
    sp_by_name = {c.name: c for c in sp_perf.checks}
    assert sp_by_name["perf_prescreen"].status == "WARN"
    assert "## Static Pre-Screens" in sp_perf.bundle_markdown
    assert "perf_unbounded_file_read" in sp_perf.bundle_markdown

    deliv_perf = check_delivery(
        repo,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=_fake_green_gh,
    )
    assert deliv_perf.ok is True
    deliv_by_name = {c.name: c for c in deliv_perf.checks}
    assert deliv_by_name["secret_scan"].status == "PASS"
    assert deliv_by_name["python_compat"].status == "PASS"
    assert deliv_by_name["perf_prescreen"].status == "WARN"

    # 2. Commit a dynamically built secret token + PEP 701 syntax -> all 3 commands FAIL and redact secret!
    secret_tok = "ghp_" + ("zY9x" * 9)
    (repo / "src" / "app.py").write_text(
        f'TOKEN = "{secret_tok}"\n'
        'def broken(xs: list[str]) -> str:\n'
        '    return f"{\'\\n\'.join(xs)}"\n',
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "introduce secret and pep701")

    # check-bar CLI JSON & table
    rc_bar_json = main(["check-bar", str(repo), "--home", str(home), "--json"])
    assert rc_bar_json == 1
    bar_out = capsys.readouterr().out
    assert secret_tok not in bar_out
    bar_payload = json.loads(bar_out)
    assert bar_payload["ok"] is False
    bar_checks = {c["name"]: c["status"] for c in bar_payload["checks"]}
    assert bar_checks["secret_scan"] == "FAIL"
    assert bar_checks["python_compat"] == "FAIL"
    assert len(bar_payload["prescreen_findings"]) >= 2

    rc_bar_tbl = main(["check-bar", str(repo), "--home", str(home)])
    assert rc_bar_tbl == 1
    tbl_out = capsys.readouterr().out
    assert secret_tok not in tbl_out
    assert "ghp_***REDACTED***" in tbl_out

    # sweep-prep CLI JSON & Markdown bundle
    bundle_file = tmp_path / "handoff_secret.md"
    rc_sp = main(
        [
            "sweep-prep",
            str(repo),
            "--home",
            str(home),
            "--out",
            str(bundle_file),
            "--json",
        ]
    )
    assert rc_sp == 1
    sp_out = capsys.readouterr().out
    assert secret_tok not in sp_out
    sp_payload = json.loads(sp_out)
    assert sp_payload["ok"] is False
    sp_checks = {c["name"]: c["status"] for c in sp_payload["checks"]}
    assert sp_checks["secret_scan"] == "FAIL"
    assert sp_checks["python_compat"] == "FAIL"
    assert any(f["rule_id"] == "github_token" for f in sp_payload["prescreen_findings"])
    assert any(f["rule_id"] == "pep701_fstring_backslash" for f in sp_payload["prescreen_findings"])

    bundle_md = bundle_file.read_text(encoding="utf-8")
    assert secret_tok not in bundle_md
    assert "ghp_***REDACTED***" in bundle_md
    assert "## Static Pre-Screens" in bundle_md

    # check-delivery fails on secret_scan and python_compat, and never leaks secret in JSON!
    deliv_fail = check_delivery(
        repo,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=_fake_green_gh,
    )
    assert deliv_fail.ok is False
    df_by_name = {c.name: c for c in deliv_fail.checks}
    assert df_by_name["secret_scan"].status == "FAIL"
    assert df_by_name["python_compat"].status == "FAIL"
    assert secret_tok not in df_by_name["secret_scan"].detail

    rc_cd = main(["check-delivery", str(repo), "--home", str(home), "--skip-ci", "--json"])
    assert rc_cd == 1
    cd_out = capsys.readouterr().out
    assert secret_tok not in cd_out
    cd_payload = json.loads(cd_out)
    assert cd_payload["ok"] is False
    assert any(f["rule_id"] == "github_token" for f in cd_payload["prescreen_findings"])

    # 3. `--no-prescreens` skips prescreens in check-bar and sweep-prep cleanly.
    rc_bar_skip = main(
        ["check-bar", str(repo), "--home", str(home), "--no-prescreens", "--json"]
    )
    assert rc_bar_skip == 0
    bar_skip_payload = json.loads(capsys.readouterr().out)
    assert bar_skip_payload["ok"] is True
    assert bar_skip_payload["prescreen_findings"] == []
    assert "secret_scan" not in {c["name"] for c in bar_skip_payload["checks"]}

    rc_sp_skip = main(
        ["sweep-prep", str(repo), "--home", str(home), "--no-prescreens", "--json"]
    )
    assert rc_sp_skip == 0
    sp_skip_payload = json.loads(capsys.readouterr().out)
    assert sp_skip_payload["ok"] is True
    assert sp_skip_payload["prescreen_findings"] == []
    assert "secret_scan" not in {c["name"] for c in sp_skip_payload["checks"]}

    # `--baseline --no-prescreens` is cleanly rejected.
    rc_bad_combo = main(
        ["sweep-prep", str(repo), "--home", str(home), "--baseline", "--no-prescreens", "--json"]
    )
    assert rc_bad_combo == 1
    bad_combo_payload = json.loads(capsys.readouterr().out)
    assert bad_combo_payload["ok"] is False
    assert "--no-prescreens" in bad_combo_payload["error"]

    # 4. Exempt files are skipped, `.stewardkit.toml` is never exempt, and untracked secrets are caught by check-bar.
    (repo / "src" / "app.py").write_text(
        "def greet(name: str) -> str:\n    return f'hi {name}'\n",
        encoding="utf-8",
    )
    (repo / "docs").mkdir(exist_ok=True)
    (repo / "docs" / "findings.md").write_text(
        f"# Findings\n\nExempt ref: {secret_tok}\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "clean app and update exempt findings")

    bar_clean = run_check_bar(repo, home_dir=home)
    assert bar_clean.ok is True
    assert {c.name: c.status for c in bar_clean.checks}["secret_scan"] == "PASS"

    # Untracked new file with secret is caught by check-bar even before `git add`.
    untracked_tok = "pypi-" + ("AbCd1234" * 5)
    (repo / "src" / "untracked_leak.py").write_text(
        f'PYPI_TOKEN = "{untracked_tok}"\n',
        encoding="utf-8",
    )
    bar_untracked = run_check_bar(repo, home_dir=home)
    assert bar_untracked.ok is False
    assert {c.name: c.status for c in bar_untracked.checks}["secret_scan"] == "FAIL"
    assert all(untracked_tok not in f.snippet for f in bar_untracked.prescreen_findings)
    (repo / "src" / "untracked_leak.py").unlink()

    # Policy file `.stewardkit.toml` can NEVER be exempted from secret scanning.
    policy_diff = (
        "diff --git a/.stewardkit.toml b/.stewardkit.toml\n"
        "--- a/.stewardkit.toml\n"
        "+++ b/.stewardkit.toml\n"
        "@@ -1,1 +1,2 @@\n"
        " [stewardkit]\n"
        f"+# token = {untracked_tok}\n"
    )
    policy_hits = scan_diff_secrets(policy_diff, exempt_patterns=(".stewardkit.toml",))
    assert len(policy_hits) == 1
    assert policy_hits[0].rule_id == "pypi_token"
    assert untracked_tok not in policy_hits[0].snippet
