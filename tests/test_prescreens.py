"""Tests for pure-stdlib static pre-screens and integration into check-bar/sweep-prep/check-delivery."""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

import pytest

import stewardkit.check_bar as check_bar_mod
from stewardkit.check_bar import CheckBarError, run_check_bar
from stewardkit.cli import main
import stewardkit.delivery as delivery_mod
from stewardkit.delivery import DeliveryError, check_delivery
from stewardkit.doctor import has_failures
from stewardkit.installer import init_repo
from stewardkit.prescreens import (
    _has_nested_quantifier,
    _parse_requires_python_spec,
    _scan_pep701_violations,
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
        encoding="utf-8",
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

    # R1-2: Single-line inline escaped-\n PEM redaction must NOT corrupt subsequent normal lines.
    inline_pem_secret = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC9"
    inline_pem_text = (
        f'+KEY = "{pem_header}\\n{inline_pem_secret}\\n{pem_footer}"\n'
        "+NORMAL_LINE_AFTER = 'keep_me_intact'\n"
    )
    redacted_inline = redact_secrets_in_text(inline_pem_text)
    assert inline_pem_secret not in redacted_inline
    assert "***REDACTED PEM KEY MATERIAL***" in redacted_inline
    assert "+NORMAL_LINE_AFTER = 'keep_me_intact'" in redacted_inline

    # R1-2: In-hunk `+++ ` / `--- ` lines inside a multiline PEM block must NOT terminate redaction early,
    # and trailing key material on header/footer lines must also be redacted.
    header_trail_secret = "TRAILING_SECRET_ON_HEADER_LINE_XYZ"
    post_spoof_pem_secret = "MIIEpAIBAAKCAQEAPostSpoofSecretLine987654"
    footer_lead_secret = "LEADING_SECRET_BEFORE_FOOTER_ABC"
    spoof_pem_text = (
        f"+{pem_header}{header_trail_secret}\n"
        "+MIIE_FIRST_LINE_SECRET\n"
        "+++ b/fake_header.py\n"
        "--- a/fake_header.py\n"
        f"+{post_spoof_pem_secret}\n"
        f"+{footer_lead_secret}{pem_footer}\n"
        "+SAFE_AFTER_FOOTER = 42\n"
    )
    redacted_spoof_pem = redact_secrets_in_text(spoof_pem_text)
    for leaked in (
        header_trail_secret,
        "MIIE_FIRST_LINE_SECRET",
        post_spoof_pem_secret,
        footer_lead_secret,
    ):
        assert leaked not in redacted_spoof_pem
    assert "+SAFE_AFTER_FOOTER = 42" in redacted_spoof_pem

    # R1-2: PGP PRIVATE KEY BLOCK headers and bodies are detected and redacted.
    pgp_header = "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----"
    pgp_body = "lQOYBGPgpSecretMaterialLine1234567890"
    pgp_footer = "-----END PGP " + "PRIVATE KEY BLOCK-----"
    pgp_diff = (
        "diff --git a/src/pgp.py b/src/pgp.py\n"
        "--- a/src/pgp.py\n"
        "+++ b/src/pgp.py\n"
        "@@ -0,0 +1,3 @@\n"
        f"+{pgp_header}\n"
        f"+{pgp_body}\n"
        f"+{pgp_footer}\n"
    )
    pgp_hits = scan_diff_secrets(pgp_diff)
    assert any(h.rule_id == "private_key_header" for h in pgp_hits)
    pgp_redacted = redact_secrets_in_text(pgp_diff)
    assert pgp_body not in pgp_redacted
    assert "***REDACTED PEM KEY MATERIAL***" in pgp_redacted

    # R1-5: Trailing `-` base64url tokens, `_`-adjacent AWS keys, placeholder suffix smuggling,
    # non-whole-value URL template chars, postgres:// URI, and 150-char URL passwords are ALL caught & redacted.
    pypi_dash_end = "pypi-" + ("AbCd1234" * 4) + "-"
    proj_dash_end = "sk-proj-" + ("mN4pQ6rS8tU2" * 2) + "-"
    aws_underscore_adj = "AWS_" + aws_real
    pypi_smuggled = "pypi-" + ("kLmN2pQr" * 4) + "-example"
    pat_smuggled = "github_pat_" + ("9zXyW8vU7tS6" * 2) + "_DUMMY"
    url_tmpl_smuggled_pw = "RealP4ss${1}"
    url_tmpl_smuggled = "https://svc:" + url_tmpl_smuggled_pw + "@prod.internal/api"
    pg_pw = "PgPr0dS3cr3tPass99"
    pg_url = "postgres://svc:" + pg_pw + "@db.prod.internal:5432/app"
    long_pw = "L0ngPr0dP4ss" * 13  # 156 chars (>128, <=512)
    long_url = "https://svc:" + long_pw + "@vault.prod.internal/api"

    hardened_diff = (
        "diff --git a/src/hardened.py b/src/hardened.py\n"
        "--- a/src/hardened.py\n"
        "+++ b/src/hardened.py\n"
        "@@ -0,0 +1,9 @@\n"
        f"+A = '{pypi_dash_end}'\n"
        f"+B = '{proj_dash_end}'\n"
        f"+C = '{aws_underscore_adj}'\n"
        f"+D = '{pypi_smuggled}'\n"
        f"+E = '{pat_smuggled}'\n"
        f"+F = '{url_tmpl_smuggled}'\n"
        f"+G = '{pg_url}'\n"
        f"+H = '{long_url}'\n"
        "+I = 'ghp_EXAMPLE_REDACTED_PLACEHOLDER_1234'\n"
    )
    hardened_hits = scan_diff_secrets(hardened_diff)
    hardened_rules = [h.rule_id for h in hardened_hits]
    assert hardened_rules.count("pypi_token") == 2
    assert hardened_rules.count("ai_provider_key") == 1
    assert hardened_rules.count("aws_access_key") == 1
    assert hardened_rules.count("github_token") == 1  # pat_smuggled caught; ghp_EXAMPLE... skipped
    assert hardened_rules.count("url_embedded_credentials") == 3
    hardened_redacted = redact_secrets_in_text(hardened_diff)
    for secret_val in (
        pypi_dash_end,
        proj_dash_end,
        aws_real,
        pypi_smuggled,
        pat_smuggled,
        url_tmpl_smuggled_pw,
        pg_pw,
        long_pw,
    ):
        assert secret_val not in hardened_redacted
        assert all(secret_val not in h.snippet for h in hardened_hits)
    assert "ghp_EXAMPLE_REDACTED_PLACEHOLDER_1234" in hardened_redacted

    # R2-MEDIUM-1 & R2-LOW-1: Templated username never suppresses hardcoded password, punctuated
    # `%...%`/`{...}` passwords are NOT treated as template vars, and trailing `-prod`/`_backup`
    # suffixes on GitHub PAT / Slack tokens are still detected and redacted.
    tmpl_user_pw = "R2Pr0dS3cr3tPass88"
    tmpl_user_url = "postgres://%DB_USER%:" + tmpl_user_pw + "@db.prod.company.com:5432/app"
    pct_punct_pw = "%MyPr0dP4ss!99%"
    pct_punct_url = "postgres://svc:" + pct_punct_pw + "@db.prod.company.com/app"
    brace_punct_pw = "{MyPr0dP4ss!99}"
    brace_punct_url = "https://svc:" + brace_punct_pw + "@api.prod.company.com/v1"
    gh_pat_dash_sfx = "github_pat_" + ("7aBcDeFgHiJk" * 2) + "-prod"
    slack_under_sfx = "xoxb-" + "9876543210-zyxwvut98765" + "_backup"

    r2_diff = (
        "diff --git a/src/r2_secrets.py b/src/r2_secrets.py\n"
        "--- a/src/r2_secrets.py\n"
        "+++ b/src/r2_secrets.py\n"
        "@@ -0,0 +1,7 @@\n"
        f"+U1 = '{tmpl_user_url}'\n"
        f"+U2 = '{pct_punct_url}'\n"
        f"+U3 = '{brace_punct_url}'\n"
        "+U_SAFE1 = 'postgres://svc:${DB_PASSWORD}@db.prod.company.com/app'\n"
        "+U_SAFE2 = 'postgres://svc:%DB_PASS%@db.prod.company.com/app'\n"
        f"+T1 = '{gh_pat_dash_sfx}'\n"
        f"+T2 = '{slack_under_sfx}'\n"
    )
    r2_hits = scan_diff_secrets(r2_diff)
    r2_rules = [h.rule_id for h in r2_hits]
    assert r2_rules.count("url_embedded_credentials") == 3
    assert r2_rules.count("github_token") == 1
    assert r2_rules.count("slack_token") == 1
    r2_redacted = redact_secrets_in_text(r2_diff)
    for leaked_val in (
        tmpl_user_pw,
        pct_punct_pw,
        brace_punct_pw,
        "7aBcDeFgHiJk" * 2,
        "9876543210-zyxwvut98765",
    ):
        assert leaked_val not in r2_redacted
        assert all(leaked_val not in h.snippet for h in r2_hits)
    assert "postgres://svc:${DB_PASSWORD}@db.prod.company.com/app" in r2_redacted
    assert "postgres://svc:%DB_PASS%@db.prod.company.com/app" in r2_redacted


def test_python_compat_detects_pep701_and_pep695_against_requires_python(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Python compat pre-screen checks requires-python, catches PEP 701/695 on <3.12, and rejects symlinks."""
    # Unit-check PEP 440 specifier parsing variants (including dot-prefixed post/dev suffixes).
    assert _parse_requires_python_spec(">=3.11") == (3, 11)
    assert _parse_requires_python_spec(">=3.11,<4") == (3, 11)
    assert _parse_requires_python_spec(">=3.11.0.post1") == (3, 11)
    assert _parse_requires_python_spec(">=3.11.0.dev0") == (3, 11)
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

    # 1. Valid Python 3.11 code (literal backslash, opposite quotes, triple-quoted f-strings, escaped braces, format spec escapes).
    (repo / "src" / "ok.py").write_text(
        'def fmt(d: dict[str, str], x: str) -> str:\n'
        '    a = f"line1\\n{d[\'k\']}"\n'
        '    b = f"""{d["k"]}"""\n'
        '    c = f"""{""}"""\n'
        '    e = f"{{escaped}}"\n'
        '    g = f\'{x:">10}\'\n'
        '    h = f"{x:\\">10}"\n'
        '    i = f"{x:\\n>10}"\n'
        '    return a + b + c + e + g + h + i\n',
        encoding="utf-8",
    )

    # 2. PEP 701 backslash inside f-string expression (with multibyte UTF-8 prefix & nested format_spec expression).
    (repo / "src" / "pep701_bs.py").write_text(
        'def join_lines(xs: list[str]) -> str:\n'
        '    return "é " + f"{\'\\n\'.join(xs)}"\n',
        encoding="utf-8",
    )
    (repo / "src" / "pep701_fmt_spec_bs.py").write_text(
        'def fmt_spec_bs(x: str) -> str:\n'
        '    return f"{x:{\'\\n\'}>10}"\n',
        encoding="utf-8",
    )

    # 3. PEP 701 same-quote reuse inside f-string expression (outer delim, inner string quote, nested FSTRING_MIDDLE).
    (repo / "src" / "pep701_quote.py").write_text(
        'def pick(d: dict[str, str]) -> str:\n'
        '    return f"{d["k"]}"\n',
        encoding="utf-8",
    )
    (repo / "src" / "pep701_inner_quote.py").write_text(
        'def quote_char() -> str:\n'
        '    return f"{\'"\'}"\n',
        encoding="utf-8",
    )
    (repo / "src" / "pep701_triple_inner.py").write_text(
        'def triple_quote_inner() -> str:\n'
        '    return f"""{\'\'\'"""\'\'\'}"""\n',
        encoding="utf-8",
    )
    (repo / "src" / "pep701_nested_mid.py").write_text(
        "def nested_mid() -> str:\n"
        "    return f'{f\"'\"}'\n",
        encoding="utf-8",
    )
    (repo / "src" / "pep701_fmt_spec.py").write_text(
        'def fmt_spec(x: str) -> str:\n'
        '    return f"{x:{f\'"\'}>10}"\n',
        encoding="utf-8",
    )
    (repo / "src" / "pep701_fmt_spec_str.py").write_text(
        'def fmt_spec_str(x: str) -> str:\n'
        '    return f"{x:{""}>10}"\n',
        encoding="utf-8",
    )
    (repo / "src" / "invalid_fmt_quote.py").write_text(
        'def bad_fmt(x: str) -> str:\n'
        '    return f"{x:">10}"\n',
        encoding="utf-8",
    )

    # 4. PEP 695 type statement & generic function syntax + NUL-containing source file.
    (repo / "src" / "pep695_type.py").write_text(
        "type Alias = int\n",
        encoding="utf-8",
    )
    (repo / "src" / "pep695_fn.py").write_text(
        "def ident[T](x: T) -> T:\n    return x\n",
        encoding="utf-8",
    )
    (repo / "src" / "nul_byte.py").write_text(
        "x = 1\x00\n",
        encoding="utf-8",
    )

    min_ver, findings = check_python_compat(
        repo,
        [
            "src/ok.py",
            "src/pep701_bs.py",
            "src/pep701_fmt_spec_bs.py",
            "src/pep701_quote.py",
            "src/pep701_inner_quote.py",
            "src/pep701_triple_inner.py",
            "src/pep701_nested_mid.py",
            "src/pep701_fmt_spec.py",
            "src/pep701_fmt_spec_str.py",
            "src/invalid_fmt_quote.py",
            "src/pep695_type.py",
            "src/pep695_fn.py",
            "src/nul_byte.py",
        ],
    )
    assert min_ver == (3, 11)
    by_path = {f.path: f for f in findings}
    assert "src/ok.py" not in by_path

    expected_bs_rule = (
        "pep701_fstring_backslash" if sys.version_info >= (3, 12) else "python_syntax_compat"
    )
    expected_quote_rule = (
        "pep701_fstring_same_quote" if sys.version_info >= (3, 12) else "python_syntax_compat"
    )
    assert by_path["src/pep701_bs.py"].rule_id == expected_bs_rule
    assert by_path["src/pep701_bs.py"].line == 2
    assert by_path["src/pep701_bs.py"].severity == "FAIL"
    assert by_path["src/pep701_fmt_spec_bs.py"].rule_id == expected_bs_rule
    assert by_path["src/pep701_fmt_spec_bs.py"].line == 2
    assert by_path["src/pep701_fmt_spec_bs.py"].severity == "FAIL"
    for q_path in (
        "src/pep701_quote.py",
        "src/pep701_inner_quote.py",
        "src/pep701_triple_inner.py",
        "src/pep701_nested_mid.py",
        "src/pep701_fmt_spec.py",
        "src/pep701_fmt_spec_str.py",
    ):
        assert by_path[q_path].rule_id == expected_quote_rule
        assert by_path[q_path].line == 2
        assert by_path[q_path].severity == "FAIL"
    assert by_path["src/invalid_fmt_quote.py"].rule_id == "python_syntax_compat"
    assert by_path["src/invalid_fmt_quote.py"].severity == "FAIL"
    assert by_path["src/pep695_type.py"].rule_id == "python_syntax_compat"
    assert by_path["src/pep695_fn.py"].rule_id == "python_syntax_compat"
    assert by_path["src/nul_byte.py"].rule_id == "python_syntax_compat"
    assert by_path["src/nul_byte.py"].severity == "FAIL"

    # Simulated Python 3.11 host: `_scan_pep701_violations` returns [] (3.11 ast.parse enforces PEP 701 natively)
    # and `check_python_compat` never falsely flags valid 3.11 literal escapes in `src/ok.py`.
    ok_src = (repo / "src" / "ok.py").read_text(encoding="utf-8")
    ok_tree = ast.parse(ok_src, filename="src/ok.py", feature_version=(3, 11))
    bs_src = (repo / "src" / "pep701_bs.py").read_text(encoding="utf-8")
    try:
        bs_tree: ast.AST | None = ast.parse(
            bs_src, filename="src/pep701_bs.py", feature_version=(3, 11)
        )
    except SyntaxError:
        bs_tree = None
    if bs_tree is not None and sys.version_info >= (3, 12):
        assert _scan_pep701_violations(bs_src, bs_tree, "src/pep701_bs.py", (3, 11)) != []
    with monkeypatch.context() as mp:
        mp.setattr(sys, "version_info", (3, 11, 9, "final", 0))
        assert _scan_pep701_violations(ok_src, ok_tree, "src/ok.py", (3, 11)) == []
        if bs_tree is not None:
            assert _scan_pep701_violations(bs_src, bs_tree, "src/pep701_bs.py", (3, 11)) == []
        min_ver_311_host, findings_311_host = check_python_compat(
            repo, ["src/ok.py"], min_version=(3, 11)
        )
        assert min_ver_311_host == (3, 11)
        assert findings_311_host == []

    # When requires-python = ">=3.12", PEP 701 and PEP 695 pass cleanly (or skip cleanly on Python 3.11 host)!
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

    # Host Python < target requires-python skips cleanly without false syntax failures.
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nrequires-python = ">=3.99"\n',
        encoding="utf-8",
    )
    min_ver_future, findings_future = check_python_compat(
        repo,
        ["src/pep701_bs.py", "src/nul_byte.py"],
        min_version=(3, 99),
    )
    assert min_ver_future == (3, 99)
    assert findings_future == []
    future_report = run_static_prescreens(
        repo,
        diff_text="",
        changed_paths=["src/pep701_bs.py"],
    )
    future_compat_chk = {c.name: c for c in future_report.checks}["python_compat"]
    assert future_compat_chk.status == "PASS"
    assert "host Python" in future_compat_chk.detail
    assert ">=3.99" in future_compat_chk.detail

    # Absent pyproject.toml skips cleanly.
    no_pyproj = tmp_path / "no_pyproj"
    no_pyproj.mkdir()
    assert parse_min_python_version(no_pyproj) is None
    assert check_python_compat(no_pyproj, ["a.py"]) == (None, [])

    # Verify StewardKit itself has 0 Python >=3.11 compat findings across src/stewardkit!
    # Placed BEFORE symlink skip so this always executes on every platform (including Windows without symlinks).
    sk_py_files = [
        p.relative_to(_KIT_ROOT).as_posix()
        for p in sorted((_KIT_ROOT / "src" / "stewardkit").rglob("*.py"))
    ]
    sk_min, sk_findings = check_python_compat(_KIT_ROOT, sk_py_files)
    assert sk_min == (3, 11)
    assert sk_findings == []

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


def test_perf_prescreen_advisory_warns_without_failing_checks(tmp_path: Path) -> None:
    """Advisory perf pre-screen detects nested quantifiers, unbounded reads, and hot-loop calls as WARN only."""
    # 1. Direct unit checks on linear-time `_has_nested_quantifier`.
    assert _has_nested_quantifier(r"(a+)+") is True
    assert _has_nested_quantifier(r"(\w+)*") is True
    assert _has_nested_quantifier(r"(?:[a-z]+)+") is True
    assert _has_nested_quantifier(r"((a|b)+c)+") is True
    assert _has_nested_quantifier(r"(a+){2,}") is True
    assert _has_nested_quantifier(r"(a+){,5}") is True
    assert _has_nested_quantifier("(a+){1,\u00b2}") is False
    assert _has_nested_quantifier(r"(?(1)(a+)+|b)") is True
    assert _has_nested_quantifier(r"(?(foo)a+|b)+") is True
    assert _has_nested_quantifier(r"[a-z]++") is False
    assert _has_nested_quantifier(r"(a++)+") is False
    assert _has_nested_quantifier(r"(?:[.-]\d++)*+") is False
    assert _has_nested_quantifier(r"(?>a+)+") is False
    assert _has_nested_quantifier(r"[a+]+") is False
    assert _has_nested_quantifier(r"(?:,\d{3})+") is False
    # 5,000-digit quantifiers must never crash with int_max_str_digits ValueError.
    huge_digits = "9" * 5000
    assert _has_nested_quantifier(f"a{{{huge_digits}}}") is False
    assert _has_nested_quantifier(f"(a+){{1,{huge_digits}}}") is True

    # Linear-time guarantee on pathological inputs (including `(?P<` * 5000) completes fast.
    t0 = time.monotonic()
    assert _has_nested_quantifier("(" * 2000 + "a++" + ")" * 2000) is False
    assert _has_nested_quantifier("(?P<" * 5000) is False
    assert (time.monotonic() - t0) < 0.25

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

    # R1-6: `for ... else:` must NOT falsely flag `else:` body, `while re.compile(...)` MUST flag
    # `While.test`, iterative AST walk handles deeply nested expressions without RecursionError,
    # and wide guard_lines uses bisect cleanly.
    loop_edge_code = (
        "import re\n"
        "def check_loops(items: list[str], s: str) -> None:\n"
        "    for item in items:\n"
        "        _ = item\n"
        "    else:\n"
        "        re.compile(r'[a-z]++')\n"
        "    while re.compile(r'[0-9]++').search(s):\n"
        "        break\n"
        "    else:\n"
        "        re.compile(r'[0-9]++')\n"
    )
    (repo / "src" / "loop_edges.py").write_text(loop_edge_code, encoding="utf-8")
    # Build a deeply nested binary expression (depth 180 chained additions -> deep AST) + wide guards.
    deep_expr = "x = " + " + ".join(["1"] * 400) + "\n"
    wide_guard_lines = ["max_bytes = 1024\n" for _ in range(200)] + [
        "from pathlib import Path\n",
        "def read_near_guard(p: Path) -> str:\n",
        "    return p.read_text(encoding='utf-8')\n",
    ]
    deep_code = deep_expr + "".join(wide_guard_lines)
    (repo / "src" / "deep_ast.py").write_text(deep_code, encoding="utf-8")
    edge_diff_parts: list[str] = []
    for rel, body in (("src/loop_edges.py", loop_edge_code), ("src/deep_ast.py", deep_code)):
        lns = body.rstrip("\n").split("\n")
        edge_diff_parts.append(
            f"diff --git a/{rel} b/{rel}\n"
            f"--- /dev/null\n"
            f"+++ b/{rel}\n"
            f"@@ -0,0 +1,{len(lns)} @@\n"
            + "".join(f"+{ln}\n" for ln in lns)
        )
    edge_hits = scan_diff_performance(
        repo,
        "".join(edge_diff_parts),
        changed_files=["src/loop_edges.py", "src/deep_ast.py"],
    )
    # Only line 7 (`while re.compile(...)`) should warn; neither `else:` block nor guarded read warns.
    assert [(f.path, f.line, f.rule_id) for f in edge_hits] == [
        ("src/loop_edges.py", 7, "perf_hot_loop_call")
    ]


def test_prescreens_integrated_into_check_bar_sweep_prep_and_delivery(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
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
    expected_bs_rule = (
        "pep701_fstring_backslash" if sys.version_info >= (3, 12) else "python_syntax_compat"
    )
    assert any(f["rule_id"] == expected_bs_rule for f in sp_payload["prescreen_findings"])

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

    # 5. R1-1: Unconditional secret redaction on removed `-` lines in Round 2 `--prev-sha` fix diffs,
    # in `sweep-prep --json` (`test_result.output_excerpt` & `interaction_refs[].matches`),
    # and in cross-category non-secret finding snippets (`perf_prescreen` line containing a secret).
    removed_secret = "ghp_" + ("RemovedTok99" * 3)
    (repo / "src" / "app.py").write_text(
        f'def old_helper() -> str:\n    return "{removed_secret}"\n',
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "commit secret before round 2 removal")
    prev_secret_sha = _git(repo, "rev-parse", "HEAD")

    ref_secret = "sk_live_" + ("RefSecret9876543210A" * 2)
    (repo / "src" / "refs_holder.py").write_text(
        f'def greet_caller() -> str: return "{ref_secret}"\n',
        encoding="utf-8",
    )
    (repo / "src" / "app.py").write_text(
        "def greet_caller() -> str:\n    return 'clean'\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "remove secret in round 2")

    # Even when secret_scan is PASS on a diff with ONLY removed `-` secret lines, render_handoff_bundle redacts!
    r2_bundle = render_handoff_bundle(
        mode="project",
        branch="feat/prescreens",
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
        diff_stat=" src/app.py | 2 +-",
        diff_text="diff --git a/src/app.py b/src/app.py\n--- a/src/app.py\n+++ b/src/app.py\n@@ -1,2 +1,2 @@\n def greet() -> str:\n-    return 'ok'\n+    return 'clean'\n",
        zero_change_exit=False,
        prev_sha=prev_secret_sha,
        incremental_diff_stat=" src/app.py | 2 +-",
        incremental_diff_text=(
            "diff --git a/src/app.py b/src/app.py\n"
            "--- a/src/app.py\n"
            "+++ b/src/app.py\n"
            "@@ -1,2 +1,2 @@\n"
            " def old_helper() -> str:\n"
            f'-    return "{removed_secret}"\n'
            "+    return 'clean'\n"
        ),
        prescreen_findings=(),
    )
    assert removed_secret not in r2_bundle
    assert "ghp_***REDACTED***" in r2_bundle

    # `sweep-prep --json` must redact secrets in `test_result.output_excerpt` and `interaction_refs[].matches`.
    test_out_secret = "pypi-" + ("TestOut9988" * 4)
    sp_json_cmd = f'"{sys.executable}" -c "print(\'pypi-\' + \'TestOut9988\' * 4)"'
    rc_sp_red = main(
        [
            "sweep-prep",
            str(repo),
            "--home",
            str(home),
            "--prev-sha",
            prev_secret_sha,
            "--grep",
            "greet_caller",
            "--run-tests",
            "--test-cmd",
            sp_json_cmd,
            "--no-prescreens",
            "--json",
        ]
    )
    assert rc_sp_red == 0
    sp_red_out = capsys.readouterr().out
    assert test_out_secret not in sp_red_out
    assert ref_secret not in sp_red_out
    assert removed_secret not in sp_red_out
    sp_red_payload = json.loads(sp_red_out)
    assert "pypi-***REDACTED***" in sp_red_payload["test_result"]["output_excerpt"]
    all_ref_matches = "\n".join(
        m for r in sp_red_payload["interaction_refs"] for m in r["matches"]
    )
    assert ref_secret not in all_ref_matches
    assert "sk_live_***REDACTED***" in all_ref_matches

    # Clean refs_holder.py so repo returns to secret-free state.
    (repo / "src" / "refs_holder.py").unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "remove refs_holder")

    # Cross-category non-secret finding snippet (`perf_prescreen` line also containing a secret) redacts secret!
    combo_secret = "ghp_" + ("ComboPerf99A" * 3)
    combo_src = (
        "from pathlib import Path\n"
        "def read_secret_cfg(p: Path) -> str:\n"
        f'    return p.read_text(encoding="utf-8")  # {combo_secret}\n'
    )
    combo_diff = (
        "diff --git a/src/combo.py b/src/combo.py\n"
        "--- /dev/null\n"
        "+++ b/src/combo.py\n"
        "@@ -0,0 +1,3 @@\n"
        + "".join(f"+{ln}\n" for ln in combo_src.rstrip("\n").split("\n"))
    )
    combo_perf_hits = scan_diff_performance(repo, combo_diff, changed_files=["src/combo.py"])
    assert len(combo_perf_hits) == 1
    assert combo_perf_hits[0].rule_id == "perf_unbounded_file_read"
    assert combo_secret not in combo_perf_hits[0].snippet
    assert "ghp_***REDACTED***" in combo_perf_hits[0].snippet

    # 6. R1-3: Untracked >100 exempt files + filename with `\t` (`docs/findings.md\tleak.py` on POSIX)
    # still catch untracked secrets in `check-bar`.
    nits_dir = repo / "docs" / "nits"
    nits_dir.mkdir(parents=True, exist_ok=True)
    for idx in range(105):
        (nits_dir / f"a_nit_{idx:03d}.md").write_text("harmless nit\n", encoding="utf-8")
    tab_secret = "pypi-" + ("TabBypass77" * 4)
    if os.name != "nt":
        tab_path = repo / "docs" / "findings.md\tleak.py"
        tab_path.write_text(f'TAB_TOK = "{tab_secret}"\n', encoding="utf-8")
        nl_secret = "pypi-" + ("NewlineInj88" * 4)
        nl_root = repo / "src" / "a\n+++ "
        nl_dir = nl_root / "dev"
        nl_dir.mkdir(parents=True, exist_ok=True)
        nl_path = nl_dir / "null\nleak.py"
        nl_path.write_text(f'NL_TOK = "{nl_secret}"\n', encoding="utf-8")
        try:
            bar_tab = run_check_bar(repo, home_dir=home)
            assert bar_tab.ok is False
            assert {c.name: c.status for c in bar_tab.checks}["secret_scan"] == "FAIL"
            sec_hits = [f for f in bar_tab.prescreen_findings if f.category == "secret"]
            assert len(sec_hits) >= 2
            assert all(
                tab_secret not in f.snippet and nl_secret not in f.snippet
                for f in bar_tab.prescreen_findings
            )
        finally:
            tab_path.unlink(missing_ok=True)
            shutil.rmtree(nl_root, ignore_errors=True)
    else:
        late_path = repo / "src" / "z_late_leak.py"
        late_path.write_text(f'LATE_TOK = "{tab_secret}"\n', encoding="utf-8")
        try:
            bar_late = run_check_bar(repo, home_dir=home)
            assert bar_late.ok is False
            assert {c.name: c.status for c in bar_late.checks}["secret_scan"] == "FAIL"
        finally:
            late_path.unlink(missing_ok=True)
    shutil.rmtree(nits_dir)

    # 7. R1-4: Fail-closed git diff errors in `check_bar` and `delivery` raise CheckBarError / DeliveryError.
    orig_cb_run_git = check_bar_mod._run_git

    def _fail_ns_cb(cwd: Path, *git_args: str, **kwargs: object) -> subprocess.CompletedProcess[bytes] | None:
        if (
            "diff" in git_args
            and "--name-status" in git_args
            and not any(".." in arg for arg in git_args)
        ):
            return subprocess.CompletedProcess(["git"], 128, stdout=b"", stderr=b"fatal: bad diff")
        return orig_cb_run_git(cwd, *git_args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(check_bar_mod, "_run_git", _fail_ns_cb)
    with pytest.raises(CheckBarError, match="unable to list git diff paths"):
        run_check_bar(repo, home_dir=home)

    def _fail_patch_cb(cwd: Path, *git_args: str, **kwargs: object) -> subprocess.CompletedProcess[bytes] | None:
        if "diff" in git_args and "--src-prefix=a/" in git_args:
            return subprocess.CompletedProcess(["git"], 128, stdout=b"", stderr=b"fatal: bad patch")
        return orig_cb_run_git(cwd, *git_args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(check_bar_mod, "_run_git", _fail_patch_cb)
    with pytest.raises(CheckBarError, match="unable to generate git diff"):
        run_check_bar(repo, home_dir=home)
    monkeypatch.setattr(check_bar_mod, "_run_git", orig_cb_run_git)

    orig_deliv_run_git = delivery_mod._run_git

    def _fail_ns_deliv(cwd: Path, *git_args: str, **kwargs: object) -> subprocess.CompletedProcess[bytes] | None:
        if "diff" in git_args and "--name-status" in git_args:
            return subprocess.CompletedProcess(["git"], 128, stdout=b"", stderr=b"fatal: bad diff")
        return orig_deliv_run_git(cwd, *git_args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(delivery_mod, "_run_git", _fail_ns_deliv)
    with pytest.raises(DeliveryError, match="unable to list git diff paths"):
        check_delivery(
            repo,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
            gh_runner=_fake_green_gh,
        )

    def _fail_patch_deliv(cwd: Path, *git_args: str, **kwargs: object) -> subprocess.CompletedProcess[bytes] | None:
        if "diff" in git_args and "--src-prefix=a/" in git_args:
            return subprocess.CompletedProcess(["git"], 128, stdout=b"", stderr=b"fatal: bad patch")
        return orig_deliv_run_git(cwd, *git_args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(delivery_mod, "_run_git", _fail_patch_deliv)
    with pytest.raises(DeliveryError, match="unable to generate git diff"):
        check_delivery(
            repo,
            home_dir=home,
            disk_usage_fn=_AMPLE_DISK,
            gh_runner=_fake_green_gh,
        )
    monkeypatch.setattr(delivery_mod, "_run_git", orig_deliv_run_git)


def test_perf_prescreen_toggle_skips_perf_but_keeps_secret_scan_across_gates(
    tmp_path: Path,
) -> None:
    home, repo = _init_git_project(tmp_path)
    init_repo(
        repo,
        harnesses=["claude"],
        require_tests_doc_parity=False,
        security_audit=False,
        performance_audit=False,
        min_free_disk_gb=0.0,
        force=True,
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "disable security and performance audit toggles")
    _git(repo, "checkout", "-b", "feat/prescreen-toggle")

    fake_secret = "ghp_" + ("ToggleSecret88Z" * 3)
    bad_file = repo / "src" / "loader.py"
    bad_file.write_text(
        "from pathlib import Path\n\n"
        f'TOKEN = "{fake_secret}"\n'
        "def load_all(p: Path) -> str:\n"
        '    return p.read_text(encoding="utf-8")\n',
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "add unbounded read and secret token")

    # 1. Direct run_static_prescreens(..., include_perf_prescreen=False) skips perf_prescreen
    #    while keeping secret_scan active
    diff_text = _git(repo, "diff", "main..HEAD")
    ps_rep = run_static_prescreens(
        repo,
        diff_text=diff_text,
        changed_paths=["src/loader.py"],
        include_perf_prescreen=False,
    )
    ps_checks = {c.name: c for c in ps_rep.checks}
    assert ps_rep.perf_findings == []
    assert ps_checks["perf_prescreen"].status == "PASS"
    assert ps_checks["perf_prescreen"].detail == "skipped (bar.performance_audit = false)"
    assert ps_checks["secret_scan"].status == "FAIL"
    assert len(ps_rep.secret_findings) == 1
    assert fake_secret not in ps_rep.secret_findings[0].snippet

    # 2. check-bar and check-delivery skip perf_prescreen when bar.performance_audit = false,
    #    yet STILL enforce secret_scan even when bar.security_audit = false
    def _green_gh(_cmd: object, _cwd: Path) -> subprocess.CompletedProcess[str]:
        payload = {
            "number": 42,
            "state": "OPEN",
            "isDraft": False,
            "baseRefName": "main",
            "mergeStateStatus": "CLEAN",
            "statusCheckRollup": [
                {"name": "ci", "status": "COMPLETED", "conclusion": "SUCCESS"},
            ],
        }
        return subprocess.CompletedProcess(["gh"], 0, stdout=json.dumps(payload), stderr="")

    bar_rep = run_check_bar(repo, home_dir=home)
    bar_checks = {c.name: c for c in bar_rep.checks}
    assert bar_rep.ok is False
    assert bar_checks["perf_prescreen"].status == "PASS"
    assert bar_checks["perf_prescreen"].detail == "skipped (bar.performance_audit = false)"
    assert bar_checks["secret_scan"].status == "FAIL"

    deliv_rep = check_delivery(
        repo,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=_green_gh,
    )
    deliv_checks = {c.name: c for c in deliv_rep.checks}
    assert deliv_rep.ok is False
    assert deliv_checks["perf_prescreen"].status == "PASS"
    assert deliv_checks["perf_prescreen"].detail == "skipped (bar.performance_audit = false)"
    assert deliv_checks["secret_scan"].status == "FAIL"

    # 3. After removing the secret token (keeping unbounded read), both gates pass with perf_prescreen skipped
    bad_file.write_text(
        "from pathlib import Path\n\n"
        "def load_all(p: Path) -> str:\n"
        '    return p.read_text(encoding="utf-8")\n',
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "remove secret token")

    bar_clean = run_check_bar(repo, home_dir=home)
    bar_clean_checks = {c.name: c for c in bar_clean.checks}
    assert bar_clean.ok is True
    assert bar_clean_checks["perf_prescreen"].status == "PASS"
    assert bar_clean_checks["perf_prescreen"].detail == "skipped (bar.performance_audit = false)"
    assert bar_clean_checks["secret_scan"].status == "PASS"

    deliv_clean = check_delivery(
        repo,
        home_dir=home,
        disk_usage_fn=_AMPLE_DISK,
        gh_runner=_green_gh,
    )
    deliv_clean_checks = {c.name: c for c in deliv_clean.checks}
    assert deliv_clean.ok is True
    assert deliv_clean_checks["perf_prescreen"].status == "PASS"
    assert deliv_clean_checks["perf_prescreen"].detail == "skipped (bar.performance_audit = false)"
    assert deliv_clean_checks["secret_scan"].status == "PASS"
