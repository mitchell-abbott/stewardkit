"""Pure-stdlib deterministic static pre-screens (secrets, Python compat, advisory perf).

Provides three fast, deterministic static pre-screens integrated into `check-bar`,
`sweep-prep`, and `check-delivery`:
1. `secret_scan` (FAIL gate): diff-scoped high-confidence secret/credential detection
   with mandatory redaction (never echoes raw secret tokens).
2. `python_compat` (FAIL gate): parses `[project].requires-python` from `pyproject.toml`
   and checks modified `.py` files with `ast.parse(..., feature_version=...)` plus
   PEP 701 f-string compatibility checks when targeting Python <3.12.
3. `perf_prescreen` (advisory WARN): linear-time nested-quantifier regex scanner,
   unbounded whole-file read check, Python AST hot-loop expensive-call and
   `perf_async_blocking_io` checks, plus extension/path-scoped cross-stack
   antipattern checks from `_perf_specs`.
"""

from __future__ import annotations

import ast
import bisect
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
import io
from pathlib import Path, PurePosixPath
import re
import sys
import tokenize
import tomllib

from stewardkit._git_utils import (
    _is_path_exempt,
    _normalize_exempt_patterns,
    _to_repo_rel,
)
from stewardkit._perf_specs import prescreen_rules_for_path
from stewardkit.config import (
    ConfigError,
    _is_symlink_or_junction,
    assert_contained_path,
    resolve_path_strict_cycles,
)
from stewardkit.doctor import CheckResult
from stewardkit.test_parsers import read_regular_utf8_bounded

_MAX_FINDINGS_PER_CATEGORY = 50
_MAX_SNIPPET_CHARS = 120
_MAX_PERF_GUARD_WINDOW = 30

# Strictly linear-time regexes (possessive quantifiers / fixed bounds; zero backtracking).
_HUNK_RANGE_RE = re.compile(
    r"^@@\s++-\d{1,12}(?:,\d{1,12})?\s++\+(\d{1,12})(?:,\d{1,12})?\s++@@"
)
_PY_SPEC_CLAUSE_RE = re.compile(
    r"^\s*+(>=|~=|==|>)\s*+(\d{1,2})\.(\d{1,2})"
    r"(?:\.(\d{1,3}|\*))?+(?:\.?[A-Za-z][A-Za-z0-9._-]{0,15}+)?+\s*+$"
)

_PRIVATE_KEY_HEADER_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"
)
_PRIVATE_KEY_FOOTER_RE = re.compile(
    r"-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"
)
_GITHUB_CLASSIC_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])((?:ghp|gho|ghu|ghs|ghr)_)([A-Za-z0-9]{36,}+)(?![A-Za-z0-9])"
)
_GITHUB_PAT_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(github_pat_)([A-Za-z0-9_]{22,}+)(?![A-Za-z0-9_])"
)
_PYPI_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(pypi-)([A-Za-z0-9_-]{32,}+)(?![A-Za-z0-9_-])"
)
_AWS_ACCESS_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(AKIA|ASIA)([0-9A-Z]{16})(?![A-Za-z0-9])"
)
_SLACK_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(xox[baprs]-)([0-9A-Za-z-]{10,}+)(?![A-Za-z0-9-])"
)
_STRIPE_LIVE_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])([sr]k_live_)([0-9A-Za-z]{20,}+)(?![A-Za-z0-9])"
)
_AI_PROVIDER_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(sk-(?:ant-api\d{2}|proj)-)([A-Za-z0-9_-]{20,}+)(?![A-Za-z0-9_-])"
)
_URL_EMBEDDED_CREDS_RE = re.compile(
    r"((?:https?|postgres(?:ql)?|mysql|redis(?:s)?|mongodb(?:\+srv)?|amqps?)://)"
    r"([A-Za-z0-9._%+-]{1,64}+):([^/\s@\"'`<>]{8,512}+)@([A-Za-z0-9.-]{1,128}+)"
)
_TEMPLATE_VAR_BODY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}+$")

_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "PLACEHOLDER",
    "REDACTED",
    "EXAMPLE",
    "YOUR_",
    "DUMMY",
    "FAKE",
    "XXXX",
)

_URL_PLACEHOLDER_HOSTS: frozenset[str] = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "localhost",
        "127.0.0.1",
    }
)
_URL_PLACEHOLDER_HOST_SUFFIXES: tuple[str, ...] = (
    ".example.com",
    ".example.org",
    ".example.net",
    ".localhost",
)
_URL_PLACEHOLDER_PAIRS: frozenset[str] = frozenset(
    {
        "user:pass",
        "user:password",
        "username:pass",
        "username:password",
    }
)
_URL_PLACEHOLDER_PASSWORDS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "changeme",
        "your_password",
        "your-password",
        "yourpassword",
        "secret",
        "secret_here",
        "secrethere",
        "example",
        "redacted",
        "placeholder",
        "dummy",
        "fake",
    }
)

_TOKEN_SECRET_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "github_token",
        "Potential GitHub token detected in added line",
        _GITHUB_CLASSIC_TOKEN_RE,
    ),
    (
        "github_token",
        "Potential GitHub fine-grained PAT detected in added line",
        _GITHUB_PAT_TOKEN_RE,
    ),
    (
        "pypi_token",
        "Potential PyPI API token detected in added line",
        _PYPI_TOKEN_RE,
    ),
    (
        "aws_access_key",
        "Potential AWS access key ID detected in added line",
        _AWS_ACCESS_KEY_RE,
    ),
    (
        "slack_token",
        "Potential Slack token detected in added line",
        _SLACK_TOKEN_RE,
    ),
    (
        "stripe_live_key",
        "Potential Stripe live API key detected in added line",
        _STRIPE_LIVE_KEY_RE,
    ),
    (
        "ai_provider_key",
        "Potential AI provider API key detected in added line",
        _AI_PROVIDER_KEY_RE,
    ),
)

_UNBOUNDED_READ_RE = re.compile(
    r"(?:\.read_text\s*+\(|\.read_bytes\s*+\(|\bfs\.readFileSync\s*+\("
    r"|\bos\.ReadFile\s*+\(|\bioutil\.ReadFile\s*+\()"
)
_BOUNDED_READ_GUARD_MARKERS: tuple[str, ...] = (
    "max_bytes",
    "st_size",
    "read_regular_utf8_bounded",
    "MAX_",
    "limit",
    "max_size",
    "DEFAULT_MAX_SCAN_BYTES",
)

_REGEX_CALL_START_RE = re.compile(
    r"(?:\bre\.(?:compile|search|match|fullmatch|sub|findall|finditer)"
    r"|\bRegex::new"
    r"|\bregexp\.MustCompile)\s*+\(\s*+"
)
_PY_REGEX_FUNCS: frozenset[str] = frozenset(
    {"compile", "search", "match", "fullmatch", "sub", "findall", "finditer"}
)
_HOT_LOOP_CALLS: frozenset[tuple[str, str]] = frozenset(
    {
        ("re", "compile"),
        ("subprocess", "run"),
        ("subprocess", "Popen"),
        ("subprocess", "check_output"),
        ("os", "system"),
    }
)
_ASYNC_BLOCKING_CALLS: frozenset[tuple[str, ...]] = frozenset(
    {
        ("time", "sleep"),
        ("requests", "get"),
        ("requests", "post"),
        ("requests", "put"),
        ("requests", "delete"),
        ("requests", "patch"),
        ("requests", "head"),
        ("requests", "options"),
        ("requests", "request"),
        ("urllib", "request", "urlopen"),
        ("subprocess", "run"),
        ("subprocess", "Popen"),
        ("subprocess", "check_output"),
        ("subprocess", "call"),
    }
)

_PERF_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {"tests", "test", "__tests__", "docs", "doc"}
)
_PERF_EXCLUDED_EXTS: tuple[str, ...] = (".md", ".markdown", ".rst", ".txt")


@dataclass(frozen=True)
class PrescreenFinding:
    """Single deterministic finding emitted by static pre-screens."""

    category: str  # "secret" | "python_compat" | "performance"
    rule_id: str
    severity: str  # "FAIL" | "WARN"
    path: str
    line: int | None
    summary: str
    snippet: str


@dataclass
class PrescreenReport:
    """Structured aggregate result from `run_static_prescreens`."""

    findings: list[PrescreenFinding]
    secret_findings: list[PrescreenFinding]
    compat_findings: list[PrescreenFinding]
    perf_findings: list[PrescreenFinding]
    checks: list[CheckResult]
    python_min_version: tuple[int, int] | None = None


def iter_diff_added_lines(
    diff_text: str,
    *,
    repo_subpath: str = "",
) -> Iterator[tuple[str, int, str]]:
    """Yield `(rel_path, target_line_no, added_line_text)` from unified git diff text.

    Splits strictly on LF (`"\\n"`, stripping at most one trailing `"\\r"`), tracks
    explicit `in_hunk` state so in-hunk lines starting with `+++ ` or containing
    `\\r`/`\\x0c` cannot spoof file headers or blind scanning.
    """
    if not diff_text:
        return

    in_hunk = False
    current_path = ""
    target_line = 0

    for raw_line in diff_text.split("\n"):
        if raw_line.endswith("\r"):
            raw_line = raw_line[:-1]

        if raw_line.startswith("diff --git "):
            in_hunk = False
            current_path = ""
            target_line = 0
            continue

        if not in_hunk and raw_line.startswith("+++ "):
            target = raw_line[4:]
            if "\t" in target:
                target = target.split("\t", 1)[0]
            if target == "/dev/null":
                current_path = ""
            else:
                if target.startswith('"') and target.endswith('"') and len(target) >= 2:
                    target = target[1:-1]
                git_path = target[2:] if target.startswith("b/") else target
                rel, inside = _to_repo_rel(git_path, repo_subpath)
                current_path = rel if inside and rel and rel != "." else ""
            continue

        if raw_line.startswith("@@ "):
            hm = _HUNK_RANGE_RE.match(raw_line)
            if hm is not None:
                in_hunk = True
                target_line = int(hm.group(1))
            continue

        if not in_hunk:
            continue

        if raw_line.startswith("+"):
            if current_path:
                yield (current_path, target_line, raw_line[1:])
            target_line += 1
        elif raw_line.startswith(" "):
            target_line += 1
        # Deleted lines ("-") and "\ No newline at end of file" do not advance target_line.


def _is_placeholder_token_body(body: str) -> bool:
    upper = body.upper()
    stripped_upper = upper.replace("-", "").replace("_", "")
    if not stripped_upper or len(set(stripped_upper)) <= 1:
        return True
    if any(upper.startswith(marker) for marker in _PLACEHOLDER_MARKERS):
        return True
    reduced = upper
    for marker in _PLACEHOLDER_MARKERS:
        reduced = reduced.replace(marker, "")
    reduced = reduced.replace("-", "").replace("_", "")
    if reduced != stripped_upper:
        return len(reduced) < 12 or len(set(reduced)) < 4
    return False


def _is_whole_template_expr(val: str) -> bool:
    if len(val) < 3:
        return False
    inner: str | None = None
    if val.startswith("${") and val.endswith("}"):
        inner = val[2:-1]
    elif val.startswith("{{") and val.endswith("}}") and len(val) >= 5:
        inner = val[2:-2].strip()
    elif val.startswith("{") and val.endswith("}"):
        inner = val[1:-1]
    elif val.startswith("<") and val.endswith(">"):
        inner = val[1:-1]
    elif val.startswith("%") and val.endswith("%"):
        inner = val[1:-1]
    if inner is None:
        return False
    return _TEMPLATE_VAR_BODY_RE.fullmatch(inner) is not None


def _is_placeholder_url_creds(user: str, password: str, host: str) -> bool:
    if _is_whole_template_expr(password) or _is_whole_template_expr(host):
        return True
    pair = f"{user.lower()}:{password.lower()}"
    if pair in _URL_PLACEHOLDER_PAIRS:
        return True
    pw_lower = password.lower()
    pw_compact = pw_lower.replace("-", "").replace("_", "")
    if not pw_compact or len(set(pw_compact)) <= 1:
        return True
    if pw_lower in _URL_PLACEHOLDER_PASSWORDS or pw_compact in _URL_PLACEHOLDER_PASSWORDS:
        return True
    host_clean = host.rstrip(".").lower()
    if host_clean in _URL_PLACEHOLDER_HOSTS:
        return True
    if any(host_clean.endswith(sfx) for sfx in _URL_PLACEHOLDER_HOST_SUFFIXES):
        return True
    return False


def scan_diff_secrets(
    diff_text: str,
    *,
    repo_subpath: str = "",
    exempt_patterns: Sequence[str] = (),
) -> list[PrescreenFinding]:
    """Scan added unified-diff lines for high-confidence secrets with strict redaction.

    Zero-trust: never honors inline allow/ignore comments and never echoes raw
    secret token values in findings or snippets.
    """
    if not diff_text:
        return []

    norm_exempt = _normalize_exempt_patterns(exempt_patterns)
    findings: list[PrescreenFinding] = []

    for rel_path, line_no, added in iter_diff_added_lines(
        diff_text, repo_subpath=repo_subpath
    ):
        if norm_exempt and _is_path_exempt(rel_path, norm_exempt):
            continue

        # 1. Private key headers ALWAYS flag (never placeholder-exempt).
        pk_match = _PRIVATE_KEY_HEADER_RE.search(added)
        if pk_match is not None:
            findings.append(
                PrescreenFinding(
                    category="secret",
                    rule_id="private_key_header",
                    severity="FAIL",
                    path=rel_path,
                    line=line_no,
                    summary="Private key PEM header detected in added line",
                    snippet=f"{pk_match.group(0)} (redacted)",
                )
            )
            if len(findings) >= _MAX_FINDINGS_PER_CATEGORY:
                return findings

        # 2. High-confidence provider token patterns.
        for rule_id, summary, pattern in _TOKEN_SECRET_RULES:
            for m in pattern.finditer(added):
                prefix = m.group(1)
                body = m.group(2)
                full_token = prefix + body
                if rule_id == "aws_access_key" and full_token == "AKIAIOSFODNN7EXAMPLE":
                    continue
                if _is_placeholder_token_body(body):
                    continue
                findings.append(
                    PrescreenFinding(
                        category="secret",
                        rule_id=rule_id,
                        severity="FAIL",
                        path=rel_path,
                        line=line_no,
                        summary=summary,
                        snippet=f"{prefix}***REDACTED***",
                    )
                )
                if len(findings) >= _MAX_FINDINGS_PER_CATEGORY:
                    return findings

        # 3. URL embedded credentials (https://user:password@host).
        for m in _URL_EMBEDDED_CREDS_RE.finditer(added):
            scheme, user, password, host = m.group(1), m.group(2), m.group(3), m.group(4)
            if _is_placeholder_url_creds(user, password, host):
                continue
            findings.append(
                PrescreenFinding(
                    category="secret",
                    rule_id="url_embedded_credentials",
                    severity="FAIL",
                    path=rel_path,
                    line=line_no,
                    summary="Potential credentials embedded in URL detected in added line",
                    snippet=f"{scheme}***REDACTED***@{host}",
                )
            )
            if len(findings) >= _MAX_FINDINGS_PER_CATEGORY:
                return findings

    return findings


def _redact_pem_line(raw_line: str, in_pem_body: bool) -> tuple[str, bool]:
    """Redact PEM private key material on a single line while tracking multiline PEM state."""
    # Reset unterminated PEM blocks ONLY on genuine diff/hunk boundaries (never on `+++ ` / `--- `).
    if in_pem_body and (
        raw_line.startswith("diff --git ")
        or _HUNK_RANGE_RE.match(raw_line) is not None
    ):
        in_pem_body = False

    out: list[str] = []
    pos = 0
    n = len(raw_line)

    if in_pem_body:
        fm = _PRIVATE_KEY_FOOTER_RE.search(raw_line, pos)
        if fm is None:
            prefix = raw_line[0] if raw_line[:1] in {"+", "-", " "} else ""
            return f"{prefix}***REDACTED PEM KEY MATERIAL***", True
        prefix = raw_line[0] if raw_line[:1] in {"+", "-", " "} else ""
        pre_footer = raw_line[len(prefix) : fm.start()]
        if pre_footer:
            out.append(f"{prefix}***REDACTED PEM KEY MATERIAL*** {fm.group(0)}")
        else:
            out.append(f"{prefix}{fm.group(0)}")
        in_pem_body = False
        pos = fm.end()

    while pos < n:
        hm = _PRIVATE_KEY_HEADER_RE.search(raw_line, pos)
        if hm is None:
            out.append(raw_line[pos:])
            break
        out.append(raw_line[pos : hm.start()])
        fm = _PRIVATE_KEY_FOOTER_RE.search(raw_line, hm.end())
        if fm is not None:
            out.append(f"{hm.group(0)} ***REDACTED PEM KEY MATERIAL*** {fm.group(0)}")
            pos = fm.end()
        else:
            out.append(f"{hm.group(0)} (redacted)")
            in_pem_body = True
            break

    return "".join(out), in_pem_body


def redact_secrets_in_text(text: str) -> str:
    """Redact all detected non-placeholder secret tokens and PEM key bodies from `text`."""
    if not text:
        return text

    # 1. Redact PEM private key blocks line-by-line (handles single-line, multiline, and PGP blocks).
    if "PRIVATE KEY" in text and "-----" in text:
        out_lines: list[str] = []
        in_pem_body = False
        for raw_line in text.split("\n"):
            redacted_line, in_pem_body = _redact_pem_line(raw_line, in_pem_body)
            out_lines.append(redacted_line)
        text = "\n".join(out_lines)

    # 2. Redact provider tokens.
    for rule_id, _summary, pattern in _TOKEN_SECRET_RULES:

        def _replace_tok(
            m: re.Match[str],
            rid: str = rule_id,
        ) -> str:
            prefix = m.group(1)
            body = m.group(2)
            if rid == "aws_access_key" and (prefix + body) == "AKIAIOSFODNN7EXAMPLE":
                return m.group(0)
            if _is_placeholder_token_body(body):
                return m.group(0)
            return f"{prefix}***REDACTED***"

        text = pattern.sub(_replace_tok, text)

    # 3. Redact URL embedded credentials.
    def _replace_url(m: re.Match[str]) -> str:
        scheme, user, password, host = m.group(1), m.group(2), m.group(3), m.group(4)
        if _is_placeholder_url_creds(user, password, host):
            return m.group(0)
        return f"{scheme}***REDACTED***@{host}"

    text = _URL_EMBEDDED_CREDS_RE.sub(_replace_url, text)
    return text


def _parse_requires_python_spec(spec: str) -> tuple[int, int] | None:
    """Extract the minimum `(major, minor)` Python 3.x version from PEP 440 `requires-python`."""
    if not isinstance(spec, str) or not spec.strip():
        return None
    candidates: list[tuple[int, int]] = []
    for clause in spec.split(","):
        m = _PY_SPEC_CLAUSE_RE.match(clause)
        if m is None:
            continue
        op = m.group(1)
        major = int(m.group(2))
        minor = int(m.group(3))
        patch = m.group(4)
        if major != 3:
            continue
        if op == ">":
            if patch is None or patch == "*":
                candidates.append((major, minor + 1))
            else:
                candidates.append((major, minor))
        else:
            candidates.append((major, minor))
    if not candidates:
        return None
    best = max(candidates)
    if best[0] != 3 or best[1] < 4:
        return None
    return best


def parse_min_python_version(repo_root: Path) -> tuple[int, int] | None:
    """Safely read `[project].requires-python` from `repo_root/pyproject.toml`."""
    try:
        root = resolve_path_strict_cycles(Path(repo_root).expanduser())
    except (OSError, RuntimeError):
        return None

    pyproject = root / "pyproject.toml"
    try:
        contained = assert_contained_path(pyproject, root, allow_symlinks=False)
        if _is_symlink_or_junction(contained):
            return None
        if not contained.is_file():
            return None
        raw_text = read_regular_utf8_bounded(contained, nofollow=True)
    except (ConfigError, OSError, UnicodeDecodeError):
        return None

    try:
        data = tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError:
        return None

    project = data.get("project")
    if not isinstance(project, dict):
        return None
    req_py = project.get("requires-python")
    if not isinstance(req_py, str):
        return None
    return _parse_requires_python_spec(req_py)


def _slice_source_utf8(
    line_bytes: list[bytes],
    start_line: int,
    start_col: int,
    end_line: int,
    end_col: int,
) -> str:
    """Slice source text using AST 1-based line numbers and UTF-8 byte column offsets."""
    if start_line < 1 or end_line < start_line or end_line > len(line_bytes):
        return ""
    if start_line == end_line:
        chunk = line_bytes[start_line - 1][start_col:end_col]
        return chunk.decode("utf-8", errors="replace")
    parts: list[bytes] = [line_bytes[start_line - 1][start_col:]]
    for ln in range(start_line, end_line - 1):
        parts.append(line_bytes[ln])
    parts.append(line_bytes[end_line - 1][:end_col])
    return b"\n".join(parts).decode("utf-8", errors="replace")


def _compact_snippet(text: str) -> str:
    redacted = redact_secrets_in_text(text)
    collapsed = " ".join(redacted.split())
    if len(collapsed) <= _MAX_SNIPPET_CHARS:
        return collapsed
    return collapsed[: _MAX_SNIPPET_CHARS - 3].rstrip() + "..."


@dataclass
class _FStringFrame:
    quote: str
    brace_depth: int = 0


def _scan_pep701_violations(
    source: str,
    tree: ast.AST,
    rel_path: str,
    min_version: tuple[int, int],
) -> list[PrescreenFinding]:
    """Detect Python 3.12+ PEP 701 f-string backslashes and same-quote reuse on Python <3.12."""
    if sys.version_info < (3, 12):
        return []

    findings: list[PrescreenFinding] = []
    seen_keys: set[tuple[int, str]] = set()
    min_ver_str = f"{min_version[0]}.{min_version[1]}"
    raw_lines = source.split("\n")
    line_bytes = [ln.encode("utf-8") for ln in raw_lines]

    def _add(line_no: int, rule_id: str, summary: str, snippet: str) -> None:
        key = (line_no, rule_id)
        if key in seen_keys:
            return
        seen_keys.add(key)
        findings.append(
            PrescreenFinding(
                category="python_compat",
                rule_id=rule_id,
                severity="FAIL",
                path=rel_path,
                line=line_no,
                summary=summary,
                snippet=_compact_snippet(snippet),
            )
        )

    # 1. AST walk for PEP 701 backslashes inside f-string `{...}` FormattedValue expressions.
    for node in ast.walk(tree):
        if not isinstance(node, ast.FormattedValue):
            continue
        if (
            node.lineno is None
            or node.col_offset is None
            or node.end_lineno is None
            or node.end_col_offset is None
        ):
            continue
        end_line = node.end_lineno
        end_col = node.end_col_offset
        fmt_spec = node.format_spec
        if (
            fmt_spec is not None
            and fmt_spec.lineno is not None
            and fmt_spec.col_offset is not None
        ):
            end_line = fmt_spec.lineno
            end_col = fmt_spec.col_offset
        fv_slice = _slice_source_utf8(
            line_bytes,
            node.lineno,
            node.col_offset,
            end_line,
            end_col,
        )
        if "\\" in fv_slice:
            _add(
                node.lineno,
                "pep701_fstring_backslash",
                f"PEP 701 backslash inside f-string expression is incompatible with Python {min_ver_str}",
                fv_slice,
            )

    # 2. Tokenize pass (Python 3.12+ FSTRING_START/MIDDLE/END) for PEP 701 same-quote reuse.
    fstring_start_tok = getattr(tokenize, "FSTRING_START", None)
    fstring_middle_tok = getattr(tokenize, "FSTRING_MIDDLE", None)
    fstring_end_tok = getattr(tokenize, "FSTRING_END", None)
    if fstring_start_tok is not None and fstring_end_tok is not None:
        stack: list[_FStringFrame] = []
        try:
            tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
        except (tokenize.TokenError, IndentationError):
            tokens = []

        for tok in tokens:
            ttype = tok.type
            tstr = tok.string
            line_no = tok.start[0]

            if ttype == fstring_start_tok:
                delim = tstr.lstrip("rRfFbBuU")
                for frame in stack:
                    if frame.brace_depth >= 1 and frame.quote in delim:
                        line_src = (
                            raw_lines[line_no - 1]
                            if 1 <= line_no <= len(raw_lines)
                            else tstr
                        )
                        _add(
                            line_no,
                            "pep701_fstring_same_quote",
                            f"PEP 701 nested f-string reuses enclosing quote ({frame.quote}) "
                            f"and is incompatible with Python {min_ver_str}",
                            line_src,
                        )
                        break
                stack.append(_FStringFrame(quote=delim))
                continue

            if ttype == fstring_end_tok:
                if stack:
                    stack.pop()
                continue

            if not stack:
                continue

            top = stack[-1]
            if ttype == tokenize.OP:
                if tstr == "{":
                    top.brace_depth += 1
                elif tstr == "}" and top.brace_depth > 0:
                    top.brace_depth -= 1
                continue

            if fstring_middle_tok is not None and ttype == fstring_middle_tok:
                # Only outer frames (`stack[:-1]`): an unescaped innermost quote in a format
                # spec terminates the f-string (SyntaxError in 3.12+ too), whereas an escaped
                # `\"` in format_spec is valid in Python 3.11.
                for frame in stack[:-1]:
                    if frame.brace_depth >= 1 and frame.quote in tstr:
                        line_src = (
                            raw_lines[line_no - 1]
                            if 1 <= line_no <= len(raw_lines)
                            else tstr
                        )
                        _add(
                            line_no,
                            "pep701_fstring_same_quote",
                            f"PEP 701 nested f-string literal reuses enclosing quote ({frame.quote}) "
                            f"and is incompatible with Python {min_ver_str}",
                            line_src,
                        )
                        break
                continue

            if ttype == tokenize.STRING:
                for frame in stack:
                    if frame.brace_depth >= 1 and frame.quote in tstr:
                        line_src = (
                            raw_lines[line_no - 1]
                            if 1 <= line_no <= len(raw_lines)
                            else tstr
                        )
                        _add(
                            line_no,
                            "pep701_fstring_same_quote",
                            f"PEP 701 string inside f-string reuses enclosing quote ({frame.quote}) "
                            f"and is incompatible with Python {min_ver_str}",
                            line_src,
                        )
                        break

    return findings


def check_python_compat(
    repo_root: Path,
    changed_py_paths: Sequence[str],
    *,
    min_version: tuple[int, int] | None = None,
) -> tuple[tuple[int, int] | None, list[PrescreenFinding]]:
    """Verify changed Python files parse cleanly under `min_version` (from `pyproject.toml`)."""
    try:
        root = resolve_path_strict_cycles(Path(repo_root).expanduser())
    except (OSError, RuntimeError):
        return min_version, []

    effective_min = (
        min_version if min_version is not None else parse_min_python_version(root)
    )
    if effective_min is None:
        return None, []

    # Never invoke ast.parse on an older host Python than the project's target version.
    if effective_min > sys.version_info[:2]:
        return effective_min, []

    py_paths = [
        p for p in dict.fromkeys(changed_py_paths) if p and p.lower().endswith(".py")
    ]
    if not py_paths:
        return effective_min, []

    findings: list[PrescreenFinding] = []
    min_ver_str = f"{effective_min[0]}.{effective_min[1]}"

    for rel_path in py_paths:
        if len(findings) >= _MAX_FINDINGS_PER_CATEGORY:
            break
        candidate = root / Path(rel_path)
        try:
            contained = assert_contained_path(candidate, root, allow_symlinks=False)
            if _is_symlink_or_junction(contained):
                continue
            if not contained.is_file():
                continue
            source = read_regular_utf8_bounded(contained, nofollow=True)
        except (ConfigError, OSError, UnicodeDecodeError):
            continue

        try:
            tree = ast.parse(source, filename=rel_path, feature_version=effective_min)
        except (SyntaxError, ValueError) as exc:
            raw_line = getattr(exc, "lineno", None)
            err_line = raw_line if isinstance(raw_line, int) else 1
            raw_text = getattr(exc, "text", None)
            err_text = raw_text.strip() if isinstance(raw_text, str) else ""
            err_msg = getattr(exc, "msg", None) or str(exc) or "syntax error"
            findings.append(
                PrescreenFinding(
                    category="python_compat",
                    rule_id="python_syntax_compat",
                    severity="FAIL",
                    path=rel_path,
                    line=err_line,
                    summary=f"Incompatible with Python >={min_ver_str}: {err_msg}",
                    snippet=_compact_snippet(err_text or err_msg),
                )
            )
            continue

        if effective_min < (3, 12) and sys.version_info >= (3, 12):
            pep701_hits = _scan_pep701_violations(source, tree, rel_path, effective_min)
            for hit in pep701_hits:
                findings.append(hit)
                if len(findings) >= _MAX_FINDINGS_PER_CATEGORY:
                    break

    return effective_min, findings


def _is_perf_excluded_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("./")
    if not norm:
        return True
    posix = PurePosixPath(norm.lower())
    if any(part in _PERF_EXCLUDED_DIRS for part in posix.parts[:-1]):
        return True
    name = posix.name
    if any(name.endswith(ext) for ext in _PERF_EXCLUDED_EXTS):
        return True
    if name.startswith("test_"):
        return True
    stem = posix.stem
    if stem.endswith(("_test", ".test", ".spec")):
        return True
    return False


def _uint_str_gt(a: str, b: str) -> bool:
    """Compare two non-negative ASCII decimal strings (`a > b`) without calling `int()`."""
    na = a.lstrip("0") or "0"
    nb = b.lstrip("0") or "0"
    return len(na) > len(nb) or (len(na) == len(nb) and na > nb)


def _consume_regex_quantifier(pattern: str, pos: int) -> tuple[int, bool, bool]:
    """Consume a regex quantifier at `pos` in strictly linear time (zero `int()` overflow risk).

    Returns `(new_pos, is_variable_repeating, is_possessive)`.
    """
    n = len(pattern)
    if pos >= n:
        return pos, False, False

    ch = pattern[pos]
    if ch in ("*", "+"):
        nxt = pos + 1
        if nxt < n and pattern[nxt] == "+":
            return nxt + 1, True, True
        if nxt < n and pattern[nxt] == "?":
            return nxt + 1, True, False
        return nxt, True, False

    if ch == "?":
        nxt = pos + 1
        if nxt < n and pattern[nxt] in ("+", "?"):
            nxt += 1
        return nxt, False, True

    if ch == "{":
        j = pos + 1
        d1_start = j
        while j < n and "0" <= pattern[j] <= "9":
            j += 1
        if j >= n:
            return pos, False, False
        if j == d1_start:
            # Support upper-bound-only `{,n}` quantifiers (requires at least one digit after ',').
            if pattern[j] != ",":
                return pos, False, False
            low_str = "0"
            j += 1
            d2_start = j
            while j < n and "0" <= pattern[j] <= "9":
                j += 1
            if j == d2_start or j >= n or pattern[j] != "}":
                return pos, False, False
            high_str: str | None = pattern[d2_start:j]
        else:
            low_str = pattern[d1_start:j]
            if pattern[j] == "}":
                # Exact fixed repetition `{m}` — not variable-length.
                return j + 1, False, True
            if pattern[j] != ",":
                return pos, False, False
            j += 1
            d2_start = j
            while j < n and "0" <= pattern[j] <= "9":
                j += 1
            if j >= n or pattern[j] != "}":
                return pos, False, False
            high_str = pattern[d2_start:j] if j > d2_start else None
        end_pos = j + 1
        is_poss = False
        if end_pos < n and pattern[end_pos] == "+":
            end_pos += 1
            is_poss = True
        elif end_pos < n and pattern[end_pos] == "?":
            end_pos += 1
        if high_str is None:
            is_var_rep = True
        else:
            norm_high = high_str.lstrip("0") or "0"
            is_var_rep = norm_high not in {"0", "1"} and _uint_str_gt(norm_high, low_str)
        return end_pos, is_var_rep, is_poss

    return pos, False, False


def _has_nested_quantifier(pattern: str) -> bool:
    """Detect nested variable quantifiers (ReDoS risk) in strictly O(len(pattern)) time.

    Uses a single-pass character/bracket/group-depth scanner (zero regexes):
    skips `[...]` character classes and `\\x` escapes, respects possessive
    quantifiers (`++`, `*+`, `{m,n}+`) and atomic groups (`(?>...)`).
    """
    n = len(pattern)
    i = 0
    in_char_class = False
    # Each frame is [has_backtrackable_repeating_quantifier, is_atomic]
    group_stack: list[list[bool]] = []

    while i < n:
        ch = pattern[i]

        if in_char_class:
            if ch == "\\":
                i += 2
            elif ch == "]":
                in_char_class = False
                i += 1
            else:
                i += 1
            continue

        if ch == "\\":
            i += 2
            continue

        if ch == "[":
            in_char_class = True
            i += 1
            if i < n and pattern[i] == "^":
                i += 1
            if i < n and pattern[i] == "]":
                i += 1
            continue

        if ch == "(":
            if i + 1 < n and pattern[i + 1] == "?":
                if pattern[i + 1 : i + 3] == "?#":
                    # Comment group (?#...) — skip until unescaped ')'
                    i += 3
                    while i < n:
                        if pattern[i] == "\\":
                            i += 2
                        elif pattern[i] == ")":
                            i += 1
                            break
                        else:
                            i += 1
                    continue
                is_atomic = pattern[i + 1 : i + 3] == "?>"
                if pattern[i + 1 : i + 4] in {"?<=", "?<!"}:
                    i += 4
                elif pattern[i + 1 : i + 3] in {"?:", "?=", "?!", "?>"}:
                    i += 3
                elif pattern[i + 1 : i + 4] == "?P<":
                    j = i + 4
                    while j < n and (pattern[j].isalnum() or pattern[j] == "_"):
                        j += 1
                    i = (j + 1) if (j < n and pattern[j] == ">") else j
                elif pattern[i + 1 : i + 3] == "?(":
                    j = i + 3
                    while j < n and (pattern[j].isalnum() or pattern[j] == "_"):
                        j += 1
                    i = (j + 1) if (j < n and pattern[j] == ")") else j
                else:
                    # Inline flags (?i) or (?imsx:...) — advance past flag letters/colon.
                    j = i + 2
                    while j < n and pattern[j] in "aiLmsux-":
                        j += 1
                    if j < n and pattern[j] == ":":
                        i = j + 1
                    else:
                        i = j
                group_stack.append([False, is_atomic])
            else:
                group_stack.append([False, False])
                i += 1
            continue

        if ch == ")":
            if group_stack:
                inner_has_quant, is_atomic = group_stack.pop()
                new_i, is_rep, is_poss = _consume_regex_quantifier(pattern, i + 1)
                if is_rep:
                    if inner_has_quant and not is_atomic:
                        return True
                    if group_stack and not is_poss:
                        group_stack[-1][0] = True
                    i = new_i
                    continue
                if group_stack and inner_has_quant and not is_atomic:
                    group_stack[-1][0] = True
                i = new_i if new_i > i + 1 else i + 1
                continue
            i += 1
            continue

        if ch in ("*", "+", "{"):
            new_i, is_rep, is_poss = _consume_regex_quantifier(pattern, i)
            if new_i > i:
                if is_rep and not is_poss and group_stack:
                    group_stack[-1][0] = True
                i = new_i
                continue

        i += 1

    return False


def _extract_quoted_literal_at(line: str, pos: int) -> str | None:
    """Linearly extract a string literal starting at `pos` (handles raw/prefix quotes)."""
    n = len(line)
    i = pos
    is_raw = False
    while i < n and line[i] in "rRuUbB":
        if line[i] in "rR":
            is_raw = True
        i += 1
    if i >= n:
        return None
    quote = line[i]
    if quote not in ('"', "'", "`"):
        return None

    # Handle triple-quoted Python literals on a single line.
    if quote in ('"', "'") and line[i : i + 3] == quote * 3:
        delim = quote * 3
        start = i + 3
        j = start
        while j < n:
            if line[j] == "\\":
                j += 2
                continue
            if line[j : j + 3] == delim:
                return line[start:j]
            j += 1
        return None

    start = i + 1
    j = start
    out: list[str] = []
    while j < n:
        ch = line[j]
        if quote == "`":
            if ch == "`":
                return "".join(out)
            out.append(ch)
            j += 1
            continue
        if ch == "\\":
            if j + 1 < n:
                if is_raw:
                    out.append(ch)
                    out.append(line[j + 1])
                else:
                    nxt = line[j + 1]
                    if nxt in ("\\", '"', "'"):
                        out.append(nxt)
                    else:
                        out.append(ch)
                        out.append(nxt)
                j += 2
                continue
            return None
        if ch == quote:
            return "".join(out)
        out.append(ch)
        j += 1
    return None


def _extract_regex_literals_from_line(line: str) -> list[str]:
    """Extract regex string literals passed to regex compilation/matching APIs in O(len(line))."""
    literals: list[str] = []
    for m in _REGEX_CALL_START_RE.finditer(line):
        lit = _extract_quoted_literal_at(line, m.end())
        if lit:
            literals.append(lit)
    return literals


def _dotted_call_name(func: ast.expr) -> tuple[str, ...]:
    """Return dotted attribute chain `(root, ..., attr)` for an AST call target."""
    parts: list[str] = []
    cur: ast.expr = func
    while isinstance(cur, ast.Attribute) and len(parts) < 4:
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        parts.reverse()
        return tuple(parts)
    return ()


def _extract_py_ast_perf_findings(
    source: str,
    rel_path: str,
    added_lines: set[int],
    *,
    max_remaining: int,
) -> tuple[list[PrescreenFinding], set[tuple[int, str]]]:
    """Inspect a Python AST iteratively for regex ReDoS, hot-loop, and async-blocking calls."""
    if max_remaining <= 0 or not added_lines:
        return [], set()
    try:
        tree = ast.parse(source, filename=rel_path)
    except (SyntaxError, ValueError):
        return [], set()

    raw_lines = source.split("\n")
    sorted_added = sorted(added_lines)
    findings: list[PrescreenFinding] = []
    ast_regex_lines: set[tuple[int, str]] = set()
    seen: set[tuple[int, str]] = set()

    def _line_text(lineno: int) -> str:
        if 1 <= lineno <= len(raw_lines):
            return raw_lines[lineno - 1].strip()
        return ""

    def _overlaps_added(start_ln: int, end_ln: int) -> bool:
        idx = bisect.bisect_left(sorted_added, start_ln)
        return idx < len(sorted_added) and sorted_added[idx] <= end_ln

    def _add(lineno: int, rule_id: str, summary: str, snippet: str) -> None:
        key = (lineno, rule_id)
        if key in seen or len(findings) >= max_remaining:
            return
        seen.add(key)
        findings.append(
            PrescreenFinding(
                category="performance",
                rule_id=rule_id,
                severity="WARN",
                path=rel_path,
                line=lineno,
                summary=summary,
                snippet=_compact_snippet(snippet),
            )
        )

    stack: list[tuple[ast.AST, bool, bool]] = [(tree, False, False)]
    while stack and len(findings) < max_remaining:
        node, in_loop, in_async_fn = stack.pop()

        if isinstance(node, ast.AsyncFunctionDef):
            non_body: list[ast.AST] = [*node.decorator_list, node.args]
            if node.returns is not None:
                non_body.append(node.returns)
            next_async: list[tuple[ast.AST, bool, bool]] = [
                *((child, False, False) for child in non_body),
                *((stmt, False, True) for stmt in node.body),
            ]
            for item in reversed(next_async):
                stack.append(item)
            continue

        if isinstance(node, (ast.FunctionDef, ast.ClassDef, ast.Lambda)):
            children = list(ast.iter_child_nodes(node))
            for child in reversed(children):
                stack.append((child, False, False))
            continue

        if isinstance(node, (ast.For, ast.AsyncFor)):
            next_items: list[tuple[ast.AST, bool, bool]] = [
                (node.target, in_loop, in_async_fn),
                (node.iter, in_loop, in_async_fn),
                *((stmt, True, in_async_fn) for stmt in node.body),
                *((stmt, in_loop, in_async_fn) for stmt in node.orelse),
            ]
            for item in reversed(next_items):
                stack.append(item)
            continue

        if isinstance(node, ast.While):
            next_items = [
                (node.test, True, in_async_fn),
                *((stmt, True, in_async_fn) for stmt in node.body),
                *((stmt, in_loop, in_async_fn) for stmt in node.orelse),
            ]
            for item in reversed(next_items):
                stack.append(item)
            continue

        if isinstance(node, ast.Call):
            lineno = getattr(node, "lineno", None)
            end_lineno = getattr(node, "end_lineno", lineno)
            call_overlaps_added = (
                isinstance(lineno, int)
                and isinstance(end_lineno, int)
                and _overlaps_added(lineno, end_lineno)
            )
            if call_overlaps_added and isinstance(node.func, ast.Attribute):
                dotted = _dotted_call_name(node.func)
                attr = node.func.attr
                mod_name = (
                    node.func.value.id
                    if isinstance(node.func.value, ast.Name)
                    else ""
                )

                # Check 3.1 (Python AST): nested-quantifier regex literal in `re.*(...)`
                if mod_name == "re" and attr in _PY_REGEX_FUNCS and node.args:
                    first_arg = node.args[0]
                    if isinstance(first_arg, ast.Constant) and isinstance(
                        first_arg.value, str
                    ):
                        pat_str = first_arg.value
                        arg_line = getattr(first_arg, "lineno", lineno) or lineno
                        if _has_nested_quantifier(pat_str):
                            ast_regex_lines.add((arg_line, pat_str))
                            _add(
                                arg_line,
                                "perf_nested_quantifier_regex",
                                "Nested variable quantifier in regex may cause catastrophic backtracking (ReDoS)",
                                pat_str,
                            )

                # Check 3.3: expensive calls directly inside loop bodies (and while conditions)
                if in_loop and (mod_name, attr) in _HOT_LOOP_CALLS:
                    _add(
                        lineno,
                        "perf_hot_loop_call",
                        f"Expensive `{mod_name}.{attr}()` call inside loop body",
                        _line_text(lineno) or f"{mod_name}.{attr}(...)",
                    )

                # Check 3.4: synchronous blocking calls inside `async def` event-loop functions
                if in_async_fn and dotted in _ASYNC_BLOCKING_CALLS:
                    dotted_str = ".".join(dotted)
                    _add(
                        lineno,
                        "perf_async_blocking_io",
                        f"Synchronous blocking `{dotted_str}()` call inside `async def` stalls the event loop",
                        _line_text(lineno) or f"{dotted_str}(...)",
                    )

        children = list(ast.iter_child_nodes(node))
        for child in reversed(children):
            stack.append((child, in_loop, in_async_fn))

    return findings, ast_regex_lines


def scan_diff_performance(
    repo_root: Path,
    diff_text: str,
    *,
    repo_subpath: str = "",
    changed_files: Sequence[str] = (),
    exempt_patterns: Sequence[str] = (),
) -> list[PrescreenFinding]:
    """Run advisory (`WARN`-only) static performance pre-screens on added diff lines."""
    if not diff_text:
        return []

    try:
        root = resolve_path_strict_cycles(Path(repo_root).expanduser())
    except (OSError, RuntimeError):
        root = Path(repo_root)

    norm_exempt = _normalize_exempt_patterns(exempt_patterns)
    findings: list[PrescreenFinding] = []
    seen_keys: set[tuple[str, int | None, str]] = set()

    def _append(finding: PrescreenFinding) -> bool:
        key = (finding.path, finding.line, finding.rule_id)
        if key in seen_keys:
            return len(findings) < _MAX_FINDINGS_PER_CATEGORY
        seen_keys.add(key)
        findings.append(finding)
        return len(findings) < _MAX_FINDINGS_PER_CATEGORY

    # Group added lines by eligible file path.
    added_by_file: dict[str, list[tuple[int, str]]] = {}
    for rel_path, line_no, added in iter_diff_added_lines(
        diff_text, repo_subpath=repo_subpath
    ):
        if norm_exempt and _is_path_exempt(rel_path, norm_exempt):
            continue
        if _is_perf_excluded_path(rel_path):
            continue
        added_by_file.setdefault(rel_path, []).append((line_no, added))

    # 1. Python AST checks (nested-quantifier regex + hot-loop calls) on existing `.py` files.
    ast_parsed_py_files: set[str] = set()
    py_candidates = list(
        dict.fromkeys(
            [
                *[p for p in added_by_file if p.lower().endswith(".py")],
                *[
                    p
                    for p in changed_files
                    if p.lower().endswith(".py")
                    and p in added_by_file
                ],
            ]
        )
    )
    for rel_path in py_candidates:
        if len(findings) >= _MAX_FINDINGS_PER_CATEGORY:
            return findings
        candidate = root / Path(rel_path)
        try:
            contained = assert_contained_path(candidate, root, allow_symlinks=False)
            if _is_symlink_or_junction(contained):
                continue
            if not contained.is_file():
                continue
            source = read_regular_utf8_bounded(contained, nofollow=True)
        except (ConfigError, OSError, UnicodeDecodeError):
            continue

        added_line_set = {ln for ln, _ in added_by_file[rel_path]}
        ast_hits, _ast_regex_lines = _extract_py_ast_perf_findings(
            source,
            rel_path,
            added_line_set,
            max_remaining=_MAX_FINDINGS_PER_CATEGORY - len(findings),
        )
        ast_parsed_py_files.add(rel_path)
        for hit in ast_hits:
            if not _append(hit):
                return findings

    # 2. Diff-line linear checks: non-AST nested-quantifier regex + unbounded file reads.
    for rel_path, entries in added_by_file.items():
        if len(findings) >= _MAX_FINDINGS_PER_CATEGORY:
            return findings

        # Precompute sorted line numbers in this file's added lines containing bounded-read guards.
        guard_lines = sorted(
            ln
            for ln, text in entries
            if any(marker in text for marker in _BOUNDED_READ_GUARD_MARKERS)
        )
        lang_prescreen_rules = prescreen_rules_for_path(rel_path)

        for line_no, added in entries:
            stripped = added.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*", "-- ", "<!--")):
                continue

            # 2a. Regex literal scan for non-Python files (or Python files absent on disk).
            if rel_path not in ast_parsed_py_files:
                for lit in _extract_regex_literals_from_line(added):
                    if _has_nested_quantifier(lit):
                        if not _append(
                            PrescreenFinding(
                                category="performance",
                                rule_id="perf_nested_quantifier_regex",
                                severity="WARN",
                                path=rel_path,
                                line=line_no,
                                summary="Nested variable quantifier in regex may cause catastrophic backtracking (ReDoS)",
                                snippet=_compact_snippet(lit),
                            )
                        ):
                            return findings

            # 2b. Unbounded whole-file read check (O(log N) guard lookup via bisect).
            if _UNBOUNDED_READ_RE.search(added) is not None:
                guard_idx = bisect.bisect_left(guard_lines, line_no - _MAX_PERF_GUARD_WINDOW)
                has_nearby_guard = (
                    guard_idx < len(guard_lines)
                    and guard_lines[guard_idx] <= line_no + _MAX_PERF_GUARD_WINDOW
                )
                if not has_nearby_guard:
                    if not _append(
                        PrescreenFinding(
                            category="performance",
                            rule_id="perf_unbounded_file_read",
                            severity="WARN",
                            path=rel_path,
                            line=line_no,
                            summary="Unbounded whole-file read without an apparent size guard",
                            snippet=_compact_snippet(stripped),
                        )
                    ):
                        return findings

            # 2c. Extension/path-scoped advisory performance rules (27 languages + UI/Game/IaC).
            for rule in lang_prescreen_rules:
                if rule.needle not in added:
                    continue
                if rule.pattern.search(added) is None:
                    continue
                if rule.exclude_pattern is not None and rule.exclude_pattern.search(added) is not None:
                    continue
                if not _append(
                    PrescreenFinding(
                        category="performance",
                        rule_id=rule.rule_id,
                        severity="WARN",
                        path=rel_path,
                        line=line_no,
                        summary=rule.summary,
                        snippet=_compact_snippet(stripped),
                    )
                ):
                    return findings

    return findings


def run_static_prescreens(
    repo_root: Path,
    *,
    diff_text: str,
    changed_paths: Sequence[str] = (),
    repo_subpath: str = "",
    exempt_patterns: Sequence[str] = (),
    include_perf_prescreen: bool = True,
) -> PrescreenReport:
    """Run all three deterministic static pre-screens and build `CheckResult` summaries."""
    norm_exempt = _normalize_exempt_patterns(exempt_patterns)

    # Filter changed paths to non-exempt paths (never exempts .stewardkit*.toml).
    non_exempt_paths: list[str] = []
    seen_paths: set[str] = set()
    for p in changed_paths:
        if not p or p in seen_paths:
            continue
        if norm_exempt and _is_path_exempt(p, norm_exempt):
            continue
        seen_paths.add(p)
        non_exempt_paths.append(p)

    # If changed_paths was not provided, infer modified paths from diff added lines.
    if not non_exempt_paths and diff_text:
        for rel_path, _ln, _txt in iter_diff_added_lines(
            diff_text, repo_subpath=repo_subpath
        ):
            if rel_path in seen_paths:
                continue
            if norm_exempt and _is_path_exempt(rel_path, norm_exempt):
                continue
            seen_paths.add(rel_path)
            non_exempt_paths.append(rel_path)

    # 1. Secret / credential content scan (FAIL gate).
    secret_findings = scan_diff_secrets(
        diff_text,
        repo_subpath=repo_subpath,
        exempt_patterns=norm_exempt,
    )
    if secret_findings:
        first_sec = secret_findings[0]
        sec_loc = (
            f"{first_sec.path}:{first_sec.line}"
            if first_sec.line is not None
            else first_sec.path
        )
        secret_check = CheckResult(
            "secret_scan",
            "FAIL",
            f"{len(secret_findings)} potential secret(s) detected in diff "
            f"(e.g., {sec_loc} [{first_sec.rule_id}] {first_sec.snippet})",
        )
    else:
        secret_check = CheckResult(
            "secret_scan",
            "PASS",
            "0 secret/credential patterns in diff",
        )

    # 2. Python runtime compatibility check (FAIL gate).
    changed_py_paths = [p for p in non_exempt_paths if p.lower().endswith(".py")]
    min_ver, compat_findings = check_python_compat(repo_root, changed_py_paths)
    host_ver = sys.version_info[:2]
    if min_ver is None:
        compat_check = CheckResult(
            "python_compat",
            "PASS",
            "skipped (no [project].requires-python in pyproject.toml)",
        )
    elif min_ver > host_ver:
        compat_check = CheckResult(
            "python_compat",
            "PASS",
            f"skipped (host Python {host_ver[0]}.{host_ver[1]} < target >={min_ver[0]}.{min_ver[1]})",
        )
    elif not changed_py_paths:
        compat_check = CheckResult(
            "python_compat",
            "PASS",
            f"skipped (0 changed Python files; requires Python >={min_ver[0]}.{min_ver[1]})",
        )
    elif compat_findings:
        first_cmp = compat_findings[0]
        cmp_loc = (
            f"{first_cmp.path}:{first_cmp.line}"
            if first_cmp.line is not None
            else first_cmp.path
        )
        compat_check = CheckResult(
            "python_compat",
            "FAIL",
            f"{len(compat_findings)} Python >={min_ver[0]}.{min_ver[1]} syntax incompatibility(ies) "
            f"(e.g., {cmp_loc} [{first_cmp.rule_id}])",
        )
    else:
        compat_check = CheckResult(
            "python_compat",
            "PASS",
            f"Python >={min_ver[0]}.{min_ver[1]} compatible ({len(changed_py_paths)} file(s) checked)",
        )

    # 3. Advisory static performance pre-screen (WARN-only — NEVER FAIL).
    if not include_perf_prescreen:
        perf_findings: list[PrescreenFinding] = []
        perf_check = CheckResult(
            "perf_prescreen",
            "PASS",
            "skipped (bar.performance_audit = false)",
        )
    else:
        perf_findings = scan_diff_performance(
            repo_root,
            diff_text,
            repo_subpath=repo_subpath,
            changed_files=non_exempt_paths,
            exempt_patterns=norm_exempt,
        )
        if perf_findings:
            first_perf = perf_findings[0]
            perf_loc = (
                f"{first_perf.path}:{first_perf.line}"
                if first_perf.line is not None
                else first_perf.path
            )
            perf_check = CheckResult(
                "perf_prescreen",
                "WARN",
                f"{len(perf_findings)} advisory static performance warning(s) "
                f"(non-blocking; e.g., {perf_loc} [{first_perf.rule_id}])",
            )
        else:
            perf_check = CheckResult(
                "perf_prescreen",
                "PASS",
                "0 advisory static performance warnings",
            )

    all_findings = [*secret_findings, *compat_findings, *perf_findings]
    checks = [secret_check, compat_check, perf_check]
    return PrescreenReport(
        findings=all_findings,
        secret_findings=secret_findings,
        compat_findings=compat_findings,
        perf_findings=perf_findings,
        checks=checks,
        python_min_version=min_ver,
    )
