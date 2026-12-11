"""Universal lexer-based doc-reader test scanner across all file-I/O languages."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
import re

DOC_BASENAMES: frozenset[str] = frozenset({"README.md", "GEMINI.md", "AGENTS.md", "CLAUDE.md"})

_UNIVERSAL_TEMP_PATH_RE = re.compile(
    r"(?:^|[\s\"'`(=,])(?:/tmp/|/var/tmp/|TestDrive:|TestRegistry:)",
    re.IGNORECASE,
)

_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_-]*)\b")
_UNQUOTED_TOKEN_RE = re.compile(r"[^\s\"'`()\[\]{},;<>|&]+")

_NON_BINDING_KEYWORDS: frozenset[str] = frozenset(
    {
        "if",
        "elif",
        "else",
        "while",
        "for",
        "return",
        "assert",
        "expect",
        "require",
        "print",
        "echo",
        "select",
        "where",
        "from",
        "when",
        "case",
        "match",
        "switch",
        "catch",
        "throw",
        "raise",
        "yield",
        "await",
        "import",
        "export",
        "package",
        "namespace",
        "use",
        "include",
        "open",
        "read",
    }
)


@dataclass(frozen=True)
class DocReaderFinding:
    """A test that reads a repository Markdown doc file instead of testing app behavior."""

    file: str
    test_name: str
    line: int
    doc_ref: str
    language: str = "Python"


@dataclass(frozen=True)
class DocReaderLangSpec:
    """Declarative lexer doc-reader specification for one file-I/O language."""

    language: str
    comment_style: str
    read_api_re: re.Pattern[str]
    temp_anchor_re: re.Pattern[str]
    case_insensitive: bool = False


def looks_like_doc_ref(value: str) -> bool:
    """Return True iff `value` points to a repository Markdown doc (not a URL or `#anchor`)."""
    normalized = value.replace("\\", "/").strip()
    if not normalized or "#" in normalized:
        return False
    lower = normalized.lower()
    if lower.startswith(("http://", "https://")):
        return False
    if lower.startswith(("/tmp/", "/var/tmp/", "testdrive:", "testregistry:")):
        return False
    base = normalized.rsplit("/", 1)[-1]
    if base in DOC_BASENAMES:
        return True
    if normalized.endswith(".md") and (
        normalized.startswith("docs/") or "/docs/" in normalized
    ):
        return True
    return False


def _strip_c_style(source: str, *, nested_block: bool = False, hash_comments: bool = False) -> str:
    """Strip C-style comments (`//`, `/* */`, optional `#`) while preserving exact `\\n` positions."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]

        # Rust raw strings r#"..."# when nested_block is enabled
        if nested_block and ch == "r" and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_")):
            p = i + 1
            while p < n and source[p] == "#":
                p += 1
            if p < n and source[p] == '"':
                hashes = p - (i + 1)
                closing = '"' + ("#" * hashes)
                end = source.find(closing, p + 1)
                if end == -1:
                    out.append(source[i:])
                    break
                out.append(source[i : end + len(closing)])
                i = end + len(closing)
                continue

        # Double-quoted string (single-line safe unless escaped newline)
        if ch == '"':
            j = i + 1
            while j < n:
                c = source[j]
                if c == "\\":
                    j += 2
                    continue
                if c == '"':
                    j += 1
                    break
                if c == "\n":
                    break
                j += 1
            out.append(source[i:j])
            i = j
            continue

        # Single-quoted string/char (never cross newline; skip Rust lifetimes & C++ digit separators)
        if ch == "'" and not nested_block:
            if i > 0 and source[i - 1].isalnum():
                out.append(ch)
                i += 1
                continue
            j = i + 1
            while j < n:
                c = source[j]
                if c == "\\":
                    j += 2
                    continue
                if c == "'":
                    j += 1
                    break
                if c == "\n":
                    break
                j += 1
            out.append(source[i:j])
            i = j
            continue

        # Backtick template/raw string (JS/TS/Go)
        if ch == "`" and not nested_block:
            j = i + 1
            while j < n:
                c = source[j]
                if c == "\\":
                    j += 2
                    continue
                if c == "`":
                    j += 1
                    break
                j += 1
            out.append(source[i:j])
            i = j
            continue

        # Line comment //
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            nl = source.find("\n", i + 2)
            if nl == -1:
                break
            i = nl
            continue

        # Block comment /* ... */
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            if nested_block:
                depth = 1
                j = i + 2
                newlines = 0
                while j < n and depth > 0:
                    if source[j] == "/" and j + 1 < n and source[j + 1] == "*":
                        depth += 1
                        j += 2
                        continue
                    if source[j] == "*" and j + 1 < n and source[j + 1] == "/":
                        depth -= 1
                        j += 2
                        continue
                    if source[j] == "\n":
                        newlines += 1
                    j += 1
                out.append("\n" * newlines + " ")
                i = j
                continue
            end = source.find("*/", i + 2)
            if end == -1:
                newlines = source[i:].count("\n")
                out.append("\n" * newlines)
                break
            newlines = source[i : end + 2].count("\n")
            out.append("\n" * newlines + " ")
            i = end + 2
            continue

        # Hash line comment (PHP / HCL — skip PHP `#[` attributes)
        if hash_comments and ch == "#":
            if i + 1 < n and source[i + 1] == "[":
                out.append(ch)
                i += 1
                continue
            nl = source.find("\n", i + 1)
            if nl == -1:
                break
            i = nl
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def _strip_hash_comments(source: str) -> str:
    """Strip `#` line comments (and Ruby `=begin`/`=end` or Perl POD blocks) preserving lines."""
    out_lines: list[str] = []
    in_ruby_block = False
    in_pod_block = False

    for line in source.split("\n"):
        stripped = line.lstrip(" \t")
        if in_ruby_block:
            if stripped.startswith("=end") and (len(stripped) == 4 or stripped[4].isspace()):
                in_ruby_block = False
            out_lines.append("")
            continue
        if in_pod_block:
            if stripped.startswith("=cut") and (len(stripped) == 4 or stripped[4].isspace()):
                in_pod_block = False
            out_lines.append("")
            continue
        if line.startswith("=begin") and (len(line) == 6 or line[6].isspace()):
            in_ruby_block = True
            out_lines.append("")
            continue
        if line.startswith(("=pod", "=head", "=over", "=item", "=encoding")) and (
            len(line) <= 10 or any(ch.isspace() for ch in line[:10])
        ):
            if re.match(r"^=(?:pod|head\d|over|item|encoding)(?:\s|$)", line):
                in_pod_block = True
                out_lines.append("")
                continue

        # Strip `# ...` outside quotes
        buf: list[str] = []
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if ch in {'"', "'", "`"}:
                quote = ch
                j = i + 1
                while j < n:
                    c = line[j]
                    if c == "\\" and quote != "'":
                        j += 2
                        continue
                    if c == quote:
                        j += 1
                        break
                    j += 1
                buf.append(line[i:j])
                i = j
                continue
            if ch == "#":
                # Avoid stripping Ruby/Elixir `#{` or Bash `${#var}` when preceded by `$`
                if i > 0 and line[i - 1] == "$":
                    buf.append(ch)
                    i += 1
                    continue
                break
            buf.append(ch)
            i += 1
        out_lines.append("".join(buf))

    return "\n".join(out_lines)


def _strip_powershell_comments(source: str) -> str:
    """Strip PowerShell `#` line comments and `<# ... #>` block comments preserving lines."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if ch == '"':
            j = i + 1
            while j < n:
                c = source[j]
                if c == "`":
                    j += 2
                    continue
                if c == '"':
                    j += 1
                    break
                if c == "\n":
                    break
                j += 1
            out.append(source[i:j])
            i = j
            continue
        if ch == "'":
            j = i + 1
            while j < n:
                c = source[j]
                if c == "'":
                    if j + 1 < n and source[j + 1] == "'":
                        j += 2
                        continue
                    j += 1
                    break
                if c == "\n":
                    break
                j += 1
            out.append(source[i:j])
            i = j
            continue
        if ch == "<" and i + 1 < n and source[i + 1] == "#":
            end = source.find("#>", i + 2)
            if end == -1:
                out.append("\n" * source[i:].count("\n"))
                break
            out.append("\n" * source[i : end + 2].count("\n") + " ")
            i = end + 2
            continue
        if ch == "#":
            nl = source.find("\n", i + 1)
            if nl == -1:
                break
            i = nl
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _match_lua_long_bracket(source: str, start: int) -> tuple[int, int] | None:
    """If `source[start:]` opens `[===[`, return `(body_start, eq_count)` else `None`."""
    n = len(source)
    if start >= n or source[start] != "[":
        return None
    p = start + 1
    while p < n and source[p] == "=":
        p += 1
    if p < n and source[p] == "[":
        return p + 1, p - (start + 1)
    return None


def _strip_lua_comments(source: str) -> str:
    """Strip Lua `--` line comments and `--[[ ... ]]` long-bracket comments preserving lines."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if ch in {'"', "'"}:
            quote = ch
            j = i + 1
            while j < n:
                c = source[j]
                if c == "\\":
                    j += 2
                    continue
                if c == quote:
                    j += 1
                    break
                if c == "\n":
                    break
                j += 1
            out.append(source[i:j])
            i = j
            continue
        if ch == "[":
            lb = _match_lua_long_bracket(source, i)
            if lb is not None:
                body_start, eq_count = lb
                closing = "]" + ("=" * eq_count) + "]"
                end = source.find(closing, body_start)
                if end == -1:
                    out.append(source[i:])
                    break
                out.append(source[i : end + len(closing)])
                i = end + len(closing)
                continue
        if ch == "-" and i + 1 < n and source[i + 1] == "-":
            lb = _match_lua_long_bracket(source, i + 2)
            if lb is not None:
                body_start, eq_count = lb
                closing = "]" + ("=" * eq_count) + "]"
                end = source.find(closing, body_start)
                if end == -1:
                    out.append("\n" * source[i:].count("\n"))
                    break
                out.append("\n" * source[i : end + len(closing)].count("\n") + " ")
                i = end + len(closing)
                continue
            nl = source.find("\n", i + 2)
            if nl == -1:
                break
            i = nl
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_sql_comments(source: str) -> str:
    """Strip SQL `--` line comments and nested `/* ... */` block comments preserving lines."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if ch == "'":
            j = i + 1
            while j < n:
                c = source[j]
                if c == "'":
                    if j + 1 < n and source[j + 1] == "'":
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            out.append(source[i:j])
            i = j
            continue
        if ch == '"':
            j = i + 1
            while j < n:
                c = source[j]
                if c == '"':
                    if j + 1 < n and source[j + 1] == '"':
                        j += 2
                        continue
                    j += 1
                    break
                if c == "\n":
                    break
                j += 1
            out.append(source[i:j])
            i = j
            continue
        if ch == "-" and i + 1 < n and source[i + 1] == "-":
            nl = source.find("\n", i + 2)
            if nl == -1:
                break
            i = nl
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            j = i + 2
            newlines = 0
            while j < n and depth > 0:
                if source[j] == "/" and j + 1 < n and source[j + 1] == "*":
                    depth += 1
                    j += 2
                    continue
                if source[j] == "*" and j + 1 < n and source[j + 1] == "/":
                    depth -= 1
                    j += 2
                    continue
                if source[j] == "\n":
                    newlines += 1
                j += 1
            out.append("\n" * newlines + " ")
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_vb_comments(source: str) -> str:
    """Strip VB.NET `'` and `REM` comments preserving lines."""
    out_lines: list[str] = []
    for line in source.split("\n"):
        stripped = line.lstrip(" \t")
        if stripped.upper().startswith("REM") and (
            len(stripped) == 3 or stripped[3].isspace()
        ):
            out_lines.append("")
            continue
        buf: list[str] = []
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if ch == '"':
                j = i + 1
                while j < n:
                    if line[j] == '"':
                        if j + 1 < n and line[j + 1] == '"':
                            j += 2
                            continue
                        j += 1
                        break
                    j += 1
                buf.append(line[i:j])
                i = j
                continue
            if ch == "'":
                break
            buf.append(ch)
            i += 1
        out_lines.append("".join(buf))
    return "\n".join(out_lines)


def _strip_cobol_comments(source: str) -> str:
    """Strip COBOL fixed-format col-7 `*`/`/`, free-format `*>`, and leading `*` comments."""
    out_lines: list[str] = []
    for line in source.split("\n"):
        stripped = line.lstrip(" \t")
        if stripped.startswith("*"):
            out_lines.append("")
            continue
        if len(line) >= 7 and line[6] in {"*", "/"} and all(
            c in " 0123456789" for c in line[:6]
        ):
            out_lines.append("")
            continue
        buf: list[str] = []
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if ch in {'"', "'"}:
                quote = ch
                j = i + 1
                while j < n:
                    if line[j] == quote:
                        if j + 1 < n and line[j + 1] == quote:
                            j += 2
                            continue
                        j += 1
                        break
                    j += 1
                buf.append(line[i:j])
                i = j
                continue
            if ch == "*" and i + 1 < n and line[i + 1] == ">":
                break
            buf.append(ch)
            i += 1
        out_lines.append("".join(buf))
    return "\n".join(out_lines)


def strip_comments_preserving_lines(source: str, style: str) -> str:
    """Strip comments according to `style` while keeping exact 1-based line numbers intact."""
    if style == "c_style":
        return _strip_c_style(source, nested_block=False, hash_comments=False)
    if style == "rust_nested":
        return _strip_c_style(source, nested_block=True, hash_comments=False)
    if style in {"php", "hcl"}:
        return _strip_c_style(source, nested_block=False, hash_comments=True)
    if style == "hash":
        return _strip_hash_comments(source)
    if style == "powershell":
        return _strip_powershell_comments(source)
    if style == "double_dash_lua":
        return _strip_lua_comments(source)
    if style == "double_dash_sql":
        return _strip_sql_comments(source)
    if style == "vb":
        return _strip_vb_comments(source)
    if style == "cobol":
        return _strip_cobol_comments(source)
    raise ValueError(f"unsupported comment_style: {style!r}")


def _extract_quoted_strings(text: str) -> list[str]:
    """Extract single-, double-, and backtick-quoted string contents from `text` in linear time."""
    strings: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in {'"', "'", "`"}:
            quote = ch
            j = i + 1
            buf: list[str] = []
            while j < n:
                c = text[j]
                if c == "\\" and j + 1 < n and quote != "'":
                    nxt = text[j + 1]
                    if nxt in {'"', "'", "`", "\\"}:
                        buf.append(nxt)
                    else:
                        buf.append(c)
                        buf.append(nxt)
                    j += 2
                    continue
                if c == quote:
                    j += 1
                    break
                buf.append(c)
                j += 1
            strings.append("".join(buf))
            i = j
            continue
        i += 1
    return strings


def _extract_doc_refs_from_text(text: str) -> list[str]:
    """Return deduplicated candidate repo doc refs appearing in string literals or unquoted tokens."""
    refs: list[str] = []
    seen: set[str] = set()

    def _add(ref: str) -> None:
        if ref not in seen:
            seen.add(ref)
            refs.append(ref)

    quoted = _extract_quoted_strings(text)
    for s in quoted:
        if looks_like_doc_ref(s):
            _add(s)

    # Also detect path-join segment sequences like ("docs", "intent.md") or ("docs", "guides", "x.md")
    path_seps = "/\\"
    if not refs and len(quoted) >= 2:
        for idx in range(len(quoted) - 1):
            a = quoted[idx].strip()
            b = quoted[idx + 1].strip()
            if a and b and not any(ch.isspace() for ch in a) and not any(ch.isspace() for ch in b):
                joined2 = f"{a.rstrip(path_seps)}/{b.lstrip(path_seps)}"
                if looks_like_doc_ref(joined2):
                    _add(joined2)
            if idx + 2 < len(quoted):
                c = quoted[idx + 2].strip()
                if (
                    a
                    and b
                    and c
                    and not any(ch.isspace() for ch in a)
                    and not any(ch.isspace() for ch in b)
                    and not any(ch.isspace() for ch in c)
                ):
                    joined3 = (
                        f"{a.rstrip(path_seps)}/{b.strip(path_seps)}/{c.lstrip(path_seps)}"
                    )
                    if looks_like_doc_ref(joined3):
                        _add(joined3)

    # Also scan unquoted path tokens (e.g., Bats `cat README.md`, PowerShell `Get-Content docs/intent.md`)
    for m in _UNQUOTED_TOKEN_RE.finditer(text):
        tok = m.group(0)
        if ".md" in tok and looks_like_doc_ref(tok):
            _add(tok)

    return refs


def _find_assignment_split(line: str) -> tuple[str, str] | None:
    """Split a simple assignment statement into `(lhs, rhs)` outside quotes, or return `None`."""
    in_quote: str | None = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_quote is not None:
            if ch == "\\" and in_quote != "'":
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in {'"', "'", "`"}:
            in_quote = ch
            i += 1
            continue
        if ch == ":" and i + 1 < n and line[i + 1] == "=":
            return line[:i], line[i + 2 :]
        if ch == "<" and i + 1 < n and line[i + 1] == "-":
            return line[:i], line[i + 2 :]
        if ch == "=":
            prev_ch = line[i - 1] if i > 0 else ""
            next_ch = line[i + 1] if i + 1 < n else ""
            if prev_ch not in {"=", "!", "<", ">"} and next_ch not in {"=", ">"}:
                return line[:i], line[i + 1 :]
            i += 2
            continue
        i += 1
    return None


_COBOL_VALUE_RE = re.compile(
    r"^\s*\d+\s+([A-Za-z][A-Za-z0-9-]*)\b.*\bVALUE\s+(.+)$",
    re.IGNORECASE,
)


def _extract_binding(line: str, *, is_cobol: bool = False) -> tuple[str, str] | None:
    """Extract `(var_name, rhs)` from a variable declaration/assignment line, or `None`."""
    if is_cobol:
        cm = _COBOL_VALUE_RE.match(line)
        if cm:
            return cm.group(1), cm.group(2)

    split = _find_assignment_split(line)
    if split is None:
        return None
    lhs, rhs = split
    if "(" in lhs or ")" in lhs:
        return None
    # Strip type annotations like `let doc: PathBuf` or `val doc: String`
    if ":" in lhs:
        lhs = lhs.split(":", 1)[0]
    # Strip trailing punctuation / whitespace
    lhs_stripped = lhs.strip()
    if not lhs_stripped:
        return None
    tokens = _IDENT_RE.findall(lhs_stripped)
    if not tokens:
        return None
    if tokens[0].lower() in _NON_BINDING_KEYWORDS:
        return None
    var_name = tokens[-1]
    if var_name.lower() in _NON_BINDING_KEYWORDS:
        return None
    return var_name, rhs


def _normalize_var(name: str, case_insensitive: bool) -> str:
    return name.lower() if case_insensitive else name


def _text_uses_temp(
    text: str,
    spec: DocReaderLangSpec,
    temp_vars: set[str],
) -> bool:
    if spec.temp_anchor_re.search(text) or _UNIVERSAL_TEMP_PATH_RE.search(text):
        return True
    if not temp_vars:
        return False
    for m in _IDENT_RE.finditer(text):
        key = _normalize_var(m.group(1), spec.case_insensitive)
        if key in temp_vars:
            return True
    return False


def scan_lexer_doc_readers(
    fpath: Path,
    rel_file: str,
    spec: DocReaderLangSpec,
) -> list[DocReaderFinding]:
    """Scan one non-Python file-I/O test file for repository Markdown doc reads."""
    source = fpath.read_text(encoding="utf-8")
    stripped = strip_comments_preserving_lines(source, spec.comment_style)
    lines = stripped.split("\n")
    is_cobol = spec.comment_style == "cobol"

    temp_vars: set[str] = set()
    doc_vars: dict[str, str] = {}
    findings: list[DocReaderFinding] = []
    seen: set[tuple[int, str]] = set()

    total = len(lines)
    for idx, line in enumerate(lines):
        if not line.strip():
            continue

        # 1. Track variable bindings (temp-anchored vars vs repo-doc vars)
        binding = _extract_binding(line, is_cobol=is_cobol)
        if binding is not None:
            raw_var, rhs = binding
            var_key = _normalize_var(raw_var, spec.case_insensitive)
            if _text_uses_temp(rhs, spec, temp_vars):
                temp_vars.add(var_key)
                doc_vars.pop(var_key, None)
            else:
                rhs_refs = _extract_doc_refs_from_text(rhs)
                if rhs_refs:
                    doc_vars[var_key] = rhs_refs[0]
                    temp_vars.discard(var_key)
                else:
                    # Check if RHS copies an existing doc var
                    copied_ref: str | None = None
                    for m in _IDENT_RE.finditer(rhs):
                        rk = _normalize_var(m.group(1), spec.case_insensitive)
                        if rk in doc_vars:
                            copied_ref = doc_vars[rk]
                            break
                    if copied_ref is not None:
                        doc_vars[var_key] = copied_ref
                        temp_vars.discard(var_key)

        # 2. Check file-reading APIs on this line (and up to 2 continuation lines if parens stay open)
        if not spec.read_api_re.search(line):
            continue

        window = line
        if line.count("(") > line.count(")"):
            depth = line.count("(") - line.count(")")
            parts = [line]
            for lookahead in range(idx + 1, min(idx + 3, total)):
                nxt = lines[lookahead]
                parts.append(nxt)
                depth += nxt.count("(") - nxt.count(")")
                if depth <= 0:
                    break
            window = " ".join(parts)

        if _text_uses_temp(window, spec, temp_vars):
            continue

        matched_refs = _extract_doc_refs_from_text(window)
        if not matched_refs and doc_vars:
            for m in _IDENT_RE.finditer(window):
                key = _normalize_var(m.group(1), spec.case_insensitive)
                if key in doc_vars:
                    matched_refs.append(doc_vars[key])
                    break

        lineno = idx + 1
        for ref in matched_refs:
            dedup_key = (lineno, ref)
            if dedup_key not in seen:
                seen.add(dedup_key)
                findings.append(
                    DocReaderFinding(
                        file=rel_file,
                        test_name="<module>",
                        line=lineno,
                        doc_ref=ref,
                        language=spec.language,
                    )
                )

    return findings


def _compile(pattern: str, *, ci: bool = False) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE if ci else 0)


DOC_READER_SPECS: dict[str, DocReaderLangSpec] = {
    "JS/TS/TSX": DocReaderLangSpec(
        language="JS/TS/TSX",
        comment_style="c_style",
        read_api_re=_compile(
            r"\b(?:readFileSync|readFile|openSync|createReadStream"
            r"|readTextFileSync|readTextFile)\s*\("
            r"|\b(?:fs|fsPromises|promises|Deno)\.open\s*\("
            r"|\bBun\.file\s*\("
        ),
        temp_anchor_re=_compile(
            r"\b(?:mkdtemp(?:Sync)?|tmpdir|tmpDir|tempDir|temp_dir|tmp_dir|tmpPath|tmp_path)\b"
        ),
    ),
    "Go": DocReaderLangSpec(
        language="Go",
        comment_style="c_style",
        read_api_re=_compile(
            r"\b(?:os\.ReadFile|ioutil\.ReadFile|os\.Open|os\.OpenFile"
            r"|fs\.ReadFile|bufio\.NewScanner)\s*\("
        ),
        temp_anchor_re=_compile(
            r"\b(?:TempDir|MkdirTemp|CreateTemp|TempFile|tmpDir|tempDir|tmp_dir|temp_dir)\b"
        ),
    ),
    "Rust": DocReaderLangSpec(
        language="Rust",
        comment_style="rust_nested",
        read_api_re=_compile(
            r"\b(?:fs::read_to_string|fs::read|File::open|OpenOptions::new"
            r"|BufReader::new|include_str!|include_bytes!)\s*(?:\(|\.)"
        ),
        temp_anchor_re=_compile(
            r"\b(?:tempdir|TempDir|temp_dir|tmp_dir|NamedTempFile|TempPath|tempfile)\b"
        ),
    ),
    "Java": DocReaderLangSpec(
        language="Java",
        comment_style="c_style",
        read_api_re=_compile(
            r"\b(?:Files\.readString|Files\.readAllBytes|Files\.readAllLines|Files\.lines"
            r"|Files\.newBufferedReader|Files\.newInputStream"
            r"|new\s+FileReader|new\s+FileInputStream|new\s+Scanner)\s*\("
        ),
        temp_anchor_re=_compile(
            r"\b(?:tempDir|tmpDir|temp_dir|tmp_dir|TempDir"
            r"|createTempDirectory|createTempFile|TemporaryFolder)\b"
        ),
    ),
    "Kotlin": DocReaderLangSpec(
        language="Kotlin",
        comment_style="c_style",
        read_api_re=_compile(
            r"\b(?:readText|readBytes|readLines|bufferedReader|inputStream"
            r"|Files\.readString|Files\.readAllBytes|Files\.readAllLines"
            r"|FileReader|FileInputStream)\s*\("
        ),
        temp_anchor_re=_compile(
            r"\b(?:tempDir|tmpDir|temp_dir|tmp_dir|TempDir|createTempDirectory|createTempFile)\b"
        ),
    ),
    "C#": DocReaderLangSpec(
        language="C#",
        comment_style="c_style",
        read_api_re=_compile(
            r"\b(?:File\.ReadAllText(?:Async)?|File\.ReadAllLines(?:Async)?"
            r"|File\.ReadAllBytes(?:Async)?|File\.ReadLines|File\.OpenRead"
            r"|File\.OpenText|File\.Open|StreamReader|FileStream)\s*\("
        ),
        temp_anchor_re=_compile(
            r"\b(?:GetTempPath|GetTempFileName|CreateTempSubdirectory"
            r"|tempDir|tmpDir|temp_dir|tmp_dir)\b"
        ),
    ),
    "Swift": DocReaderLangSpec(
        language="Swift",
        comment_style="c_style",
        read_api_re=_compile(
            r"\b(?:String\s*\(\s*contentsOf|Data\s*\(\s*contentsOf"
            r"|contentsOfFile|FileHandle\s*\(\s*forReading"
            r"|FileManager\.default\.contents\s*\()"
        ),
        temp_anchor_re=_compile(
            r"\b(?:temporaryDirectory|NSTemporaryDirectory|tempDir|tmpDir|temp_dir|tmp_dir)\b"
        ),
    ),
    "PHP": DocReaderLangSpec(
        language="PHP",
        comment_style="php",
        read_api_re=_compile(
            r"\b(?:file_get_contents|fopen|readfile|file|SplFileObject)\s*\("
        ),
        temp_anchor_re=_compile(
            r"\b(?:sys_get_temp_dir|tempnam|tmpfile|tempDir|tmpDir|temp_dir|tmp_dir)\b"
        ),
    ),
    "Zig": DocReaderLangSpec(
        language="Zig",
        comment_style="c_style",
        read_api_re=_compile(
            r"\b(?:readFileAlloc|readFile|openFile|openFileAbsolute)\s*\(|@embedFile\s*\("
        ),
        temp_anchor_re=_compile(
            r"\b(?:tmpDir|tempDir|tmp_dir|temp_dir|testing\.tmpDir)\b"
        ),
    ),
    "C/C++": DocReaderLangSpec(
        language="C/C++",
        comment_style="c_style",
        read_api_re=_compile(
            r"\b(?:fopen|fopen_s|freopen|open)\s*\("
            r"|\b(?:i?fstream|wi?fstream)\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*)?[({]"
        ),
        temp_anchor_re=_compile(
            r"\b(?:temp_directory_path|mkdtemp|mkstemp|tmpnam|tmpfile"
            r"|tmp_dir|temp_dir|tmpDir|tempDir)\b"
        ),
    ),
    "Dart": DocReaderLangSpec(
        language="Dart",
        comment_style="c_style",
        read_api_re=_compile(
            r"\b(?:readAsString(?:Sync)?|readAsLines(?:Sync)?|readAsBytes(?:Sync)?"
            r"|openRead|openSync|open)\s*\("
        ),
        temp_anchor_re=_compile(
            r"\b(?:createTemp(?:Sync)?|systemTemp|tempDir|tmpDir|temp_dir|tmp_dir)\b"
        ),
    ),
    "Gleam": DocReaderLangSpec(
        language="Gleam",
        comment_style="c_style",
        read_api_re=_compile(
            r"\b(?:simplifile\.read|simplifile\.read_bits|file\.read)\s*\("
        ),
        temp_anchor_re=_compile(
            r"\b(?:temp_dir|tmp_dir|tempDir|tmpDir|temporary)\b"
        ),
    ),
    "Elixir": DocReaderLangSpec(
        language="Elixir",
        comment_style="hash",
        read_api_re=_compile(
            r"\b(?:File\.read!|File\.read|File\.open!|File\.open|File\.stream!)\s*(?:\(|\s)"
        ),
        temp_anchor_re=_compile(
            r"\b(?:System\.tmp_dir!?|tmp_dir|temp_dir)\b"
        ),
    ),
    "Scala": DocReaderLangSpec(
        language="Scala",
        comment_style="c_style",
        read_api_re=_compile(
            r"\b(?:Source\.fromFile|Files\.readString|Files\.readAllBytes|Files\.readAllLines"
            r"|os\.read|os\.read\.lines|FileReader|FileInputStream)\s*\("
        ),
        temp_anchor_re=_compile(
            r"\b(?:createTempDirectory|createTempFile|tempDir|tmpDir|temp_dir|tmp_dir|os\.temp\.dir)\b"
        ),
    ),
    "Ruby": DocReaderLangSpec(
        language="Ruby",
        comment_style="hash",
        read_api_re=_compile(
            r"\b(?:File\.read|File\.readlines|File\.open|File\.foreach|IO\.read|IO\.readlines"
            r"|Pathname\.new)\s*(?:\(|\s)|\.(?:read|readlines|binread)\b"
        ),
        temp_anchor_re=_compile(
            r"\b(?:Dir\.mktmpdir|Tempfile|tmpdir|tmp_dir|temp_dir|tempdir)\b"
        ),
    ),
    "Lua": DocReaderLangSpec(
        language="Lua",
        comment_style="double_dash_lua",
        read_api_re=_compile(r"\b(?:io\.open|io\.lines|io\.input)\s*\("),
        temp_anchor_re=_compile(
            r"\b(?:os\.tmpname|tmp_dir|temp_dir|tmpDir|tempDir|tmpdir)\b"
        ),
    ),
    "Perl": DocReaderLangSpec(
        language="Perl",
        comment_style="hash",
        read_api_re=_compile(
            r"\b(?:open|sysopen|read_file|slurp|path)\s*(?:\(|\s)|\bPath::Tiny\b"
        ),
        temp_anchor_re=_compile(
            r"\b(?:tempdir|tempfile|File::Temp|tmp_dir|temp_dir|tmpdir)\b"
        ),
    ),
    "Bats": DocReaderLangSpec(
        language="Bats",
        comment_style="hash",
        read_api_re=_compile(
            r"(?:(?:^|[;|&(\s])(?:cat|head|tail|grep|egrep|fgrep|rg|awk|sed|wc|source)\s+"
            r"|\$\(\s*<|(?:^|[;|&(\s])<\s+)"
        ),
        temp_anchor_re=_compile(
            r"\b(?:BATS_TEST_TMPDIR|BATS_FILE_TMPDIR|BATS_RUN_TMPDIR|BATS_TMPDIR"
            r"|TMPDIR|mktemp|tmp_dir|temp_dir)\b"
        ),
    ),
    "PowerShell": DocReaderLangSpec(
        language="PowerShell",
        comment_style="powershell",
        read_api_re=_compile(
            r"\b(?:Get-Content|gc|cat|type|Import-Csv|Import-Clixml|Select-String"
            r"|File::ReadAllText|File::ReadAllLines|File::ReadAllBytes)\b"
            r"|\[(?:System\.)?IO\.File\]::ReadAll(?:Text|Lines|Bytes)\b",
            ci=True,
        ),
        temp_anchor_re=_compile(
            r"(?:TestDrive:|TestRegistry:"
            r"|\b(?:GetTempPath|New-TemporaryFile|tempDir|tmpDir|temp_dir|tmp_dir)\b)",
            ci=True,
        ),
        case_insensitive=True,
    ),
    "R": DocReaderLangSpec(
        language="R",
        comment_style="hash",
        read_api_re=_compile(
            r"\b(?:readLines|readChar|readBin|read\.table|read\.csv|read\.delim"
            r"|read_file|read_lines|scan|file)\s*\("
        ),
        temp_anchor_re=_compile(
            r"\b(?:tempdir|tempfile|local_tempdir|tmp_dir|temp_dir|tmpDir|tempDir)\b"
        ),
    ),
    "VB.NET": DocReaderLangSpec(
        language="VB.NET",
        comment_style="vb",
        read_api_re=_compile(
            r"\b(?:File\.ReadAllText(?:Async)?|File\.ReadAllLines(?:Async)?"
            r"|File\.ReadAllBytes(?:Async)?|File\.ReadLines|File\.OpenRead"
            r"|File\.OpenText|File\.Open|StreamReader|FileStream|ReadAllText)\s*\(",
            ci=True,
        ),
        temp_anchor_re=_compile(
            r"\b(?:GetTempPath|GetTempFileName|CreateTempSubdirectory"
            r"|tempDir|tmpDir|temp_dir|tmp_dir)\b",
            ci=True,
        ),
        case_insensitive=True,
    ),
    "SQL": DocReaderLangSpec(
        language="SQL",
        comment_style="double_dash_sql",
        read_api_re=_compile(
            r"\b(?:pg_read_file|pg_read_binary_file|LOAD_FILE|OPENROWSET"
            r"|BULK\s+INSERT|COPY\b[^;\n]*\bFROM)\b",
            ci=True,
        ),
        temp_anchor_re=_compile(
            r"\b(?:tmp_dir|temp_dir|tmpDir|tempDir)\b|/tmp/",
            ci=True,
        ),
        case_insensitive=True,
    ),
    "COBOL": DocReaderLangSpec(
        language="COBOL",
        comment_style="cobol",
        read_api_re=_compile(
            r"\b(?:ASSIGN\s+TO|OPEN\s+INPUT|OPEN\s+I-O)\b",
            ci=True,
        ),
        temp_anchor_re=_compile(
            r"\b(?:TMP-DIR|TEMP-DIR|TMP_DIR|TEMP_DIR|TMPDIR)\b|/tmp/",
            ci=True,
        ),
        case_insensitive=True,
    ),
    "Terraform/OpenTofu": DocReaderLangSpec(
        language="Terraform/OpenTofu",
        comment_style="hcl",
        read_api_re=_compile(r"\b(?:file|filebase64|templatefile|fileset)\s*\("),
        temp_anchor_re=_compile(r"\b(?:tmp_dir|temp_dir|tmpDir|tempDir|tmpdir)\b"),
    ),
}


def make_lexer_doc_reader_checker(
    language: str,
) -> Callable[[Path, str], list[DocReaderFinding]]:
    """Return a bound `check_doc_readers(fpath, rel_file)` callable for `language`."""
    spec = DOC_READER_SPECS[language]

    def _checker(fpath: Path, rel_file: str) -> list[DocReaderFinding]:
        return scan_lexer_doc_readers(fpath, rel_file, spec)

    return _checker
