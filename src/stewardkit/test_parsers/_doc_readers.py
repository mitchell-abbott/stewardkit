"""Universal lexer-based doc-reader test scanner across all file-I/O languages."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import errno
import os
from pathlib import Path
import re
import stat

from stewardkit.config import _is_symlink_or_junction
from stewardkit.test_parsers._c_family import _match_rust_char_literal

DOC_BASENAMES: frozenset[str] = frozenset({"README.md", "GEMINI.md", "AGENTS.md", "CLAUDE.md"})
DEFAULT_MAX_SCAN_BYTES: int = 10 * 1024 * 1024
_READ_CHUNK_BYTES: int = 65536

_UNIVERSAL_TEMP_PATH_RE = re.compile(
    r"(?:^|[\s\"'`(=,])(?:/tmp/|/var/tmp/|TestDrive:|TestRegistry:)",
    re.IGNORECASE,
)

_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_-]*)\b")
_UNQUOTED_TOKEN_RE = re.compile(r"[^\s\"'`()\[\]{},;<>|&]+")
_INTERPOLATION_EXPR_RE = re.compile(
    r"\$\{(?:(?!\$\{)[^}\n])++\}"
    r"|\$[A-Za-z_][A-Za-z0-9_]*+"
    r"|#\{(?:(?!#\{)[^}\n])++\}"
    r"|\\\((?:(?!\\\()[^)\n])++\)"
)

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
    nested_block_comments: bool = False
    raw_backtick_strings: bool = False


def read_regular_utf8_bounded(
    path: Path,
    *,
    max_bytes: int = DEFAULT_MAX_SCAN_BYTES,
    nofollow: bool = False,
) -> str:
    """Open `path` non-blocking, verify regular file via `fstat`, and decode <= `max_bytes` UTF-8."""
    nofollow_flag = getattr(os, "O_NOFOLLOW", 0) if nofollow else 0
    if nofollow and nofollow_flag == 0 and _is_symlink_or_junction(path):
        raise OSError(errno.ELOOP, "Refusing to follow symlink or junction", os.fspath(path))
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
        | nofollow_flag
    )
    fd = os.open(os.fspath(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"not a regular file: {path}")
        if st.st_size > max_bytes:
            raise OSError(f"file exceeds maximum scan size ({max_bytes} bytes)")
        chunks: list[bytes] = []
        total = 0
        while True:
            to_read = min(_READ_CHUNK_BYTES, max_bytes - total + 1)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError(f"file exceeds maximum scan size ({max_bytes} bytes)")
            chunks.append(chunk)
    finally:
        os.close(fd)
    return b"".join(chunks).decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")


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


def _match_rust_raw_string(text: str, start: int) -> tuple[int, int, int] | None:
    """Match Rust raw string `r"..."`, `r#"..."#`, `br#"..."#`, or `cr#"..."#` at `start`.

    Returns `(body_start, body_end, close_end)` where `body_end == close_end == len(text)`
    when unclosed, or `None` if `start` does not open a Rust raw string.
    """
    n = len(text)
    if start >= n:
        return None
    if start > 0 and (text[start - 1].isalnum() or text[start - 1] == "_"):
        return None
    ch = text[start]
    if ch == "r":
        p = start + 1
    elif ch in {"b", "c"} and start + 1 < n and text[start + 1] == "r":
        p = start + 2
    else:
        return None

    hash_start = p
    while p < n and text[p] == "#":
        p += 1
    if p >= n or text[p] != '"':
        return None

    hashes = p - hash_start
    body_start = p + 1
    closing = '"' + ("#" * hashes)
    end = text.find(closing, body_start)
    if end == -1:
        return body_start, n, n
    return body_start, end, end + len(closing)


def _strip_c_style(
    source: str,
    *,
    nested_block: bool = False,
    hash_comments: bool = False,
    rust_literals: bool = False,
    raw_backtick_strings: bool = False,
) -> str:
    """Strip C-style comments (`//`, `/* */`, optional `#`) while preserving exact `\\n` positions."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]

        # Rust raw strings (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`) & byte char literals (`b'"'`)
        if rust_literals and ch in {"r", "b", "c"}:
            raw = _match_rust_raw_string(source, i)
            if raw is not None:
                _body_start, _body_end, close_end = raw
                out.append(source[i:close_end])
                i = close_end
                continue
            if (
                ch == "b"
                and i + 1 < n
                and source[i + 1] == "'"
                and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_"))
            ):
                char_end = _match_rust_char_literal(source, i + 1)
                if char_end is not None:
                    out.append(source[i:char_end])
                    i = char_end
                    continue

        # Rust char literals (`'"'`, `'x'`, `'\n'`, `'\x7f'`, `'\u{...}'`) vs lifetimes (`'a`)
        if rust_literals and ch == "'":
            char_end = _match_rust_char_literal(source, i)
            if char_end is not None:
                out.append(source[i:char_end])
                i = char_end
                continue
            out.append(ch)
            i += 1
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

        # Single-quoted string/char (never cross newline; skip C++ digit separators)
        if ch == "'" and not rust_literals:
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

        # Go raw backtick string `` `...` `` (no backslash escapes; may span lines & contain `//`, `/*`, `"`)
        if raw_backtick_strings and ch == "`":
            end = source.find("`", i + 1)
            if end == -1:
                out.append(source[i:])
                break
            out.append(source[i : end + 1])
            i = end + 1
            continue

        # Backtick template string / identifier (JS/TS/Kotlin)
        if ch == "`" and not rust_literals:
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


def strip_comments_preserving_lines(
    source: str,
    style: str,
    *,
    nested_block: bool = False,
    raw_backtick_strings: bool = False,
) -> str:
    """Strip comments according to `style` while keeping exact 1-based line numbers intact."""
    if style == "c_style":
        return _strip_c_style(
            source,
            nested_block=nested_block,
            hash_comments=False,
            rust_literals=False,
            raw_backtick_strings=raw_backtick_strings,
        )
    if style == "rust_nested":
        return _strip_c_style(
            source,
            nested_block=True,
            hash_comments=False,
            rust_literals=True,
            raw_backtick_strings=False,
        )
    if style in {"php", "hcl"}:
        return _strip_c_style(
            source,
            nested_block=nested_block,
            hash_comments=True,
            rust_literals=False,
            raw_backtick_strings=False,
        )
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


def _extract_quoted_strings(
    text: str,
    *,
    style: str = "c_style",
    raw_backtick_strings: bool = False,
) -> list[str]:
    """Extract single-, double-, and backtick-quoted string contents from `text` in linear time."""
    strings: list[str] = []
    i = 0
    n = len(text)
    is_rust = style == "rust_nested"
    while i < n:
        ch = text[i]
        if is_rust and ch in {"r", "b", "c"}:
            raw = _match_rust_raw_string(text, i)
            if raw is not None:
                body_start, body_end, close_end = raw
                strings.append(text[body_start:body_end])
                i = close_end
                continue
            if (
                ch == "b"
                and i + 1 < n
                and text[i + 1] == "'"
                and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"))
            ):
                char_end = _match_rust_char_literal(text, i + 1)
                if char_end is not None:
                    i = char_end
                    continue
        if is_rust and ch == "'":
            char_end = _match_rust_char_literal(text, i)
            if char_end is not None:
                i = char_end
                continue
            i += 1
            continue
        if raw_backtick_strings and ch == "`":
            end = text.find("`", i + 1)
            if end == -1:
                strings.append(text[i + 1 :])
                break
            strings.append(text[i + 1 : end])
            i = end + 1
            continue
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


def _mask_quoted_strings(
    text: str,
    *,
    style: str = "c_style",
    raw_backtick_strings: bool = False,
) -> str:
    """Replace interiors of quoted string literals with spaces in O(len(text)) time.

    Preserves delimiters, newline characters inside multi-line literals, and exact character
    offsets so regex match spans on the masked string map 1:1 onto `text`.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    is_rust = style == "rust_nested"
    is_ps = style == "powershell"
    is_lua = style == "double_dash_lua"
    is_doubled = style in {"double_dash_sql", "vb", "cobol"}
    is_hash = style == "hash"
    no_close_double = -1
    no_close_single = -1
    no_close_backtick = -1

    def _mask_interior(segment: str) -> str:
        if "\n" not in segment:
            return " " * len(segment)
        return "".join("\n" if ch == "\n" else " " for ch in segment)

    while i < n:
        ch = text[i]

        # Rust raw strings (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`) & byte char literals (`b'"'`)
        if is_rust and ch in {"r", "b", "c"}:
            raw = _match_rust_raw_string(text, i)
            if raw is not None:
                _body_start, _body_end, close_end = raw
                out.append(_mask_interior(text[i:close_end]))
                i = close_end
                continue
            if (
                ch == "b"
                and i + 1 < n
                and text[i + 1] == "'"
                and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"))
            ):
                char_end = _match_rust_char_literal(text, i + 1)
                if char_end is not None:
                    out.append(" " * (char_end - i))
                    i = char_end
                    continue

        # Lua long-bracket strings [===[ ... ]===]
        if is_lua and ch == "[":
            lb = _match_lua_long_bracket(text, i)
            if lb is not None:
                body_start, eq_count = lb
                closing = "]" + ("=" * eq_count) + "]"
                end = text.find(closing, body_start)
                if end == -1:
                    out.append(text[i:body_start])
                    out.append(_mask_interior(text[body_start:]))
                    break
                out.append(text[i:body_start])
                out.append(_mask_interior(text[body_start:end]))
                out.append(closing)
                i = end + len(closing)
                continue

        # Rust char literals `'x'`, `'"'`, `'\n'`, `'\x7f'`, `'\u{...}'` (skip lifetimes like `'a`)
        if is_rust and ch == "'":
            char_end = _match_rust_char_literal(text, i)
            if char_end is not None:
                out.append("'")
                out.append(" " * (char_end - i - 2))
                out.append("'")
                i = char_end
                continue
            out.append(ch)
            i += 1
            continue

        # Double-quoted strings
        if ch == '"':
            if not is_doubled and i < no_close_double:
                out.append(ch)
                i += 1
                continue
            j = i + 1
            closed = False
            while j < n:
                c = text[j]
                if c == "\n":
                    break
                if is_ps and c == "`" and j + 1 < n and text[j + 1] != "\n":
                    j += 2
                    continue
                if is_doubled and c == '"':
                    if j + 1 < n and text[j + 1] == '"':
                        j += 2
                        continue
                    closed = True
                    break
                if not is_ps and not is_doubled and c == "\\" and j + 1 < n and text[j + 1] != "\n":
                    j += 2
                    continue
                if c == '"':
                    closed = True
                    break
                j += 1
            if closed:
                out.append('"')
                out.append(" " * (j - i - 1))
                out.append('"')
                i = j + 1
            else:
                if not is_doubled and j > no_close_double:
                    no_close_double = j
                out.append(ch)
                i += 1
            continue

        # Single-quoted strings (skip C++ digit separators like 1'000; VB `'` is comment)
        if ch == "'" and style != "vb":
            if not is_doubled and not is_ps and not is_hash and not is_lua:
                if i > 0 and text[i - 1].isalnum():
                    out.append(ch)
                    i += 1
                    continue
            if not (is_doubled or is_ps) and i < no_close_single:
                out.append(ch)
                i += 1
                continue
            j = i + 1
            closed = False
            while j < n:
                c = text[j]
                if c == "\n" and style != "double_dash_sql":
                    break
                if (is_doubled or is_ps) and c == "'":
                    if j + 1 < n and text[j + 1] == "'":
                        j += 2
                        continue
                    closed = True
                    break
                if not is_doubled and not is_ps and not is_hash and c == "\\" and j + 1 < n and text[j + 1] != "\n":
                    j += 2
                    continue
                if c == "'":
                    closed = True
                    break
                j += 1
            if closed:
                out.append("'")
                out.append(_mask_interior(text[i + 1 : j]))
                out.append("'")
                i = j + 1
            else:
                if not (is_doubled or is_ps) and j > no_close_single:
                    no_close_single = j
                out.append(ch)
                i += 1
            continue

        # Backtick template/raw strings (JS/TS/Go/hash; NOT PowerShell escape char)
        if ch == "`" and not is_rust and not is_ps and not is_doubled and not is_lua:
            if i < no_close_backtick:
                out.append(ch)
                i += 1
                continue
            j = i + 1
            closed = False
            while j < n:
                c = text[j]
                if not raw_backtick_strings and c == "\\" and j + 1 < n:
                    j += 2
                    continue
                if c == "`":
                    closed = True
                    break
                j += 1
            if closed:
                out.append("`")
                out.append(_mask_interior(text[i + 1 : j]))
                out.append("`")
                i = j + 1
            else:
                if j > no_close_backtick:
                    no_close_backtick = j
                out.append(ch)
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _extract_doc_refs_from_text(
    text: str,
    *,
    masked_text: str | None = None,
    style: str = "c_style",
    raw_backtick_strings: bool = False,
) -> list[str]:
    """Return deduplicated candidate repo doc refs appearing in string literals or unquoted tokens."""
    refs: list[str] = []
    seen: set[str] = set()

    def _add(ref: str) -> None:
        if ref not in seen:
            seen.add(ref)
            refs.append(ref)

    quoted = _extract_quoted_strings(
        text,
        style=style,
        raw_backtick_strings=raw_backtick_strings,
    )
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

    # Scan unquoted path tokens ONLY on quote-masked code text (excludes quoted English prose)
    unquoted_source = (
        masked_text
        if masked_text is not None
        else _mask_quoted_strings(text, style=style, raw_backtick_strings=raw_backtick_strings)
    )
    for m in _UNQUOTED_TOKEN_RE.finditer(unquoted_source):
        tok = m.group(0)
        if ".md" in tok and looks_like_doc_ref(tok):
            _add(tok)

    return refs


_COMPOUND_ASSIGN_PREV: frozenset[str] = frozenset(
    {"=", "!", "<", ">", "+", "-", "*", "/", "%", "&", "|", "^", "~", ".", "?"}
)


def _find_assignment_split_index(masked_line: str) -> tuple[int, int] | None:
    """Return `(op_start, op_end)` of the first assignment operator (`=`, `:=`, `<-`) in `masked_line`."""
    i = 0
    n = len(masked_line)
    while i < n:
        ch = masked_line[i]
        if ch == ":" and i + 1 < n and masked_line[i + 1] == "=":
            return i, i + 2
        if ch == "<" and i + 1 < n and masked_line[i + 1] == "-":
            return i, i + 2
        if ch == "=":
            prev_ch = masked_line[i - 1] if i > 0 else ""
            next_ch = masked_line[i + 1] if i + 1 < n else ""
            if (
                prev_ch not in _COMPOUND_ASSIGN_PREV
                and next_ch not in {"=", ">"}
                and not (prev_ch == "[" and next_ch == "[")
                and not (prev_ch == "]" and next_ch == "]")
            ):
                return i, i + 1
        i += 1
    return None


_COBOL_VALUE_RE = re.compile(
    r"^\s*+\d++\s++([A-Za-z][A-Za-z0-9-]*+)\s++[^\n]*?\bVALUE\s++(.+)$",
    re.IGNORECASE,
)


def _extract_binding(
    line: str,
    masked_line: str,
    spec: DocReaderLangSpec,
    assign_idx: tuple[int, int] | None,
) -> tuple[str, str, str] | None:
    """Extract `(var_name, rhs, masked_rhs)` from a single-target declaration/assignment line, or `None`."""
    if spec.comment_style == "cobol":
        cm = _COBOL_VALUE_RE.match(masked_line)
        if cm:
            rhs_start, rhs_end = cm.span(2)
            return cm.group(1), line[rhs_start:rhs_end], masked_line[rhs_start:rhs_end]

    if assign_idx is None:
        return None
    op_start, op_end = assign_idx
    lhs = masked_line[:op_start]
    rhs = line[op_end:]
    masked_rhs = masked_line[op_end:]
    if "(" in lhs or ")" in lhs or "," in lhs:
        return None
    # Strip type annotations like `let doc: PathBuf`, `val doc: String`, or `let doc: &'a str`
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
    if var_name == "_" or var_name.lower() in _NON_BINDING_KEYWORDS:
        return None
    return var_name, rhs, masked_rhs


def _normalize_var(name: str, case_insensitive: bool) -> str:
    return name.lower() if case_insensitive else name


def _text_uses_temp(
    text: str,
    spec: DocReaderLangSpec,
    temp_vars: set[str],
    *,
    masked_text: str | None = None,
) -> bool:
    if _UNIVERSAL_TEMP_PATH_RE.search(text):
        return True
    code_text = (
        masked_text
        if masked_text is not None
        else _mask_quoted_strings(
            text,
            style=spec.comment_style,
            raw_backtick_strings=spec.raw_backtick_strings,
        )
    )
    if spec.temp_anchor_re.search(code_text):
        return True
    if temp_vars:
        for m in _IDENT_RE.finditer(code_text):
            key = _normalize_var(m.group(1), spec.case_insensitive)
            if key in temp_vars:
                return True
    # Also inspect explicit string interpolation expressions (e.g., `$dir`, `${var.tmp_dir}`, `#{tmpdir}`)
    for quoted_val in _extract_quoted_strings(
        text,
        style=spec.comment_style,
        raw_backtick_strings=spec.raw_backtick_strings,
    ):
        if "$" not in quoted_val and "#{" not in quoted_val and "\\(" not in quoted_val:
            continue
        for interp in _INTERPOLATION_EXPR_RE.finditer(quoted_val):
            expr = interp.group(0)
            if spec.temp_anchor_re.search(expr):
                return True
            if temp_vars:
                for m in _IDENT_RE.finditer(expr):
                    key = _normalize_var(m.group(1), spec.case_insensitive)
                    if key in temp_vars:
                        return True
    return False


def _find_call_start(masked_line: str, api_start: int, min_start: int) -> int:
    """Return the start of the call expression (including dot-receiver chain if any) >= `min_start`."""
    pos = max(api_start, min_start)
    if pos < len(masked_line) and masked_line[pos] == ".":
        pass
    else:
        scan = pos
        while scan > min_start and masked_line[scan - 1].isspace():
            scan -= 1
        if scan <= min_start or masked_line[scan - 1] != ".":
            return pos
        pos = scan

    while pos > min_start:
        ch = masked_line[pos - 1]
        if ch.isalnum() or ch in {"_", ".", "?", "!"}:
            pos -= 1
            continue
        if ch in {")", "]"}:
            close_ch = ch
            open_ch = "(" if close_ch == ")" else "["
            depth = 1
            j = pos - 2
            while j >= min_start and depth > 0:
                c = masked_line[j]
                if c == close_ch:
                    depth += 1
                elif c == open_ch:
                    depth -= 1
                j -= 1
            if depth == 0:
                pos = j + 1
                continue
            break
        break
    return pos


def scan_lexer_doc_readers(
    fpath: Path,
    rel_file: str,
    spec: DocReaderLangSpec,
) -> list[DocReaderFinding]:
    """Scan one non-Python file-I/O test file for repository Markdown doc reads."""
    source = read_regular_utf8_bounded(fpath)
    stripped = strip_comments_preserving_lines(
        source,
        spec.comment_style,
        nested_block=spec.nested_block_comments,
        raw_backtick_strings=spec.raw_backtick_strings,
    )
    lines = stripped.split("\n")

    temp_vars: set[str] = set()
    doc_vars: dict[str, str] = {}
    findings: list[DocReaderFinding] = []
    seen: set[tuple[int, str]] = set()

    total = len(lines)
    for idx, line in enumerate(lines):
        if not line.strip():
            continue

        masked_line = _mask_quoted_strings(
            line,
            style=spec.comment_style,
            raw_backtick_strings=spec.raw_backtick_strings,
        )
        assign_idx = _find_assignment_split_index(masked_line)
        binding = _extract_binding(line, masked_line, spec, assign_idx)

        # 1. Check file-reading APIs FIRST against pre-assignment temp_vars/doc_vars
        #    (and up to 2 continuation lines if parens stay open) so self-shadowing
        #    like `let doc = read_to_string(doc)` sees the prior binding before Step 2 updates it.
        api_match = spec.read_api_re.search(masked_line)
        if api_match is not None:
            min_start = (
                assign_idx[1]
                if assign_idx is not None and assign_idx[0] <= api_match.start()
                else 0
            )
            call_start = _find_call_start(masked_line, api_match.start(), min_start)

            window = line[call_start:]
            masked_window = masked_line[call_start:]
            if masked_window.count("(") > masked_window.count(")"):
                depth = masked_window.count("(") - masked_window.count(")")
                parts = [window]
                masked_parts = [masked_window]
                for lookahead in range(idx + 1, min(idx + 3, total)):
                    nxt = lines[lookahead]
                    masked_nxt = _mask_quoted_strings(
                        nxt,
                        style=spec.comment_style,
                        raw_backtick_strings=spec.raw_backtick_strings,
                    )
                    parts.append(nxt)
                    masked_parts.append(masked_nxt)
                    depth += masked_nxt.count("(") - masked_nxt.count(")")
                    if depth <= 0:
                        break
                window = " ".join(parts)
                masked_window = " ".join(masked_parts)

            if not _text_uses_temp(window, spec, temp_vars, masked_text=masked_window):
                matched_refs = _extract_doc_refs_from_text(
                    window,
                    masked_text=masked_window,
                    style=spec.comment_style,
                    raw_backtick_strings=spec.raw_backtick_strings,
                )
                if not matched_refs and doc_vars:
                    for m in _IDENT_RE.finditer(masked_window):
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

        # 2. Track variable bindings (temp-anchored vars vs repo-doc vars) for subsequent lines
        if binding is not None:
            raw_var, rhs, masked_rhs = binding
            var_key = _normalize_var(raw_var, spec.case_insensitive)
            if spec.read_api_re.search(masked_rhs):
                # File-read output is content/status, never a temp-dir or doc-path anchor
                temp_vars.discard(var_key)
                doc_vars.pop(var_key, None)
            elif _text_uses_temp(rhs, spec, temp_vars, masked_text=masked_rhs):
                temp_vars.add(var_key)
                doc_vars.pop(var_key, None)
            else:
                rhs_refs = _extract_doc_refs_from_text(
                    rhs,
                    masked_text=masked_rhs,
                    style=spec.comment_style,
                    raw_backtick_strings=spec.raw_backtick_strings,
                )
                if rhs_refs:
                    doc_vars[var_key] = rhs_refs[0]
                    temp_vars.discard(var_key)
                else:
                    # Check if RHS copies an existing doc var (code identifiers only)
                    copied_ref: str | None = None
                    for m in _IDENT_RE.finditer(masked_rhs):
                        rk = _normalize_var(m.group(1), spec.case_insensitive)
                        if rk in doc_vars:
                            copied_ref = doc_vars[rk]
                            break
                    if copied_ref is not None:
                        doc_vars[var_key] = copied_ref
                        temp_vars.discard(var_key)
                    else:
                        temp_vars.discard(var_key)
                        doc_vars.pop(var_key, None)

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
        raw_backtick_strings=True,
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
        nested_block_comments=True,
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
        nested_block_comments=True,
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
        nested_block_comments=True,
    ),
    "PHP": DocReaderLangSpec(
        language="PHP",
        comment_style="php",
        read_api_re=_compile(
            r"(?<![$>])\b(?:file_get_contents|fopen|readfile|file|SplFileObject)\s*\("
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
            r"(?<![$@%&.>])\b(?:open|sysopen|read_file|slurp)\s*(?:\(|\s)"
            r"|(?<![$@%&.>])\bpath\s*\("
            r"|\bPath::Tiny->"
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
            r"(?<![$.-])\b(?:Get-Content|Import-Csv|Import-Clixml|Select-String"
            r"|File::ReadAllText|File::ReadAllLines|File::ReadAllBytes)\b"
            r"|\[(?:System\.)?IO\.File\]::Read(?:AllText|AllLines|AllBytes)\b"
            r"|(?:^|[;|&({=])\s*(?:gc|cat|type)\s++(?!=)",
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
            r"|BULK\s++INSERT|COPY\b(?:(?!\b(?:COPY|FROM)\b)[^;\n])*+\bFROM)\b",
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
            r"\b(?:ASSIGN\s++TO|OPEN\s++INPUT|OPEN\s++I-O)\b",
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
