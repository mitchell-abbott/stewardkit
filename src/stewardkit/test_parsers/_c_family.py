"""Shared pure-stdlib C-family tokenizer and token-stream helpers."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import NamedTuple


@dataclass(frozen=True)
class DiscoveredFileTests:
    """Statically discovered tests in a single test file."""

    literal_tests: list[str]
    dynamic_count: int = 0
    parse_error: str | None = None


class Token(NamedTuple):
    """Single lexical token emitted by `tokenize_c_family`."""

    kind: str
    value: str
    line: int


@dataclass(frozen=True)
class LexerConfig:
    """Syntax flags controlling C-family lexical rules."""

    nested_block_comments: bool = False
    block_comments: bool = True
    hash_line_comments: bool = False
    emit_docblocks: bool = False
    single_quote_strings: bool = True
    rust_char_and_lifetimes: bool = False
    backtick_raw_strings: bool = False
    backtick_identifiers: bool = False
    rust_raw_strings: bool = False
    csharp_verbatim_strings: bool = False
    triple_quote_strings: bool = False
    triple_quote_raw: bool = False
    csharp_raw_strings: bool = False
    swift_extended_strings: bool = False
    php_heredoc: bool = False
    allow_dollar_ident: bool = False
    csharp_interpolated_strings: bool = False
    kotlin_interpolated_strings: bool = False
    swift_interpolated_strings: bool = False
    php_interpolated_strings: bool = False
    php_single_quote_escapes: bool = False
    zig_multiline_strings: bool = False
    cpp_raw_strings: bool = False
    c_preprocessor_diagnostics: bool = False
    dart_strings: bool = False
    scala_strings: bool = False


_C_ESCAPES = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "\\": "\\",
    '"': '"',
    "'": "'",
    "0": "\0",
}


def decode_c_string(raw: str) -> str:
    """Decode common backslash escape sequences inside a string literal."""
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            out.append(_C_ESCAPES.get(nxt, nxt))
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _match_rust_char_literal(source: str, start: int) -> int | None:
    """Return index immediately after a Rust char literal at `start`, or `None` if it is a lifetime."""
    n = len(source)
    if start >= n or source[start] != "'":
        return None
    if start + 2 >= n:
        return None
    nxt = source[start + 1]
    if nxt in {"'", "\n", "\r"}:
        return None
    if nxt != "\\":
        return start + 3 if source[start + 2] == "'" else None

    # Escaped char literal: '\n', '\'', '\\', '\x7f', '\u{1F600}'
    esc = source[start + 2]
    if esc == "x":
        if start + 5 < n and source[start + 5] == "'":
            return start + 6
        return None
    if esc == "u" and start + 3 < n and source[start + 3] == "{":
        j = start + 4
        while j < n and source[j] not in {"}", "\n", "\r"} and j - start <= 16:
            j += 1
        if j < n and source[j] == "}" and j + 1 < n and source[j + 1] == "'":
            return j + 2
        return None
    if esc == "u" and start + 7 < n and source[start + 7] == "'":
        if all(c in "0123456789abcdefABCDEF" for c in source[start + 3 : start + 7]):
            return start + 8
    if start + 3 < n and source[start + 3] == "'":
        return start + 4
    return None


def _try_rust_raw_string(source: str, start: int) -> tuple[int, str, int] | None:
    """Match Rust `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#` raw strings."""
    n = len(source)
    if source.startswith(("br", "cr"), start):
        p = start + 2
    elif source[start] == "r":
        p = start + 1
    else:
        return None

    hash_start = p
    while p < n and source[p] == "#":
        p += 1
    if p >= n or source[p] != '"':
        return None

    hashes = p - hash_start
    closing = '"' + ("#" * hashes)
    body_start = p + 1
    end = source.find(closing, body_start)
    if end == -1:
        body = source[body_start:]
        return n, body, body.count("\n")
    body = source[body_start:end]
    return end + len(closing), body, body.count("\n")


def _try_php_heredoc(source: str, start: int) -> tuple[int, str, int, bool] | None:
    """Match PHP `<<<EOF ... EOF`, `<<<'EOF' ... EOF`, `<<<\"EOF\" ... EOF` blocks."""
    n = len(source)
    if not source.startswith("<<<", start):
        return None
    p = start + 3
    while p < n and source[p] in {" ", "\t"}:
        p += 1
    if p >= n:
        return None

    quote = ""
    if source[p] in {"'", '"'}:
        quote = source[p]
        p += 1

    label_start = p
    if p >= n or not (source[p].isalpha() or source[p] == "_"):
        return None
    p += 1
    while p < n and (source[p].isalnum() or source[p] == "_"):
        p += 1
    label = source[label_start:p]

    if quote:
        if p >= n or source[p] != quote:
            return None
        p += 1
    if p < n and source[p] == "\r":
        p += 1
    if p >= n or source[p] != "\n":
        return None

    body_start = p + 1
    lines_added = 1
    cur = body_start
    while cur < n:
        nl = source.find("\n", cur)
        line_end = n if nl == -1 else nl
        raw_line = source[cur:line_end].rstrip("\r")
        stripped = raw_line.lstrip(" \t")
        if stripped.startswith(label):
            after_label = stripped[len(label) :]
            if not after_label or not (after_label[0].isalnum() or after_label[0] == "_"):
                indent_len = len(raw_line) - len(stripped)
                close_pos = cur + indent_len + len(label)
                body = source[body_start:cur]
                if body.endswith("\r\n"):
                    body = body[:-2]
                elif body.endswith("\n"):
                    body = body[:-1]
                is_nowdoc = quote == "'"
                return close_pos, body, lines_added, is_nowdoc
        if nl == -1:
            body = source[body_start:n]
            return n, body, lines_added, quote == "'"
        lines_added += 1
        cur = nl + 1

    body = source[body_start:n]
    return n, body, lines_added, quote == "'"


def _has_php_interpolation(raw: str) -> bool:
    """Return True if a PHP double-quoted string/heredoc contains unescaped `$var` or `{$...}`."""
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "$" and i + 1 < n and (raw[i + 1].isalpha() or raw[i + 1] in {"_", "{"}):
            return True
        if ch == "{" and i + 1 < n and raw[i + 1] == "$":
            return True
        i += 1
    return False


def _decode_php_single_string(raw: str) -> str:
    """Decode PHP single-quoted string escapes (`\\'` -> `'`, `\\\\` -> `\\`; all others stay literal)."""
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == "\\" and i + 1 < n and raw[i + 1] in {"'", "\\"}:
            out.append(raw[i + 1])
            i += 2
            continue
        out.append(raw[i])
        i += 1
    return "".join(out)


def _scan_php_single_quote(source: str, start: int) -> tuple[int, str, int]:
    """Scan a PHP single-quoted string where only `\\'` and `\\\\` are escape sequences."""
    n = len(source)
    j = start + 1
    newlines = 0
    while j < n:
        c = source[j]
        if c == "\\" and j + 1 < n and source[j + 1] in {"'", "\\"}:
            j += 2
            continue
        if c == "'":
            return j + 1, _decode_php_single_string(source[start + 1 : j]), newlines
        if c == "\n":
            newlines += 1
        j += 1
    return n, _decode_php_single_string(source[start + 1 : n]), newlines


def _scan_escaped_quote(source: str, start: int, quote: str) -> tuple[int, str, int]:
    """Scan a backslash-escaped single- or double-quoted string starting at `start`."""
    n = len(source)
    j = start + 1
    newlines = 0
    while j < n:
        c = source[j]
        if c == "\\":
            if j + 1 < n and source[j + 1] == "\n":
                newlines += 1
            j += 2
            continue
        if c == quote:
            return j + 1, source[start + 1 : j], newlines
        if c == "\n":
            newlines += 1
        j += 1
    return n, source[start + 1 : n], newlines


def _scan_swift_extended_string(
    source: str,
    start: int,
    cfg: LexerConfig,
) -> tuple[int, str, int] | None:
    """Scan Swift extended string literals `#"..."#`, `#\"\"\"...\"\"\"#`, `##"..."##`."""
    n = len(source)
    p = start
    while p < n and source[p] == "#":
        p += 1
    hashes = p - start
    if hashes == 0 or p >= n or source[p] != '"':
        return None

    esc_prefix = "\\" + ("#" * hashes)
    interp_prefix = esc_prefix + "("
    if source.startswith('"""', p):
        closing = '"""' + ("#" * hashes)
        j = p + 3
        newlines = 0
        while j < n:
            if cfg.swift_interpolated_strings and source.startswith(interp_prefix, j):
                j, added = _scan_interpolation_expr(source, j + len(interp_prefix), "(", ")", cfg)
                newlines += added
                continue
            if source.startswith(esc_prefix, j):
                if j + len(esc_prefix) < n and source[j + len(esc_prefix)] == "\n":
                    newlines += 1
                j += len(esc_prefix) + 1
                continue
            if source.startswith(closing, j):
                return j + len(closing), source[p + 3 : j], newlines
            if source[j] == "\n":
                newlines += 1
            j += 1
        return n, source[p + 3 :], newlines

    closing = '"' + ("#" * hashes)
    j = p + 1
    newlines = 0
    while j < n:
        if cfg.swift_interpolated_strings and source.startswith(interp_prefix, j):
            j, added = _scan_interpolation_expr(source, j + len(interp_prefix), "(", ")", cfg)
            newlines += added
            continue
        if source.startswith(esc_prefix, j):
            if j + len(esc_prefix) < n and source[j + len(esc_prefix)] == "\n":
                newlines += 1
            j += len(esc_prefix) + 1
            continue
        if source.startswith(closing, j):
            return j + len(closing), source[p + 1 : j], newlines
        if source[j] == "\n":
            return j + 1, source[p + 1 : j], newlines + 1
        j += 1
    return n, source[p + 1 :], newlines


def _scan_csharp_raw_string(
    source: str,
    start: int,
    cfg: LexerConfig,
) -> tuple[int, str, int] | None:
    """Scan C# 11+ raw string literals `\"\"\"...\"\"\"`, `$\"\"\"...\"\"\"`, `$$\"\"\"...\"\"\"`."""
    n = len(source)
    p = start
    while p < n and source[p] == "$":
        p += 1
    dollar_count = p - start
    q_start = p
    while p < n and source[p] == '"':
        p += 1
    q_count = p - q_start
    if q_count < 3:
        return None

    closing = '"' * q_count
    if dollar_count == 0 or not cfg.csharp_interpolated_strings:
        end = source.find(closing, p)
        if end == -1:
            body = source[p:]
            return n, body, body.count("\n")
        body = source[p:end]
        return end + q_count, body, body.count("\n")

    j = p
    newlines = 0
    while j < n:
        if source.startswith(closing, j):
            return j + q_count, source[p:j], newlines
        if source[j] == "{":
            brace_end = j
            while brace_end < n and source[brace_end] == "{":
                brace_end += 1
            run_len = brace_end - j
            if run_len >= dollar_count:
                j, added = _scan_interpolation_expr(
                    source,
                    brace_end,
                    "{",
                    "}",
                    cfg,
                    initial_depth=dollar_count,
                )
                newlines += added
                continue
            j = brace_end
            continue
        if source[j] == "\n":
            newlines += 1
        j += 1
    return n, source[p:], newlines


def _scan_csharp_verbatim_string(
    source: str,
    start: int,
    cfg: LexerConfig,
) -> tuple[int, str, int] | None:
    """Scan C# verbatim strings `@"..."`, `$@"..."`, `@$"..."` (with interpolation when prefixed by `$`)."""
    is_interpolated = False
    if source.startswith('@"', start):
        quote_pos = start + 1
    elif source.startswith(('$@"', '@$"'), start):
        quote_pos = start + 2
        is_interpolated = cfg.csharp_interpolated_strings
    else:
        return None

    n = len(source)
    j = quote_pos + 1
    newlines = 0
    out_chars: list[str] = []
    while j < n:
        c = source[j]
        if c == '"':
            if j + 1 < n and source[j + 1] == '"':
                out_chars.append('"')
                j += 2
                continue
            return j + 1, "".join(out_chars), newlines
        if is_interpolated and c == "{":
            if j + 1 < n and source[j + 1] == "{":
                out_chars.append("{{")
                j += 2
                continue
            expr_end, added = _scan_interpolation_expr(source, j + 1, "{", "}", cfg)
            out_chars.append(source[j:expr_end])
            newlines += added
            j = expr_end
            continue
        if is_interpolated and c == "}" and j + 1 < n and source[j + 1] == "}":
            out_chars.append("}}")
            j += 2
            continue
        if c == "\n":
            newlines += 1
        out_chars.append(c)
        j += 1
    return n, "".join(out_chars), newlines


def _scan_csharp_interpolated_string(
    source: str,
    start: int,
    cfg: LexerConfig,
) -> tuple[int, str, int] | None:
    """Scan C# interpolated double-quoted strings `$"..."` with nested `{...}` expression handling."""
    if not source.startswith('$"', start) or source.startswith('$"""', start):
        return None
    n = len(source)
    j = start + 2
    newlines = 0
    while j < n:
        c = source[j]
        if c == "\\":
            if j + 1 < n and source[j + 1] == "\n":
                newlines += 1
            j += 2
            continue
        if c == '"':
            return j + 1, source[start + 2 : j], newlines
        if c == "{":
            if j + 1 < n and source[j + 1] == "{":
                j += 2
                continue
            j, added = _scan_interpolation_expr(source, j + 1, "{", "}", cfg)
            newlines += added
            continue
        if c == "}" and j + 1 < n and source[j + 1] == "}":
            j += 2
            continue
        if c == "\n":
            newlines += 1
        j += 1
    return n, source[start + 2 :], newlines


def _scan_triple_quote_string(
    source: str,
    start: int,
    cfg: LexerConfig,
) -> tuple[int, str, int] | None:
    """Scan Java/Kotlin/Swift `\"\"\"...\"\"\"` multiline strings (with trailing quotes & interpolation)."""
    if not source.startswith('"""', start):
        return None
    n = len(source)
    j = start + 3
    newlines = 0

    if cfg.triple_quote_raw:
        while j < n:
            if cfg.kotlin_interpolated_strings and source.startswith("${", j):
                j, added = _scan_interpolation_expr(source, j + 2, "{", "}", cfg)
                newlines += added
                continue
            if source.startswith('"""', j):
                run_end = j + 3
                while run_end < n and source[run_end] == '"':
                    run_end += 1
                return run_end, source[start + 3 : run_end - 3], newlines
            if source[j] == "\n":
                newlines += 1
            j += 1
        return n, source[start + 3 :], newlines

    while j < n:
        c = source[j]
        if cfg.swift_interpolated_strings and c == "\\" and j + 1 < n and source[j + 1] == "(":
            j, added = _scan_interpolation_expr(source, j + 2, "(", ")", cfg)
            newlines += added
            continue
        if c == "\\":
            if j + 1 < n and source[j + 1] == "\n":
                newlines += 1
            j += 2
            continue
        if source.startswith('"""', j):
            return j + 3, source[start + 3 : j], newlines
        if c == "\n":
            newlines += 1
        j += 1
    return n, source[start + 3 :], newlines


def _scan_double_quoted_string(
    source: str,
    start: int,
    cfg: LexerConfig,
) -> tuple[int, str, int, bool]:
    """Scan a double-quoted string with optional Kotlin/Swift/PHP interpolation handling."""
    if not (
        cfg.kotlin_interpolated_strings
        or cfg.swift_interpolated_strings
        or cfg.php_interpolated_strings
    ):
        end_pos, raw_body, nl_count = _scan_escaped_quote(source, start, '"')
        is_php_dyn = cfg.php_heredoc and _has_php_interpolation(raw_body)
        return end_pos, raw_body, nl_count, is_php_dyn

    n = len(source)
    j = start + 1
    newlines = 0
    has_php_interp = False

    while j < n:
        c = source[j]
        if cfg.swift_interpolated_strings and c == "\\" and j + 1 < n and source[j + 1] == "(":
            j, added = _scan_interpolation_expr(source, j + 2, "(", ")", cfg)
            newlines += added
            continue
        if c == "\\":
            if j + 1 < n and source[j + 1] == "\n":
                newlines += 1
            j += 2
            continue
        if c == '"':
            return j + 1, source[start + 1 : j], newlines, has_php_interp
        if cfg.kotlin_interpolated_strings and c == "$" and j + 1 < n and source[j + 1] == "{":
            j, added = _scan_interpolation_expr(source, j + 2, "{", "}", cfg)
            newlines += added
            continue
        if cfg.php_interpolated_strings:
            if c == "{" and j + 1 < n and source[j + 1] == "$":
                has_php_interp = True
                j, added = _scan_interpolation_expr(source, j + 1, "{", "}", cfg)
                newlines += added
                continue
            if c == "$" and j + 1 < n and source[j + 1] == "{":
                has_php_interp = True
                j, added = _scan_interpolation_expr(source, j + 2, "{", "}", cfg)
                newlines += added
                continue
            if c == "$" and j + 1 < n and (source[j + 1].isalpha() or source[j + 1] == "_"):
                has_php_interp = True
                j += 1
                continue
        if c == "\n":
            newlines += 1
        j += 1

    return n, source[start + 1 : n], newlines, has_php_interp


def _try_cpp_raw_string(source: str, start: int) -> tuple[int, str, int] | None:
    """Match C++ raw strings `R\"delim(...)delim\"` (plus `u8R\"`, `uR\"`, `UR\"`, `LR\"`)."""
    n = len(source)
    quote_pos: int | None = None
    for prefix in ('u8R"', 'uR"', 'UR"', 'LR"', 'R"'):
        if source.startswith(prefix, start):
            quote_pos = start + len(prefix) - 1
            break
    if quote_pos is None:
        return None

    p = quote_pos + 1
    delim_start = p
    while p < n and source[p] != "(":
        c = source[p]
        if c.isspace() or c in {")", "\\"} or (p - delim_start) > 16:
            return None
        p += 1
    if p >= n or source[p] != "(":
        return None

    delim = source[delim_start:p]
    closing = ")" + delim + '"'
    body_start = p + 1
    end = source.find(closing, body_start)
    if end == -1:
        body = source[body_start:]
        return n, body, body.count("\n")
    body = source[body_start:end]
    return end + len(closing), body, body.count("\n")


def _scan_dart_string(
    source: str,
    start: int,
    cfg: LexerConfig,
) -> tuple[int, str, str, int] | None:
    """Scan Dart raw/triple/single/double strings with `${...}` and `$ident` interpolation.

    Returns `(end_pos, token_kind, value, newlines_added)` or `None`.
    """
    n = len(source)
    ch = source[start]

    # Raw strings: `r'''...'''`, `r\"\"\"...\"\"\"`, `r'...'`, `r\"...\"`
    if ch == "r" and start + 1 < n and source[start + 1] in {"'", '"'}:
        q = source[start + 1]
        triple = q * 3
        if source.startswith(triple, start + 1):
            body_start = start + 4
            end = source.find(triple, body_start)
            if end == -1:
                body = source[body_start:]
                return n, "RAW_STRING", body, body.count("\n")
            run_end = end + 3
            while run_end < n and source[run_end] == q:
                run_end += 1
            body = source[body_start : run_end - 3]
            return run_end, "RAW_STRING", body, body.count("\n")
        body_start = start + 2
        j = body_start
        while j < n and source[j] != q and source[j] != "\n":
            j += 1
        if j < n and source[j] == q:
            return j + 1, "RAW_STRING", source[body_start:j], 0
        if j < n and source[j] == "\n":
            return j + 1, "RAW_STRING", source[body_start:j], 1
        return n, "RAW_STRING", source[body_start:n], 0

    if ch not in {"'", '"'}:
        return None

    q = ch
    triple = q * 3
    is_triple = source.startswith(triple, start)
    body_start = start + (3 if is_triple else 1)
    j = body_start
    newlines = 0
    is_dynamic = False

    while j < n:
        c = source[j]
        if c == "\\":
            if j + 1 < n and source[j + 1] == "\n":
                newlines += 1
            j += 2
            continue
        if is_triple and source.startswith(triple, j):
            run_end = j + 3
            while run_end < n and source[run_end] == q:
                run_end += 1
            raw_body = source[body_start : run_end - 3]
            if is_dynamic:
                return run_end, "TEMPLATE_DYNAMIC", raw_body, newlines
            return run_end, "STRING", decode_c_string(raw_body), newlines
        if not is_triple and c == q:
            raw_body = source[body_start:j]
            if is_dynamic:
                return j + 1, "TEMPLATE_DYNAMIC", raw_body, newlines
            return j + 1, "STRING", decode_c_string(raw_body), newlines
        if c == "$" and j + 1 < n:
            nxt = source[j + 1]
            if nxt == "{":
                is_dynamic = True
                j, added = _scan_interpolation_expr(source, j + 2, "{", "}", cfg)
                newlines += added
                continue
            if nxt.isalpha() or nxt == "_":
                is_dynamic = True
                j += 1
                continue
        if c == "\n":
            newlines += 1
        j += 1

    raw_body = source[body_start:n]
    kind = "TEMPLATE_DYNAMIC" if is_dynamic else "STRING"
    return n, kind, raw_body if is_dynamic else decode_c_string(raw_body), newlines


_SCALA_CONTROL_KEYWORDS = frozenset(
    {
        "return",
        "throw",
        "yield",
        "case",
        "else",
        "do",
        "then",
        "if",
        "while",
        "match",
        "new",
        "val",
        "var",
        "def",
        "type",
        "class",
        "object",
        "trait",
        "extends",
        "with",
        "for",
        "try",
        "catch",
        "finally",
        "import",
        "package",
    }
)


def _scan_scala_interpolated_string(
    source: str,
    start: int,
    cfg: LexerConfig,
) -> tuple[int, str, str, int] | None:
    """Scan Scala interpolated strings (`s"..."`, `f"..."`, `raw"..."`, `sql"..."`, `json\"\"\"...\"\"\"`)."""
    n = len(source)
    if start >= n or not (source[start].isalpha() or source[start] == "_"):
        return None
    if start > 0 and (source[start - 1].isalnum() or source[start - 1] == "_"):
        return None
    p = start + 1
    while p < n and (source[p].isalnum() or source[p] == "_"):
        p += 1
    if p >= n or source[p] != '"':
        return None
    ident = source[start:p]
    if ident in _SCALA_CONTROL_KEYWORDS:
        return None

    is_raw = ident == "raw"
    quote_pos = p
    is_triple = source.startswith('"""', quote_pos)
    body_start = quote_pos + (3 if is_triple else 1)
    j = body_start
    newlines = 0
    is_dynamic = False

    while j < n:
        c = source[j]
        if not is_triple and c == "\\":
            if j + 1 < n and source[j + 1] == "\n":
                newlines += 1
            j += 2
            continue
        if is_triple and source.startswith('"""', j):
            run_end = j + 3
            while run_end < n and source[run_end] == '"':
                run_end += 1
            raw_body = source[body_start : run_end - 3]
            if is_dynamic:
                return run_end, "TEMPLATE_DYNAMIC", raw_body, newlines
            return run_end, "RAW_STRING", raw_body, newlines
        if not is_triple and c == '"':
            raw_body = source[body_start:j]
            if is_dynamic:
                return j + 1, "TEMPLATE_DYNAMIC", raw_body, newlines
            val = raw_body if is_raw else decode_c_string(raw_body)
            return j + 1, "STRING", val, newlines
        if c == "$" and j + 1 < n:
            nxt = source[j + 1]
            if nxt == "$":
                j += 2
                continue
            if nxt == "{":
                is_dynamic = True
                j, added = _scan_interpolation_expr(source, j + 2, "{", "}", cfg)
                newlines += added
                continue
            if nxt.isalpha() or nxt == "_":
                is_dynamic = True
                j += 1
                continue
        if c == "\n":
            newlines += 1
        j += 1

    raw_body = source[body_start:n]
    kind = "TEMPLATE_DYNAMIC" if is_dynamic else ("RAW_STRING" if is_triple else "STRING")
    val = raw_body if (is_dynamic or is_triple or is_raw) else decode_c_string(raw_body)
    return n, kind, val, newlines


def _try_scan_nested_string(
    source: str,
    start: int,
    cfg: LexerConfig,
) -> tuple[int, int] | None:
    """Scan any string/char literal appearing inside an interpolation expression."""
    ch = source[start]

    if cfg.dart_strings and ch in {"r", "'", '"'}:
        res = _scan_dart_string(source, start, cfg)
        if res is not None:
            return res[0], res[3]

    if cfg.scala_strings and (ch.isalpha() or ch == "_"):
        res = _scan_scala_interpolated_string(source, start, cfg)
        if res is not None:
            return res[0], res[3]

    if cfg.backtick_identifiers and ch == "`":
        end = source.find("`", start + 1)
        nl = source.find("\n", start + 1)
        if end != -1 and (nl == -1 or end < nl):
            return end + 1, 0

    if cfg.swift_extended_strings and ch == "#":
        res = _scan_swift_extended_string(source, start, cfg)
        if res is not None:
            return res[0], res[2]

    if cfg.csharp_raw_strings and ch in {'"', "$"}:
        res = _scan_csharp_raw_string(source, start, cfg)
        if res is not None:
            return res[0], res[2]

    if cfg.csharp_verbatim_strings and ch in {"@", "$"}:
        res = _scan_csharp_verbatim_string(source, start, cfg)
        if res is not None:
            return res[0], res[2]

    if cfg.csharp_interpolated_strings and ch == "$":
        res = _scan_csharp_interpolated_string(source, start, cfg)
        if res is not None:
            return res[0], res[2]

    if cfg.triple_quote_strings and ch == '"' and source.startswith('"""', start):
        res = _scan_triple_quote_string(source, start, cfg)
        if res is not None:
            return res[0], res[2]

    if cfg.rust_char_and_lifetimes and ch == "'":
        char_end = _match_rust_char_literal(source, start)
        if char_end is not None:
            return char_end, 0

    if ch == '"':
        end_pos, _raw, nl_count, _dyn = _scan_double_quoted_string(source, start, cfg)
        return end_pos, nl_count

    if cfg.single_quote_strings and ch == "'":
        if cfg.php_single_quote_escapes:
            end_pos, _val, nl_count = _scan_php_single_quote(source, start)
            return end_pos, nl_count
        end_pos, _raw, nl_count = _scan_escaped_quote(source, start, "'")
        return end_pos, nl_count

    return None


def _scan_interpolation_expr(
    source: str,
    start: int,
    open_delim: str,
    close_delim: str,
    cfg: LexerConfig,
    initial_depth: int = 1,
) -> tuple[int, int]:
    """Scan inside a string interpolation expression until balanced delimiter depth returns to 0."""
    n = len(source)
    j = start
    depth = initial_depth
    newlines = 0

    while j < n and depth > 0:
        c = source[j]
        if c == "\n":
            newlines += 1
            j += 1
            continue

        # Line comment `// ...`
        if c == "/" and j + 1 < n and source[j + 1] == "/":
            nl = source.find("\n", j + 2)
            if nl == -1:
                return n, newlines
            newlines += 1
            j = nl + 1
            continue

        # Block comment `/* ... */`
        if cfg.block_comments and c == "/" and j + 1 < n and source[j + 1] == "*":
            if cfg.nested_block_comments:
                cdepth = 1
                j += 2
                while j < n and cdepth > 0:
                    if source[j] == "/" and j + 1 < n and source[j + 1] == "*":
                        cdepth += 1
                        j += 2
                    elif source[j] == "*" and j + 1 < n and source[j + 1] == "/":
                        cdepth -= 1
                        j += 2
                    else:
                        if source[j] == "\n":
                            newlines += 1
                        j += 1
                continue
            end = source.find("*/", j + 2)
            if end == -1:
                newlines += source[j:].count("\n")
                return n, newlines
            newlines += source[j : end + 2].count("\n")
            j = end + 2
            continue

        # PHP `#` line comment (preserving `#[`)
        if cfg.hash_line_comments and c == "#" and not (j + 1 < n and source[j + 1] == "["):
            nl = source.find("\n", j + 1)
            if nl == -1:
                return n, newlines
            newlines += 1
            j = nl + 1
            continue

        nested = _try_scan_nested_string(source, j, cfg)
        if nested is not None:
            j, added_nl = nested
            newlines += added_nl
            continue

        if c == open_delim:
            depth += 1
            j += 1
            continue
        if c == close_delim:
            depth -= 1
            j += 1
            continue

        j += 1

    return j, newlines


def tokenize_c_family(source: str, config: LexerConfig | None = None) -> list[Token]:
    """Tokenize C-family source code while stripping comments and preserving string/char boundaries."""
    cfg = config or LexerConfig()
    tokens: list[Token] = []
    i = 0
    n = len(source)
    line = 1

    while i < n:
        ch = source[i]

        # Whitespace
        if ch.isspace():
            if ch == "\n":
                line += 1
            i += 1
            continue

        # Line comment `// ...`
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            nl = source.find("\n", i + 2)
            if nl == -1:
                break
            line += 1
            i = nl + 1
            continue

        # Block comment `/* ... */` (optionally nested or PHP `/** ... */` docblock)
        if cfg.block_comments and ch == "/" and i + 1 < n and source[i + 1] == "*":
            start_line = line
            if cfg.nested_block_comments:
                depth = 1
                j = i + 2
                while j < n and depth > 0:
                    if source[j] == "/" and j + 1 < n and source[j + 1] == "*":
                        depth += 1
                        j += 2
                    elif source[j] == "*" and j + 1 < n and source[j + 1] == "/":
                        depth -= 1
                        j += 2
                    else:
                        if source[j] == "\n":
                            line += 1
                        j += 1
                i = j
                continue

            is_docblock = (
                cfg.emit_docblocks
                and i + 2 < n
                and source[i + 2] == "*"
                and not (i + 3 < n and source[i + 3] == "/")
            )
            end = source.find("*/", i + 2)
            if end == -1:
                if is_docblock:
                    tokens.append(Token("DOCBLOCK", source[i + 3 :], start_line))
                line += source[i:].count("\n")
                break
            comment_slice = source[i : end + 2]
            line += comment_slice.count("\n")
            if is_docblock:
                tokens.append(Token("DOCBLOCK", source[i + 3 : end], start_line))
            i = end + 2
            continue

        # C/C++ `#error`/`#warning` (with `\` continuations) and C# line-leading `#...` preprocessor directives
        # (skip free-form diagnostic/region text so apostrophes like `don't` and `#endif` before `[Fact]` never desync)
        if cfg.c_preprocessor_diagnostics and ch == "#":
            line_start = source.rfind("\n", 0, i) + 1
            if all(c in {" ", "\t"} for c in source[line_start:i]):
                if not cfg.cpp_raw_strings:
                    nl = source.find("\n", i + 1)
                    if nl == -1:
                        break
                    line += 1
                    i = nl + 1
                    continue
                p = i + 1
                while p < n and source[p] in {" ", "\t"}:
                    p += 1
                word_start = p
                while p < n and source[p].isalpha():
                    p += 1
                if source[word_start:p] in {"error", "warning"} and (
                    p == n or source[p].isspace()
                ):
                    cur = p
                    while cur < n:
                        nl = source.find("\n", cur)
                        if nl == -1:
                            cur = n
                            break
                        line += 1
                        seg = source[cur:nl].rstrip(" \t\r")
                        cur = nl + 1
                        if not seg.endswith("\\"):
                            break
                    i = cur
                    continue

        # PHP `#` line comment (preserving PHP 8 `#[...]` attributes)
        if cfg.hash_line_comments and ch == "#":
            if i + 1 < n and source[i + 1] == "[":
                tokens.append(Token("PUNCT", "#", line))
                i += 1
                continue
            nl = source.find("\n", i + 1)
            if nl == -1:
                break
            line += 1
            i = nl + 1
            continue

        # Swift extended string delimiters: `#"..."#`, `#"""..."""#`, `##"..."##`
        if cfg.swift_extended_strings and ch == "#":
            swift_ext = _scan_swift_extended_string(source, i, cfg)
            if swift_ext is not None:
                end_pos, body, nl_count = swift_ext
                tokens.append(Token("RAW_STRING", body, line))
                line += nl_count
                i = end_pos
                continue

        # PHP heredoc / nowdoc `<<<EOF ... EOF`
        if cfg.php_heredoc and ch == "<" and source.startswith("<<<", i):
            heredoc = _try_php_heredoc(source, i)
            if heredoc is not None:
                end_pos, body, nl_count, is_nowdoc = heredoc
                kind = (
                    "RAW_STRING"
                    if is_nowdoc or not _has_php_interpolation(body)
                    else "TEMPLATE_DYNAMIC"
                )
                tokens.append(Token(kind, body, line))
                line += nl_count
                i = end_pos
                continue

        # C# raw string literals: `"""..."""`, `""""...""""`, `$"""..."""`, `$$"""..."""`
        if cfg.csharp_raw_strings and ch in {'"', "$"}:
            cs_raw = _scan_csharp_raw_string(source, i, cfg)
            if cs_raw is not None:
                end_pos, body, nl_count = cs_raw
                tokens.append(Token("RAW_STRING", body, line))
                line += nl_count
                i = end_pos
                continue

        # C# verbatim strings: `@"..."`, `$@"..."`, `@$"..."`
        if cfg.csharp_verbatim_strings and ch in {"@", "$"}:
            cs_verb = _scan_csharp_verbatim_string(source, i, cfg)
            if cs_verb is not None:
                end_pos, body, nl_count = cs_verb
                tokens.append(Token("RAW_STRING", body, line))
                line += nl_count
                i = end_pos
                continue
            # C# verbatim identifier `@class`, `@event`
            if ch == "@" and i + 1 < n and (source[i + 1].isalpha() or source[i + 1] == "_"):
                j = i + 2
                while j < n and (source[j].isalnum() or source[j] == "_"):
                    j += 1
                tokens.append(Token("IDENT", source[i + 1 : j], line))
                i = j
                continue

        # C# interpolated string `$"..."`
        if cfg.csharp_interpolated_strings and ch == "$":
            cs_interp = _scan_csharp_interpolated_string(source, i, cfg)
            if cs_interp is not None:
                end_pos, body, nl_count = cs_interp
                tokens.append(Token("STRING", decode_c_string(body), line))
                line += nl_count
                i = end_pos
                continue

        # Zig multiline string line `\\...` to end of line
        if cfg.zig_multiline_strings and ch == "\\" and i + 1 < n and source[i + 1] == "\\":
            nl = source.find("\n", i + 2)
            if nl == -1:
                tokens.append(Token("RAW_STRING", source[i + 2 :], line))
                break
            tokens.append(Token("RAW_STRING", source[i + 2 : nl], line))
            line += 1
            i = nl + 1
            continue

        # C++ raw strings `R"delim(...)delim"` and prefixed string/char literals (`u8"`, `u"`, `U"`, `L"`)
        if cfg.cpp_raw_strings and ch in {"R", "u", "U", "L"}:
            cpp_raw = _try_cpp_raw_string(source, i)
            if cpp_raw is not None:
                end_pos, body, nl_count = cpp_raw
                tokens.append(Token("RAW_STRING", body, line))
                line += nl_count
                i = end_pos
                continue
            for str_prefix in ('u8"', 'u"', 'U"', 'L"'):
                if source.startswith(str_prefix, i):
                    end_pos, raw_body, nl_count = _scan_escaped_quote(
                        source, i + len(str_prefix) - 1, '"'
                    )
                    tokens.append(Token("STRING", decode_c_string(raw_body), line))
                    line += nl_count
                    i = end_pos
                    break
            else:
                str_prefix = ""
            if str_prefix:
                continue

        # Dart raw/triple/single/double strings with `${...}` / `$ident` interpolation
        if cfg.dart_strings and ch in {"r", "'", '"'}:
            dart_str = _scan_dart_string(source, i, cfg)
            if dart_str is not None:
                end_pos, tok_kind, val, nl_count = dart_str
                tokens.append(Token(tok_kind, val, line))
                line += nl_count
                i = end_pos
                continue

        # Scala interpolated strings (`s"..."`, `f"..."`, `raw"..."`, `sql"..."`, and triple-quoted variants)
        if cfg.scala_strings and (ch.isalpha() or ch == "_"):
            scala_str = _scan_scala_interpolated_string(source, i, cfg)
            if scala_str is not None:
                end_pos, tok_kind, val, nl_count = scala_str
                tokens.append(Token(tok_kind, val, line))
                line += nl_count
                i = end_pos
                continue

        # Java / Kotlin / Swift / Scala `"""..."""` multiline strings
        if cfg.triple_quote_strings and ch == '"' and source.startswith('"""', i):
            triple = _scan_triple_quote_string(source, i, cfg)
            if triple is not None:
                end_pos, body, nl_count = triple
                tokens.append(Token("RAW_STRING", body, line))
                line += nl_count
                i = end_pos
                continue

        # Rust raw strings (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`) & byte/C strings (`b"..."`, `c"..."`, `b'x'`)
        if cfg.rust_raw_strings and ch in {"r", "b", "c"}:
            raw_match = _try_rust_raw_string(source, i)
            if raw_match is not None:
                end_pos, body, nl_count = raw_match
                tokens.append(Token("RAW_STRING", body, line))
                line += nl_count
                i = end_pos
                continue
            if ch in {"b", "c"} and i + 1 < n and source[i + 1] == '"':
                end_pos, raw_body, nl_count = _scan_escaped_quote(source, i + 1, '"')
                tokens.append(Token("STRING", decode_c_string(raw_body), line))
                line += nl_count
                i = end_pos
                continue
            if ch == "b" and cfg.rust_char_and_lifetimes and i + 1 < n and source[i + 1] == "'":
                char_end = _match_rust_char_literal(source, i + 1)
                if char_end is not None:
                    tokens.append(Token("CHAR", source[i:char_end], line))
                    i = char_end
                    continue
            # Rust raw identifier `r#ident`
            if ch == "r" and i + 2 < n and source[i + 1] == "#" and (
                source[i + 2].isalpha() or source[i + 2] == "_"
            ):
                j = i + 3
                while j < n and (source[j].isalnum() or source[j] == "_"):
                    j += 1
                tokens.append(Token("IDENT", source[i:j], line))
                i = j
                continue

        # Rust char literal vs lifetime `'a`
        if cfg.rust_char_and_lifetimes and ch == "'":
            char_end = _match_rust_char_literal(source, i)
            if char_end is not None:
                tokens.append(Token("CHAR", source[i:char_end], line))
                i = char_end
            else:
                tokens.append(Token("PUNCT", "'", line))
                i += 1
            continue

        # Standard double-quoted string `"..."` (with optional Kotlin/Swift/PHP interpolation)
        if ch == '"':
            end_pos, raw_body, nl_count, is_php_dyn = _scan_double_quoted_string(source, i, cfg)
            if is_php_dyn:
                tokens.append(Token("TEMPLATE_DYNAMIC", raw_body, line))
            else:
                tokens.append(Token("STRING", decode_c_string(raw_body), line))
            line += nl_count
            i = end_pos
            continue

        # Standard single-quoted string/char `'...'`
        if cfg.single_quote_strings and ch == "'":
            if cfg.php_single_quote_escapes:
                end_pos, val, nl_count = _scan_php_single_quote(source, i)
                tokens.append(Token("STRING", val, line))
            else:
                end_pos, raw_body, nl_count = _scan_escaped_quote(source, i, "'")
                tokens.append(Token("STRING", decode_c_string(raw_body), line))
            line += nl_count
            i = end_pos
            continue

        # Go backtick raw string `` `...` ``
        if cfg.backtick_raw_strings and ch == "`":
            start_line = line
            end = source.find("`", i + 1)
            if end == -1:
                body = source[i + 1 :]
                line += body.count("\n")
                tokens.append(Token("RAW_STRING", body, start_line))
                i = n
            else:
                body = source[i + 1 : end]
                line += body.count("\n")
                tokens.append(Token("RAW_STRING", body, start_line))
                i = end + 1
            continue

        # Kotlin backtick identifier `` `ident with spaces` ``
        if cfg.backtick_identifiers and ch == "`":
            end = source.find("`", i + 1)
            nl = source.find("\n", i + 1)
            if end != -1 and (nl == -1 or end < nl):
                tokens.append(Token("BACKTICK_IDENT", source[i + 1 : end], line))
                i = end + 1
                continue
            tokens.append(Token("PUNCT", "`", line))
            i += 1
            continue

        # Identifier
        if ch.isalpha() or ch == "_" or (cfg.allow_dollar_ident and ch == "$"):
            j = i + 1
            while j < n and (
                source[j].isalnum()
                or source[j] == "_"
                or (cfg.allow_dollar_ident and source[j] == "$")
            ):
                j += 1
            tokens.append(Token("IDENT", source[i:j], line))
            i = j
            continue

        # Number (including C++14 `1'000` digit separators when `cpp_raw_strings` is enabled)
        if ch.isdigit():
            j = i + 1
            while j < n:
                if source[j].isalnum() or source[j] in {".", "_"}:
                    j += 1
                    continue
                if cfg.cpp_raw_strings and source[j] == "'" and j + 1 < n and source[j + 1].isalnum():
                    j += 2
                    continue
                break
            tokens.append(Token("NUMBER", source[i:j], line))
            i = j
            continue

        tokens.append(Token("PUNCT", ch, line))
        i += 1

    return tokens


def skip_balanced(
    tokens: Sequence[Token],
    open_idx: int,
    open_ch: str,
    close_ch: str,
) -> int | None:
    """Return token index immediately after matching `close_ch`, or `None` if unclosed."""
    total = len(tokens)
    if open_idx >= total or tokens[open_idx].kind != "PUNCT" or tokens[open_idx].value != open_ch:
        return None
    depth = 0
    pos = open_idx
    while pos < total:
        tk = tokens[pos]
        if tk.kind == "PUNCT":
            if tk.value == open_ch:
                depth += 1
            elif tk.value == close_ch:
                depth -= 1
                if depth == 0:
                    return pos + 1
        pos += 1
    return None


def skip_angle_brackets(tokens: Sequence[Token], open_idx: int) -> int | None:
    """Return token index immediately after balanced `<...>` generics, or `None`."""
    total = len(tokens)
    if open_idx >= total or tokens[open_idx].kind != "PUNCT" or tokens[open_idx].value != "<":
        return None
    angle_depth = 0
    paren_depth = 0
    bracket_depth = 0
    pos = open_idx
    while pos < total:
        tk = tokens[pos]
        if tk.kind == "PUNCT":
            val = tk.value
            if val == "(":
                paren_depth += 1
            elif val == ")":
                if paren_depth == 0:
                    return None
                paren_depth -= 1
            elif val == "[":
                bracket_depth += 1
            elif val == "]":
                if bracket_depth == 0:
                    return None
                bracket_depth -= 1
            elif val in {"{", "}", ";"}:
                return None
            elif val == "<":
                angle_depth += 1
            elif val == ">":
                if (
                    pos > open_idx
                    and tokens[pos - 1].kind == "PUNCT"
                    and tokens[pos - 1].value in {"=", "-"}
                ):
                    pos += 1
                    continue
                angle_depth -= 1
                if angle_depth == 0:
                    if paren_depth == 0 and bracket_depth == 0:
                        return pos + 1
                    return None
        pos += 1
    return None
