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


class Token(NamedTuple):
    """Single lexical token emitted by `tokenize_c_family`."""

    kind: str
    value: str
    line: int


@dataclass(frozen=True)
class LexerConfig:
    """Syntax flags controlling C-family lexical rules."""

    nested_block_comments: bool = False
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
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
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
            p = i
            while p < n and source[p] == "#":
                p += 1
            hashes = p - i
            if p < n and source[p] == '"':
                start_line = line
                if source.startswith('"""', p):
                    closing = '"""' + ("#" * hashes)
                    j = p + 3
                    esc_prefix = "\\" + ("#" * hashes)
                    while j < n:
                        if source.startswith(esc_prefix, j):
                            j += len(esc_prefix) + 1
                            continue
                        if source.startswith(closing, j):
                            body = source[p + 3 : j]
                            line += body.count("\n")
                            tokens.append(Token("RAW_STRING", body, start_line))
                            i = j + len(closing)
                            break
                        j += 1
                    else:
                        body = source[p + 3 :]
                        line += body.count("\n")
                        tokens.append(Token("RAW_STRING", body, start_line))
                        i = n
                    continue
                closing = '"' + ("#" * hashes)
                j = p + 1
                esc_prefix = "\\" + ("#" * hashes)
                while j < n:
                    if source.startswith(esc_prefix, j):
                        j += len(esc_prefix) + 1
                        continue
                    if source.startswith(closing, j):
                        body = source[p + 1 : j]
                        line += body.count("\n")
                        tokens.append(Token("RAW_STRING", body, start_line))
                        i = j + len(closing)
                        break
                    if source[j] == "\n":
                        line += 1
                        i = j + 1
                        break
                    j += 1
                else:
                    body = source[p + 1 :]
                    line += body.count("\n")
                    tokens.append(Token("RAW_STRING", body, start_line))
                    i = n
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
            p = i
            while p < n and source[p] == "$":
                p += 1
            q_start = p
            while p < n and source[p] == '"':
                p += 1
            q_count = p - q_start
            if q_count >= 3:
                start_line = line
                closing = '"' * q_count
                end = source.find(closing, p)
                if end == -1:
                    body = source[p:]
                    line += body.count("\n")
                    tokens.append(Token("RAW_STRING", body, start_line))
                    i = n
                else:
                    # Consume trailing extra quotes if closing has exact run
                    body = source[p:end]
                    line += body.count("\n")
                    tokens.append(Token("RAW_STRING", body, start_line))
                    i = end + q_count
                continue

        # C# verbatim strings: `@"..."`, `$@"..."`, `@$"..."`
        if cfg.csharp_verbatim_strings and ch in {"@", "$"}:
            quote_pos: int | None = None
            if source.startswith('@"', i):
                quote_pos = i + 1
            elif source.startswith(('$@"', '@$"'), i):
                quote_pos = i + 2
            if quote_pos is not None:
                start_line = line
                j = quote_pos + 1
                out_chars: list[str] = []
                while j < n:
                    c = source[j]
                    if c == '"':
                        if j + 1 < n and source[j + 1] == '"':
                            out_chars.append('"')
                            j += 2
                            continue
                        j += 1
                        break
                    if c == "\n":
                        line += 1
                    out_chars.append(c)
                    j += 1
                tokens.append(Token("RAW_STRING", "".join(out_chars), start_line))
                i = j
                continue
            # C# verbatim identifier `@class`, `@event`
            if ch == "@" and i + 1 < n and (source[i + 1].isalpha() or source[i + 1] == "_"):
                j = i + 2
                while j < n and (source[j].isalnum() or source[j] == "_"):
                    j += 1
                tokens.append(Token("IDENT", source[i + 1 : j], line))
                i = j
                continue

        # Java / Kotlin / Swift `"""..."""` multiline strings
        if cfg.triple_quote_strings and ch == '"' and source.startswith('"""', i):
            start_line = line
            j = i + 3
            if cfg.triple_quote_raw:
                end = source.find('"""', j)
                if end == -1:
                    body = source[j:]
                    line += body.count("\n")
                    tokens.append(Token("RAW_STRING", body, start_line))
                    i = n
                else:
                    body = source[j:end]
                    line += body.count("\n")
                    tokens.append(Token("RAW_STRING", body, start_line))
                    i = end + 3
                continue
            while j < n:
                if source[j] == "\\":
                    if j + 1 < n and source[j + 1] == "\n":
                        line += 1
                    j += 2
                    continue
                if source.startswith('"""', j):
                    body = source[i + 3 : j]
                    tokens.append(Token("RAW_STRING", body, start_line))
                    i = j + 3
                    break
                if source[j] == "\n":
                    line += 1
                j += 1
            else:
                tokens.append(Token("RAW_STRING", source[i + 3 :], start_line))
                i = n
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

        # Standard double-quoted string `"..."`
        if ch == '"':
            end_pos, raw_body, nl_count = _scan_escaped_quote(source, i, '"')
            if cfg.php_heredoc and _has_php_interpolation(raw_body):
                tokens.append(Token("TEMPLATE_DYNAMIC", raw_body, line))
            else:
                tokens.append(Token("STRING", decode_c_string(raw_body), line))
            line += nl_count
            i = end_pos
            continue

        # Standard single-quoted string/char `'...'`
        if cfg.single_quote_strings and ch == "'":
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

        # Number
        if ch.isdigit():
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] in {".", "_"}):
                j += 1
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
                if pos > open_idx and tokens[pos - 1].kind == "PUNCT" and tokens[pos - 1].value == "=":
                    pos += 1
                    continue
                angle_depth -= 1
                if angle_depth == 0:
                    if paren_depth == 0 and bracket_depth == 0:
                        return pos + 1
                    return None
        pos += 1
    return None
