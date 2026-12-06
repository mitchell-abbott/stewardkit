"""Static SQL (pgTAP `CREATE FUNCTION test_*` and tSQLt `CREATE PROCEDURE test*`) test discovery."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
import re

from stewardkit.test_parsers._c_family import DiscoveredFileTests, Token

_SQL_TEST_FILE_RE = re.compile(r"(?:^test_.*|_test)\.sql$", re.IGNORECASE)


def is_sql_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches SQL test file naming (`*_test.sql`, `test_*.sql`, case-insensitive)."""
    del rel_posix
    return bool(_SQL_TEST_FILE_RE.search(path.name))


def _try_pg_dollar_quote(source: str, start: int) -> tuple[int, str, int] | None:
    """Match PostgreSQL `$$...$$` or `$tag$...$tag$` dollar-quoted string literals."""
    n = len(source)
    if start + 1 >= n or source[start] != "$":
        return None
    p = start + 1
    if p < n and source[p] != "$":
        if not (source[p].isalpha() or source[p] == "_"):
            return None
        p += 1
        while p < n and (source[p].isalnum() or source[p] == "_"):
            p += 1
        if p >= n or source[p] != "$":
            return None
    tag = source[start : p + 1]
    body_start = p + 1
    end = source.find(tag, body_start)
    if end == -1:
        body = source[body_start:]
        return n, body, body.count("\n")
    body = source[body_start:end]
    return end + len(tag), body, body.count("\n")


def _scan_sql_single_string(source: str, start: int, *, backslash_escapes: bool) -> tuple[int, str, int]:
    """Scan SQL `'...'` or PostgreSQL `E'...'` single-quoted string literal."""
    n = len(source)
    j = start + 1
    newlines = 0
    out: list[str] = []
    while j < n:
        c = source[j]
        if backslash_escapes and c == "\\" and j + 1 < n:
            if source[j + 1] == "\n":
                newlines += 1
            out.append(source[j + 1])
            j += 2
            continue
        if c == "'":
            if j + 1 < n and source[j + 1] == "'":
                out.append("'")
                j += 2
                continue
            return j + 1, "".join(out), newlines
        if c == "\n":
            newlines += 1
        out.append(c)
        j += 1
    return n, "".join(out), newlines


def _scan_sql_quoted_ident(source: str, start: int, close_ch: str) -> tuple[int, str, int]:
    """Scan ANSI `"..."` (doubled `""`) quoted identifier."""
    n = len(source)
    j = start + 1
    newlines = 0
    out: list[str] = []
    while j < n:
        c = source[j]
        if c == close_ch:
            if j + 1 < n and source[j + 1] == close_ch:
                out.append(close_ch)
                j += 2
                continue
            return j + 1, "".join(out), newlines
        if c == "\n":
            newlines += 1
        out.append(c)
        j += 1
    return n, "".join(out), newlines


def _try_scan_sql_bracket_ident(source: str, start: int) -> tuple[int, str] | None:
    """Scan a single-line SQL Server `[...]` bracketed identifier (`]]` escape); return None if empty/unclosed."""
    n = len(source)
    j = start + 1
    if j >= n or source[j] == "]":
        return None
    out: list[str] = []
    while j < n:
        c = source[j]
        if c == "\n":
            return None
        if c == "]":
            if j + 1 < n and source[j + 1] == "]":
                out.append("]")
                j += 2
                continue
            return j + 1, "".join(out)
        out.append(c)
        j += 1
    return None


def _tokenize_sql(source: str) -> list[Token]:
    """Pure-stdlib SQL lexer handling `--`, nested `/* */`, `'...'`, `E'...'`, `$$...$$`, `"..."`, `[...]`."""
    tokens: list[Token] = []
    i = 0
    n = len(source)
    line = 1
    pg_bracket_depth = 0

    while i < n:
        ch = source[i]

        if ch.isspace():
            if ch == "\n":
                line += 1
            i += 1
            continue

        # `--` line comment
        if ch == "-" and i + 1 < n and source[i + 1] == "-":
            nl = source.find("\n", i + 2)
            if nl == -1:
                break
            line += 1
            i = nl + 1
            continue

        # Nested `/* ... */` block comment (PostgreSQL supports nesting)
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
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

        # PostgreSQL dollar-quoted string `$$...$$` / `$tag$...$tag$`
        if ch == "$":
            dq = _try_pg_dollar_quote(source, i)
            if dq is not None:
                end_pos, body, added = dq
                tokens.append(Token("RAW_STRING", body, line))
                line += added
                i = end_pos
                continue

        # PostgreSQL `E'...'` / `e'...'` escape strings and T-SQL `N'...'` / `n'...'` Unicode strings
        if ch in {"E", "e", "N", "n"} and i + 1 < n and source[i + 1] == "'":
            end_pos, val, added = _scan_sql_single_string(
                source, i + 1, backslash_escapes=(ch in {"E", "e"})
            )
            tokens.append(Token("STRING", val, line))
            line += added
            i = end_pos
            continue

        # Standard single-quoted string `'...'`
        if ch == "'":
            end_pos, val, added = _scan_sql_single_string(source, i, backslash_escapes=False)
            tokens.append(Token("STRING", val, line))
            line += added
            i = end_pos
            continue

        # ANSI / PostgreSQL double-quoted identifier `"..."`
        if ch == '"':
            end_pos, ident, added = _scan_sql_quoted_ident(source, i, '"')
            tokens.append(Token("QUOTED_IDENT", ident, line))
            line += added
            i = end_pos
            continue

        # SQL Server / tSQLt bracketed identifier `[...]` (avoiding PostgreSQL `ARRAY[...]` and subscripts)
        if ch == "[":
            prev_is_array = bool(tokens and tokens[-1].kind == "IDENT" and tokens[-1].value.lower() == "array")
            prev_is_subscript_base = bool(
                i > 0 and (source[i - 1].isalnum() or source[i - 1] in {"_", "$", ")", "]", '"', "'"})
            )
            if pg_bracket_depth > 0 or prev_is_array or prev_is_subscript_base:
                pg_bracket_depth += 1
                tokens.append(Token("PUNCT", "[", line))
                i += 1
                continue
            bracket_ident = _try_scan_sql_bracket_ident(source, i)
            if bracket_ident is not None:
                end_pos, ident = bracket_ident
                tokens.append(Token("QUOTED_IDENT", ident, line))
                i = end_pos
                continue
            tokens.append(Token("PUNCT", "[", line))
            i += 1
            continue

        # T-SQL `@variable`
        if ch == "@" and i + 1 < n and (source[i + 1].isalpha() or source[i + 1] in {"_", "@"}):
            j = i + 2
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(Token("VAR", source[i:j], line))
            i = j
            continue

        # Identifier (PostgreSQL/Oracle allow `$` inside unquoted identifiers)
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] in {"_", "$"}):
                j += 1
            tokens.append(Token("IDENT", source[i:j], line))
            i = j
            continue

        # Number
        if ch.isdigit():
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "."):
                j += 1
            tokens.append(Token("NUMBER", source[i:j], line))
            i = j
            continue

        if ch == "]":
            if pg_bracket_depth > 0:
                pg_bracket_depth -= 1
        elif ch == ";":
            pg_bracket_depth = 0

        tokens.append(Token("PUNCT", ch, line))
        i += 1

    return tokens


def _read_sql_qualified_name(tokens: Sequence[Token], start_idx: int) -> tuple[list[str], int]:
    """Read `[<schema>.]<name>` composed of `IDENT` or `QUOTED_IDENT` tokens."""
    total = len(tokens)
    if start_idx >= total or tokens[start_idx].kind not in {"IDENT", "QUOTED_IDENT"}:
        return [], start_idx
    parts = [tokens[start_idx].value]
    pos = start_idx + 1
    while (
        pos + 1 < total
        and tokens[pos].kind == "PUNCT"
        and tokens[pos].value == "."
        and tokens[pos + 1].kind in {"IDENT", "QUOTED_IDENT"}
    ):
        parts.append(tokens[pos + 1].value)
        pos += 2
    return parts, pos


def discover_sql_tests(path: Path) -> DiscoveredFileTests:
    """Extract pgTAP `CREATE FUNCTION test_*` and tSQLt `CREATE PROCEDURE test*` tests."""
    source = path.read_text(encoding="utf-8")
    tokens = _tokenize_sql(source)
    total = len(tokens)
    found: list[str] = []

    i = 0
    while i < total:
        tk = tokens[i]
        if (
            tk.kind == "IDENT"
            and tk.value.lower() == "create"
            and (
                i == 0
                or not (
                    (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value == ".")
                    or (
                        tokens[i - 1].kind == "IDENT"
                        and tokens[i - 1].value.lower() in {"drop", "alter", "grant", "revoke"}
                    )
                )
            )
        ):
            pos = i + 1
            # Optional `OR REPLACE` (PostgreSQL) or `OR ALTER` (SQL Server)
            if (
                pos + 1 < total
                and tokens[pos].kind == "IDENT"
                and tokens[pos].value.lower() == "or"
                and tokens[pos + 1].kind == "IDENT"
                and tokens[pos + 1].value.lower() in {"replace", "alter"}
            ):
                pos += 2

            if pos < total and tokens[pos].kind == "IDENT":
                kind_word = tokens[pos].value.lower()
                if kind_word == "function":
                    parts, after_name = _read_sql_qualified_name(tokens, pos + 1)
                    if (
                        parts
                        and after_name < total
                        and tokens[after_name].kind == "PUNCT"
                        and tokens[after_name].value == "("
                        and parts[-1].lower().startswith("test_")
                    ):
                        found.append(".".join(parts))
                    i = after_name
                    continue

                if kind_word in {"proc", "procedure"}:
                    parts, after_name = _read_sql_qualified_name(tokens, pos + 1)
                    if parts and parts[-1].lower().startswith("test"):
                        found.append(".".join(parts))
                    i = after_name
                    continue

        i += 1

    return DiscoveredFileTests(literal_tests=found)
