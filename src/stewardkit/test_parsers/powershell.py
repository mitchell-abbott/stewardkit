"""Static PowerShell / Pester (`*.Tests.ps1` `Describe` / `Context` / `It`) test discovery."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from stewardkit.test_parsers._c_family import DiscoveredFileTests, Token, skip_balanced

_PS_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "`": "`", '"': '"', "'": "'", "$": "$", "0": "\0"}
_PS_PESTER_SUITES = frozenset({"describe", "context"})
_PS_SWITCH_PARAMS = frozenset({"skip", "pending"})


def is_powershell_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches PowerShell Pester naming (`*.Tests.ps1`, case-insensitive)."""
    del rel_posix
    return path.name.lower().endswith(".tests.ps1")


def _decode_ps_double(raw: str) -> str:
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == "`" and i + 1 < n:
            out.append(_PS_ESCAPES.get(raw[i + 1], raw[i + 1]))
            i += 2
            continue
        if raw[i] == '"' and i + 1 < n and raw[i + 1] == '"':
            out.append('"')
            i += 2
            continue
        out.append(raw[i])
        i += 1
    return "".join(out)


def _has_ps_interpolation(raw: str) -> bool:
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == "`":
            i += 2
            continue
        if raw[i] == "$" and i + 1 < n and (raw[i + 1].isalpha() or raw[i + 1] in {"_", "(", "{"}):
            return True
        i += 1
    return False


def _scan_ps_single_quote(source: str, start: int) -> tuple[int, str, int]:
    """Scan PowerShell `'...'` string (doubled `''` escapes only)."""
    n = len(source)
    j = start + 1
    newlines = 0
    out: list[str] = []
    while j < n:
        c = source[j]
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


def _scan_ps_subexpr(source: str, start: int) -> tuple[int, int]:
    """Scan PowerShell `$(...)` subexpression inside a double-quoted string until matching `)`."""
    n = len(source)
    j = start
    depth = 1
    newlines = 0

    while j < n and depth > 0:
        c = source[j]
        if c == "\n":
            newlines += 1
            j += 1
            continue
        if c == "<" and j + 1 < n and source[j + 1] == "#":
            end = source.find("#>", j + 2)
            if end == -1:
                newlines += source[j:].count("\n")
                return n, newlines
            newlines += source[j : end + 2].count("\n")
            j = end + 2
            continue
        if c == "#":
            nl = source.find("\n", j + 1)
            if nl == -1:
                return n, newlines
            newlines += 1
            j = nl + 1
            continue
        if c == "'":
            j, _val, added = _scan_ps_single_quote(source, j)
            newlines += added
            continue
        if c == '"':
            j, _kind, _val, added = _scan_ps_double_quote(source, j)
            newlines += added
            continue
        if c == "(":
            depth += 1
            j += 1
            continue
        if c == ")":
            depth -= 1
            j += 1
            continue
        j += 1

    return j, newlines


def _scan_ps_double_quote(source: str, start: int) -> tuple[int, str, str, int]:
    """Scan PowerShell `"..."` string with backtick escapes, `$(...)`, and `$var` interpolation."""
    n = len(source)
    j = start + 1
    newlines = 0
    is_dynamic = False

    while j < n:
        c = source[j]
        if c == "`":
            if j + 1 < n and source[j + 1] == "\n":
                newlines += 1
            j += 2
            continue
        if c == '"':
            if j + 1 < n and source[j + 1] == '"':
                j += 2
                continue
            raw = source[start + 1 : j]
            if is_dynamic:
                return j + 1, "TEMPLATE_DYNAMIC", raw, newlines
            return j + 1, "STRING", _decode_ps_double(raw), newlines
        if c == "$" and j + 1 < n:
            nxt = source[j + 1]
            if nxt == "(":
                is_dynamic = True
                j, added = _scan_ps_subexpr(source, j + 2)
                newlines += added
                continue
            if nxt.isalpha() or nxt in {"_", "{"}:
                is_dynamic = True
                j += 1
                continue
        if c == "\n":
            newlines += 1
        j += 1

    raw = source[start + 1 : n]
    if is_dynamic:
        return n, "TEMPLATE_DYNAMIC", raw, newlines
    return n, "STRING", _decode_ps_double(raw), newlines


def _try_ps_here_string(source: str, start: int) -> tuple[int, str, str, int] | None:
    """Match PowerShell `@' ... '@` and `@\" ... \"@` here-strings with column-0 terminators."""
    n = len(source)
    if start + 2 >= n or source[start] != "@" or source[start + 1] not in {"'", '"'}:
        return None
    quote = source[start + 1]
    p = start + 2
    while p < n and source[p] in {" ", "\t"}:
        p += 1
    if p < n and source[p] == "\r":
        p += 1
    if p >= n or source[p] != "\n":
        return None

    closing = quote + "@"
    cur = p + 1
    lines_added = 1
    body_lines: list[str] = []

    while cur < n:
        nl = source.find("\n", cur)
        line_end = n if nl == -1 else nl
        raw_line = source[cur:line_end].rstrip("\r")
        if raw_line.startswith(closing):
            close_pos = cur + 2
            body = "\n".join(body_lines)
            if quote == '"' and _has_ps_interpolation(body):
                return close_pos, "TEMPLATE_DYNAMIC", body, lines_added
            return close_pos, "RAW_STRING", body, lines_added
        body_lines.append(raw_line)
        if nl == -1:
            break
        lines_added += 1
        cur = nl + 1

    body = "\n".join(body_lines)
    if quote == '"' and _has_ps_interpolation(body):
        return n, "TEMPLATE_DYNAMIC", body, lines_added
    return n, "RAW_STRING", body, lines_added


def _tokenize_powershell(source: str) -> list[Token]:
    """Pure-stdlib PowerShell lexer handling comments, strings, subexpressions, here-strings, and params."""
    tokens: list[Token] = []
    i = 0
    n = len(source)
    line = 1

    while i < n:
        ch = source[i]

        if ch.isspace():
            if ch == "\n":
                line += 1
            i += 1
            continue

        # Block comment `<# ... #>`
        if ch == "<" and i + 1 < n and source[i + 1] == "#":
            end = source.find("#>", i + 2)
            if end == -1:
                line += source[i:].count("\n")
                break
            line += source[i : end + 2].count("\n")
            i = end + 2
            continue

        # `#` line comment
        if ch == "#":
            nl = source.find("\n", i + 1)
            if nl == -1:
                break
            line += 1
            i = nl + 1
            continue

        # Here-string `@' ... '@` / `@" ... "@`
        if ch == "@":
            hs = _try_ps_here_string(source, i)
            if hs is not None:
                end_pos, kind, val, added = hs
                tokens.append(Token(kind, val, line))
                line += added
                i = end_pos
                continue

        # Single-quoted string `'...'`
        if ch == "'":
            end_pos, val, added = _scan_ps_single_quote(source, i)
            tokens.append(Token("STRING", val, line))
            line += added
            i = end_pos
            continue

        # Double-quoted string `"..."`
        if ch == '"':
            end_pos, kind, val, added = _scan_ps_double_quote(source, i)
            tokens.append(Token(kind, val, line))
            line += added
            i = end_pos
            continue

        # Variables `$var`, `${var}`
        if ch == "$":
            if i + 1 < n and source[i + 1] == "{":
                end = source.find("}", i + 2)
                end_pos = n if end == -1 else end + 1
                tokens.append(Token("VAR", source[i:end_pos], line))
                line += source[i:end_pos].count("\n")
                i = end_pos
                continue
            if i + 1 < n and (source[i + 1].isalpha() or source[i + 1] == "_"):
                j = i + 2
                while j < n and (source[j].isalnum() or source[j] in {"_", ":"}):
                    j += 1
                tokens.append(Token("VAR", source[i:j], line))
                i = j
                continue

        # Named parameter `-Name`, `-Tag`, `-Pending`, `-Skip`, `-ForEach`, `-TestCases`
        if (
            ch == "-"
            and i + 1 < n
            and (source[i + 1].isalpha() or source[i + 1] == "_")
            and (i == 0 or source[i - 1].isspace() or source[i - 1] in {"(", ";", "{"})
        ):
            j = i + 2
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(Token("PARAM", source[i + 1 : j], line))
            i = j
            continue

        # Identifier
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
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


def _is_ps_stmt_start(tokens: Sequence[Token], idx: int) -> bool:
    if idx == 0:
        return True
    prev = tokens[idx - 1]
    if prev.line < tokens[idx].line:
        return True
    if prev.kind == "PUNCT" and prev.value in {";", "{", "}"}:
        return True
    return False


def _is_ps_member_or_decl(tokens: Sequence[Token], idx: int) -> bool:
    if idx == 0:
        return False
    prev = tokens[idx - 1]
    if prev.kind == "PUNCT" and prev.value in {".", ":"}:
        return True
    if prev.kind == "IDENT" and prev.value.lower() in {"function", "filter", "workflow"}:
        return True
    return False


def _consume_ps_value_expr(tokens: Sequence[Token], pos: int, stmt_line: int) -> tuple[list[Token], int]:
    """Consume one PowerShell argument expression (including `@(...)`, `@{...}`, `(...)`, and `.Member`/`[...]` suffixes)."""
    total = len(tokens)
    if pos >= total:
        return [], pos
    start = pos
    tk = tokens[pos]
    # `@(...)` or `@{...}`
    if tk.kind == "PUNCT" and tk.value == "@" and pos + 1 < total and tokens[pos + 1].kind == "PUNCT":
        nxt = tokens[pos + 1].value
        if nxt in {"(", "{"}:
            close_ch = ")" if nxt == "(" else "}"
            after = skip_balanced(tokens, pos + 1, nxt, close_ch)
            end = after if after is not None else pos + 2
        else:
            end = pos + 1
    elif tk.kind == "PUNCT" and tk.value == "(":
        after = skip_balanced(tokens, pos, "(", ")")
        end = after if after is not None else pos + 1
    elif tk.kind == "PUNCT" and tk.value == "[":
        after = skip_balanced(tokens, pos, "[", "]")
        end = after if after is not None else pos + 1
    else:
        if tk.line > stmt_line and tk.kind not in {"STRING", "RAW_STRING", "TEMPLATE_DYNAMIC", "VAR"}:
            return [], pos
        end = pos + 1

    # Consume trailing `.Member`, `::Member`, `[...]`, and attached `(...)` call suffixes on the same line
    expr_line = tokens[end - 1].line
    while end < total and tokens[end].line == expr_line:
        cur = tokens[end]
        if (
            cur.kind == "PUNCT"
            and cur.value == "."
            and end + 1 < total
            and tokens[end + 1].kind == "IDENT"
        ):
            end += 2
            expr_line = tokens[end - 1].line
            if end < total and tokens[end].line == expr_line and tokens[end].kind == "PUNCT" and tokens[end].value == "(":
                after_call = skip_balanced(tokens, end, "(", ")")
                if after_call is not None:
                    end = after_call
                    expr_line = tokens[end - 1].line
            continue
        if (
            cur.kind == "PUNCT"
            and cur.value == ":"
            and end + 2 < total
            and tokens[end + 1].kind == "PUNCT"
            and tokens[end + 1].value == ":"
            and tokens[end + 2].kind == "IDENT"
        ):
            end += 3
            expr_line = tokens[end - 1].line
            if end < total and tokens[end].line == expr_line and tokens[end].kind == "PUNCT" and tokens[end].value == "(":
                after_call = skip_balanced(tokens, end, "(", ")")
                if after_call is not None:
                    end = after_call
                    expr_line = tokens[end - 1].line
            continue
        if cur.kind == "PUNCT" and cur.value == "[":
            after_idx = skip_balanced(tokens, end, "[", "]")
            if after_idx is not None:
                end = after_idx
                expr_line = tokens[end - 1].line
                continue
        break

    return list(tokens[start:end]), end


def _parse_pester_header(
    tokens: Sequence[Token],
    start_idx: int,
    stmt_line: int,
) -> tuple[list[Token], int | None, bool, int]:
    """Parse Pester `Describe`/`Context`/`It` arguments up to `{` or end of statement.

    Returns `(name_tokens, open_brace_idx, has_pending_or_skip, resume_idx)`.
    """
    total = len(tokens)
    pos = start_idx
    name_tokens: list[Token] = []
    explicit_name_tokens: list[Token] = []
    has_pending_or_skip = False
    open_brace_idx: int | None = None
    last_line = stmt_line

    while pos < total:
        tk = tokens[pos]

        # Backtick line continuation in PowerShell
        if tk.kind == "PUNCT" and tk.value == "`":
            pos += 1
            if pos < total:
                last_line = tokens[pos].line
            continue

        if tk.kind == "PUNCT" and tk.value == "{":
            open_brace_idx = pos
            break
        if tk.kind == "PUNCT" and tk.value in {";", "}"}:
            break
        if tk.line > last_line:
            break

        if tk.kind == "PARAM":
            pname = tk.value.lower()
            pos += 1
            has_colon = (
                pos < total
                and tokens[pos].kind == "PUNCT"
                and tokens[pos].value == ":"
            )
            if has_colon:
                pos += 1

            if pname in _PS_SWITCH_PARAMS:
                has_pending_or_skip = True
                if has_colon:
                    _val, pos = _consume_ps_value_expr(tokens, pos, last_line)
                    if pos > 0:
                        last_line = tokens[pos - 1].line
                continue

            if pname in {"test", "fixture"}:
                if pos < total and tokens[pos].kind == "PUNCT" and tokens[pos].value == "{":
                    open_brace_idx = pos
                    # Look ahead past `{ ... }` in case `-Name` / `-Skip` / `-Pending` trails the block
                    after_block = skip_balanced(tokens, pos, "{", "}")
                    if after_block is not None and not explicit_name_tokens and not name_tokens:
                        scan = after_block
                        trail_line = tokens[after_block - 1].line
                        while scan < total:
                            stk = tokens[scan]
                            if stk.kind == "PUNCT" and stk.value == "`":
                                scan += 1
                                if scan < total:
                                    trail_line = tokens[scan].line
                                continue
                            if stk.line > trail_line or (stk.kind == "PUNCT" and stk.value in {";", "}"}):
                                break
                            if stk.kind == "PARAM":
                                tp = stk.value.lower()
                                scan += 1
                                tcolon = (
                                    scan < total
                                    and tokens[scan].kind == "PUNCT"
                                    and tokens[scan].value == ":"
                                )
                                if tcolon:
                                    scan += 1
                                if tp in _PS_SWITCH_PARAMS:
                                    has_pending_or_skip = True
                                    if tcolon:
                                        _v, scan = _consume_ps_value_expr(tokens, scan, trail_line)
                                        if scan > 0:
                                            trail_line = tokens[scan - 1].line
                                    continue
                                if tp == "name":
                                    val_toks, scan = _consume_ps_value_expr(tokens, scan, trail_line)
                                    if val_toks:
                                        explicit_name_tokens = val_toks
                                        trail_line = tokens[scan - 1].line
                                    continue
                                _v, scan = _consume_ps_value_expr(tokens, scan, trail_line)
                                if scan > 0:
                                    trail_line = tokens[scan - 1].line
                                while scan < total and tokens[scan].kind == "PUNCT" and tokens[scan].value == ",":
                                    scan += 1
                                    _v, scan = _consume_ps_value_expr(tokens, scan, trail_line)
                                    if scan > 0:
                                        trail_line = tokens[scan - 1].line
                                continue
                            val_toks, scan = _consume_ps_value_expr(tokens, scan, trail_line)
                            if not val_toks:
                                scan += 1
                                continue
                            trail_line = tokens[scan - 1].line
                            if not name_tokens:
                                name_tokens = val_toks
                    break
                _val, pos = _consume_ps_value_expr(tokens, pos, last_line)
                if pos > 0:
                    last_line = tokens[pos - 1].line
                continue

            if pname == "name":
                val_toks, pos = _consume_ps_value_expr(tokens, pos, last_line)
                if val_toks:
                    explicit_name_tokens = val_toks
                    last_line = tokens[pos - 1].line
                continue

            # Value-taking parameter (`-Tag`, `-ForEach`, `-TestCases`, `-Because`, etc.)
            _val, pos = _consume_ps_value_expr(tokens, pos, last_line)
            if pos > 0:
                last_line = tokens[pos - 1].line
            # Consume comma-separated array items like `-Tag 'Unit', 'Fast'`
            while pos < total and tokens[pos].kind == "PUNCT" and tokens[pos].value == ",":
                pos += 1
                _val, pos = _consume_ps_value_expr(tokens, pos, last_line)
                if pos > 0:
                    last_line = tokens[pos - 1].line
            continue

        # Positional argument
        val_toks, pos = _consume_ps_value_expr(tokens, pos, last_line)
        if not val_toks:
            pos += 1
            continue
        last_line = tokens[pos - 1].line
        if not name_tokens:
            name_tokens = val_toks

    resume_idx = open_brace_idx if open_brace_idx is not None else pos
    return (explicit_name_tokens or name_tokens), open_brace_idx, has_pending_or_skip, resume_idx


def discover_powershell_tests(path: Path) -> DiscoveredFileTests:
    """Extract Pester `Describe`/`Context` nesting and `It` test cases from a `*.Tests.ps1` file."""
    source = path.read_text(encoding="utf-8")
    tokens = _tokenize_powershell(source)
    total = len(tokens)

    brace_stack: list[str | None] = []
    suite_open_braces: dict[int, str] = {}
    raw_literals: list[tuple[tuple[str, ...], str]] = []
    dynamic_count = 0

    i = 0
    while i < total:
        tk = tokens[i]

        if tk.kind == "PUNCT" and tk.value == "{":
            brace_stack.append(suite_open_braces.pop(i, None))
            i += 1
            continue

        if tk.kind == "PUNCT" and tk.value == "}":
            if brace_stack:
                brace_stack.pop()
            i += 1
            continue

        if (
            tk.kind == "IDENT"
            and _is_ps_stmt_start(tokens, i)
            and not _is_ps_member_or_decl(tokens, i)
            and not (i + 1 < total and tokens[i + 1].kind == "PUNCT" and tokens[i + 1].value == "=")
        ):
            lower = tk.value.lower()
            if lower in _PS_PESTER_SUITES:
                name_toks, open_brace, _pending, resume_idx = _parse_pester_header(
                    tokens, i + 1, tk.line
                )
                if (
                    open_brace is not None
                    and len(name_toks) == 1
                    and name_toks[0].kind in {"STRING", "RAW_STRING"}
                ):
                    suite_open_braces[open_brace] = name_toks[0].value
                i = resume_idx if resume_idx > i else i + 1
                continue

            if lower == "it":
                name_toks, open_brace, has_pending_or_skip, resume_idx = _parse_pester_header(
                    tokens, i + 1, tk.line
                )
                if name_toks and (open_brace is not None or has_pending_or_skip):
                    scope = tuple(s for s in brace_stack if s is not None)
                    if len(name_toks) == 1 and name_toks[0].kind in {"STRING", "RAW_STRING"}:
                        raw_literals.append((scope, name_toks[0].value))
                    else:
                        dynamic_count += 1
                i = resume_idx if resume_idx > i else i + 1
                continue

        i += 1

    title_counts = Counter(title for _suites, title in raw_literals)
    literals: list[str] = []
    for suites, title in raw_literals:
        if title_counts[title] > 1 and suites:
            literals.append(" > ".join((*suites, title)))
        else:
            literals.append(title)

    return DiscoveredFileTests(literal_tests=literals, dynamic_count=dynamic_count)
