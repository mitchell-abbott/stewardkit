"""Static Elixir (`*_test.exs` ExUnit `describe` / `test`) test discovery."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from stewardkit.test_parsers._c_family import (
    DiscoveredFileTests,
    Token,
    decode_c_string,
    skip_balanced,
)

_SIGIL_CLOSE_DELIMS = {
    "(": ")",
    "[": "]",
    "{": "}",
    "<": ">",
    "/": "/",
    "|": "|",
    '"': '"',
    "'": "'",
}
_PAIRED_SIGIL_DELIMS = frozenset({"(", "[", "{", "<"})
_ELIXIR_DECL_PREV_IDENTS = frozenset(
    {"def", "defp", "defmacro", "defmacrop", "alias", "import", "use", "require"}
)


def is_elixir_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` is an Elixir ExUnit test file (`*_test.exs`)."""
    del rel_posix
    return path.name.endswith("_test.exs")


def _scan_elixir_interp_expr(source: str, start: int) -> tuple[int, int]:
    """Scan inside an Elixir `#{...}` interpolation expression until matching `}`."""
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
        if c == "#":
            nl = source.find("\n", j + 1)
            if nl == -1:
                return n, newlines
            newlines += 1
            j = nl + 1
            continue
        if c == "~":
            sigil = _scan_elixir_sigil(source, j)
            if sigil is not None:
                j, _kind, _val, added = sigil
                newlines += added
                continue
        if c in {'"', "'"}:
            j, _kind, _val, added = _scan_elixir_quoted(source, j, c)
            newlines += added
            continue
        if (
            c == "?"
            and j + 1 < n
            and not source[j + 1].isspace()
            and (j == 0 or not (source[j - 1].isalnum() or source[j - 1] == "_"))
        ):
            j += 3 if source[j + 1] == "\\" and j + 2 < n else 2
            continue
        if c == "{":
            depth += 1
            j += 1
            continue
        if c == "}":
            depth -= 1
            j += 1
            continue
        j += 1

    return j, newlines


def _is_elixir_heredoc_close(source: str, pos: int) -> bool:
    """Return True iff `pos` is preceded only by horizontal whitespace since line start."""
    line_start = source.rfind("\n", 0, pos) + 1
    return all(ch in {" ", "\t"} for ch in source[line_start:pos])


def _scan_elixir_quoted(source: str, start: int, quote: str) -> tuple[int, str, str, int]:
    """Scan Elixir `"..."`, `'...'`, `\"\"\"...\"\"\"`, or `'''...'''` with `#{...}` interpolation."""
    n = len(source)
    triple = quote * 3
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
        if is_triple and source.startswith(triple, j) and _is_elixir_heredoc_close(source, j):
            raw_body = source[body_start:j]
            if is_dynamic:
                return j + 3, "TEMPLATE_DYNAMIC", raw_body, newlines
            return j + 3, "RAW_STRING", raw_body, newlines
        if not is_triple and c == quote:
            raw_body = source[body_start:j]
            if is_dynamic:
                return j + 1, "TEMPLATE_DYNAMIC", raw_body, newlines
            tok_kind = "STRING" if quote == '"' else "CHARLIST"
            return j + 1, tok_kind, decode_c_string(raw_body), newlines
        if c == "#" and j + 1 < n and source[j + 1] == "{":
            is_dynamic = True
            j, added = _scan_elixir_interp_expr(source, j + 2)
            newlines += added
            continue
        if c == "\n":
            newlines += 1
        j += 1

    raw_body = source[body_start:n]
    if is_dynamic:
        return n, "TEMPLATE_DYNAMIC", raw_body, newlines
    if is_triple:
        return n, "RAW_STRING", raw_body, newlines
    return n, ("STRING" if quote == '"' else "CHARLIST"), decode_c_string(raw_body), newlines


def _scan_elixir_sigil(source: str, start: int) -> tuple[int, str, str, int] | None:
    """Scan Elixir `~s(...)`, `~S(...)`, `~r/.../i`, `~s\"\"\"...\"\"\"` sigils."""
    n = len(source)
    if start + 2 >= n or source[start] != "~":
        return None
    p = start + 1
    first = source[p]
    if not first.isalpha():
        return None
    is_upper = first.isupper()
    if is_upper:
        while p < n and (source[p].isupper() or source[p].isdigit()):
            p += 1
    else:
        p += 1

    if p >= n:
        return None
    open_delim = source[p]
    close_delim = _SIGIL_CLOSE_DELIMS.get(open_delim)
    if close_delim is None:
        return None

    newlines = 0
    is_dynamic = False

    # Heredoc sigils: `~s"""..."""` / `~S"""..."""` / `~s'''...'''` / `~S'''...'''`
    if open_delim in {'"', "'"} and source.startswith(open_delim * 3, p):
        triple = open_delim * 3
        body_start = p + 3
        j = body_start
        while j < n:
            if not is_upper and source[j] == "\\":
                if j + 1 < n and source[j + 1] == "\n":
                    newlines += 1
                j += 2
                continue
            if source.startswith(triple, j) and _is_elixir_heredoc_close(source, j):
                body = source[body_start:j]
                j += 3
                while j < n and source[j].isalpha():
                    j += 1
                return j, ("TEMPLATE_DYNAMIC" if is_dynamic else "RAW_STRING"), body, newlines
            if not is_upper and source[j] == "#" and j + 1 < n and source[j + 1] == "{":
                is_dynamic = True
                j, added = _scan_elixir_interp_expr(source, j + 2)
                newlines += added
                continue
            if source[j] == "\n":
                newlines += 1
            j += 1
        return n, ("TEMPLATE_DYNAMIC" if is_dynamic else "RAW_STRING"), source[body_start:], newlines

    is_paired = open_delim in _PAIRED_SIGIL_DELIMS
    body_start = p + 1
    j = body_start
    depth = 1

    while j < n:
        c = source[j]
        if c == "\\":
            if not is_upper:
                if j + 1 < n and source[j + 1] == "\n":
                    newlines += 1
                j += 2
                continue
            if j + 1 < n and (
                source[j + 1] in {"\\", close_delim}
                or (is_paired and source[j + 1] == open_delim)
            ):
                j += 2
                continue
        if not is_upper and c == "#" and j + 1 < n and source[j + 1] == "{":
            is_dynamic = True
            j, added = _scan_elixir_interp_expr(source, j + 2)
            newlines += added
            continue
        if is_paired and c == open_delim:
            depth += 1
            j += 1
            continue
        if c == close_delim:
            depth -= 1
            if depth == 0:
                body = source[body_start:j]
                j += 1
                while j < n and source[j].isalpha():
                    j += 1
                return j, ("TEMPLATE_DYNAMIC" if is_dynamic else "RAW_STRING"), body, newlines
            j += 1
            continue
        if c == "\n":
            newlines += 1
        j += 1

    return n, ("TEMPLATE_DYNAMIC" if is_dynamic else "RAW_STRING"), source[body_start:], newlines


def _tokenize_elixir(source: str) -> list[Token]:
    """Lightweight pure-stdlib Elixir lexer handling comments, strings, heredocs, sigils, atoms, and keywords."""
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

        # `#` line comment
        if ch == "#":
            nl = source.find("\n", i + 1)
            if nl == -1:
                break
            line += 1
            i = nl + 1
            continue

        # Character codepoint literal (`?a`, `?"`, `?'`, `?#`, `?\\`)
        if (
            ch == "?"
            and i + 1 < n
            and not source[i + 1].isspace()
            and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_"))
        ):
            step = 3 if source[i + 1] == "\\" and i + 2 < n else 2
            tokens.append(Token("NUMBER", source[i : i + step], line))
            i += step
            continue

        # Sigils `~s(...)`, `~S(...)`, `~r/.../`
        if ch == "~":
            sigil = _scan_elixir_sigil(source, i)
            if sigil is not None:
                end_pos, kind, val, added = sigil
                tokens.append(Token(kind, val, line))
                line += added
                i = end_pos
                continue

        # Strings, heredocs, and charlists
        if ch in {'"', "'"}:
            end_pos, kind, val, added = _scan_elixir_quoted(source, i, ch)
            tokens.append(Token(kind, val, line))
            line += added
            i = end_pos
            continue

        # Atoms `:foo`, `:"quoted"`, `:'quoted'`
        if ch == ":" and i + 1 < n and source[i + 1] != ":":
            nxt = source[i + 1]
            if nxt in {'"', "'"}:
                end_pos, _kind, val, added = _scan_elixir_quoted(source, i + 1, nxt)
                tokens.append(Token("ATOM", val, line))
                line += added
                i = end_pos
                continue
            if nxt.isalpha() or nxt == "_":
                j = i + 2
                while j < n and (source[j].isalnum() or source[j] in {"_", "@"}):
                    j += 1
                if j < n and source[j] in {"?", "!"}:
                    j += 1
                tokens.append(Token("ATOM", source[i + 1 : j], line))
                i = j
                continue

        # Identifiers and keyword-list keys (`test:`, `do:`)
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            if j < n and source[j] in {"?", "!"}:
                j += 1
            ident = source[i:j]
            if j < n and source[j] == ":" and not (j + 1 < n and source[j + 1] == ":"):
                tokens.append(Token("KW_KEY", ident, line))
                i = j + 1
                continue
            tokens.append(Token("IDENT", ident, line))
            i = j
            continue

        # Numbers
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


def _read_first_elixir_paren_arg(
    tokens: Sequence[Token],
    open_paren_idx: int,
) -> tuple[list[Token], str | None]:
    """Read first argument inside `(...)` up to top-level `,` or `)`."""
    arg_tokens: list[Token] = []
    depth = 0
    scan = open_paren_idx + 1
    total = len(tokens)
    term: str | None = None
    while scan < total:
        tk = tokens[scan]
        if tk.kind == "PUNCT" and tk.value in {"(", "[", "{"}:
            depth += 1
            arg_tokens.append(tk)
        elif tk.kind == "PUNCT" and tk.value in {")", "]", "}"}:
            if depth == 0 and tk.value == ")":
                term = ")"
                break
            depth = max(0, depth - 1)
            arg_tokens.append(tk)
        elif tk.kind == "PUNCT" and tk.value == "," and depth == 0:
            term = ","
            break
        else:
            arg_tokens.append(tk)
        scan += 1
    return arg_tokens, term


def _is_elixir_member_or_decl(tokens: Sequence[Token], idx: int) -> bool:
    if idx == 0:
        return False
    prev = tokens[idx - 1]
    if prev.kind == "PUNCT" and prev.value == ".":
        return True
    if prev.kind == "IDENT" and prev.value in _ELIXIR_DECL_PREV_IDENTS:
        return True
    return False


def _is_elixir_stmt_start(tokens: Sequence[Token], idx: int) -> bool:
    """Return True iff `tokens[idx]` starts an Elixir statement or block-body expression."""
    if idx == 0:
        return True
    prev = tokens[idx - 1]
    if prev.line < tokens[idx].line:
        return True
    if prev.kind == "PUNCT" and prev.value == ";":
        return True
    if prev.kind == "IDENT" and prev.value == "do":
        return True
    if prev.kind == "KW_KEY" and prev.value == "do":
        return True
    if (
        prev.kind == "PUNCT"
        and prev.value == ">"
        and idx >= 2
        and tokens[idx - 2].kind == "PUNCT"
        and tokens[idx - 2].value == "-"
    ):
        return True
    return False


def discover_elixir_tests(path: Path) -> DiscoveredFileTests:
    """Extract ExUnit `test` registrations and `describe` nesting from an Elixir `*_test.exs` file."""
    source = path.read_text(encoding="utf-8")
    tokens = _tokenize_elixir(source)
    total = len(tokens)

    block_stack: list[str | None] = []
    pending_describe: str | None = None
    raw_literals: list[tuple[tuple[str, ...], str]] = []
    dynamic_count = 0

    i = 0
    while i < total:
        tk = tokens[i]

        if tk.kind == "KW_KEY" and tk.value == "do":
            pending_describe = None
            i += 1
            continue

        if tk.kind == "IDENT" and tk.value == "do" and not _is_elixir_member_or_decl(tokens, i):
            block_stack.append(pending_describe)
            pending_describe = None
            i += 1
            continue

        if tk.kind == "IDENT" and tk.value == "fn" and not _is_elixir_member_or_decl(tokens, i):
            block_stack.append(None)
            i += 1
            continue

        if tk.kind == "IDENT" and tk.value == "end" and not _is_elixir_member_or_decl(tokens, i):
            if block_stack:
                block_stack.pop()
            pending_describe = None
            i += 1
            continue

        # `describe "suite" do ... end` or `describe("suite", do: ...)`
        if (
            tk.kind == "IDENT"
            and tk.value == "describe"
            and not _is_elixir_member_or_decl(tokens, i)
            and _is_elixir_stmt_start(tokens, i)
            and i + 1 < total
        ):
            nxt = tokens[i + 1]
            if nxt.kind in {"STRING", "RAW_STRING"}:
                pending_describe = nxt.value
                i += 2
                continue
            if nxt.kind == "PUNCT" and nxt.value == "(":
                arg_tokens, _term = _read_first_elixir_paren_arg(tokens, i + 1)
                after_call = skip_balanced(tokens, i + 1, "(", ")")
                if (
                    after_call is not None
                    and after_call < total
                    and tokens[after_call].kind == "IDENT"
                    and tokens[after_call].value == "do"
                ):
                    if len(arg_tokens) == 1 and arg_tokens[0].kind in {"STRING", "RAW_STRING"}:
                        pending_describe = arg_tokens[0].value
                    i = after_call
                    continue
                i += 2
                continue

        # `test "name" do`, `test "name", ctx do`, `test("name", ...)`, `test "name"` (pending)
        if (
            tk.kind == "IDENT"
            and tk.value == "test"
            and not _is_elixir_member_or_decl(tokens, i)
            and _is_elixir_stmt_start(tokens, i)
            and i + 1 < total
        ):
            current_scope = tuple(s for s in block_stack if s is not None)
            nxt = tokens[i + 1]

            # Parenthesized `test("name", ...)`
            if nxt.kind == "PUNCT" and nxt.value == "(":
                arg_tokens, _term = _read_first_elixir_paren_arg(tokens, i + 1)
                after_call = skip_balanced(tokens, i + 1, "(", ")")
                if arg_tokens:
                    if len(arg_tokens) == 1 and arg_tokens[0].kind in {"STRING", "RAW_STRING"}:
                        raw_literals.append((current_scope, arg_tokens[0].value))
                    else:
                        dynamic_count += 1
                i = after_call if after_call is not None else i + 2
                continue

            # Unparenthesized literal or concatenated string
            if nxt.kind in {"STRING", "RAW_STRING"}:
                is_concat = (
                    i + 3 < total
                    and tokens[i + 2].kind == "PUNCT"
                    and tokens[i + 2].value == "<"
                    and tokens[i + 3].kind == "PUNCT"
                    and tokens[i + 3].value == ">"
                )
                if is_concat:
                    dynamic_count += 1
                else:
                    raw_literals.append((current_scope, nxt.value))
                i += 2
                continue

            # Unparenthesized interpolated string `test "handles #{x}" do`
            if nxt.kind == "TEMPLATE_DYNAMIC":
                dynamic_count += 1
                i += 2
                continue

            # Unparenthesized variable/expr `test name do` or `test name, ctx do` (skip `test = 1`)
            if nxt.kind == "IDENT" and nxt.value not in {"do", "end"}:
                scan = i + 2
                while scan < total and tokens[scan].line == tk.line:
                    stk = tokens[scan]
                    if stk.kind == "PUNCT" and stk.value == "=":
                        break
                    if (stk.kind == "IDENT" and stk.value == "do") or (
                        stk.kind == "PUNCT" and stk.value == ","
                    ) or (stk.kind == "KW_KEY" and stk.value == "do"):
                        dynamic_count += 1
                        break
                    scan += 1
                i += 2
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
