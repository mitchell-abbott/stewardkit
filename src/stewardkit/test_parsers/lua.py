"""Static Lua (busted & LuaUnit) test discovery."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from pathlib import Path
import re

from stewardkit.test_parsers._c_family import (
    DiscoveredFileTests,
    Token,
    decode_c_string,
    skip_balanced,
)

_LUA_TEST_FILE_RE = re.compile(r"(?:^test_.*|_spec|_test)\.lua$")
_LUA_TOP_TEST_NAME_RE = re.compile(r"^test(?:_|[A-Z])")


def is_lua_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches Lua test file conventions (`*_spec.lua`, `*_test.lua`, `test_*.lua`)."""
    del rel_posix
    return bool(_LUA_TEST_FILE_RE.search(path.name))


def _try_lua_long_bracket(source: str, start: int) -> tuple[int, str, int] | None:
    """Match Lua long brackets `[=[ ... ]=]` with exact `=` count."""
    n = len(source)
    if start >= n or source[start] != "[":
        return None
    p = start + 1
    while p < n and source[p] == "=":
        p += 1
    if p >= n or source[p] != "[":
        return None
    eq_count = p - (start + 1)
    closing = "]" + ("=" * eq_count) + "]"
    body_start = p + 1
    end = source.find(closing, body_start)
    if end == -1:
        body = source[body_start:]
        return n, body, body.count("\n")
    body = source[body_start:end]
    return end + len(closing), body, body.count("\n")


def _scan_lua_quoted(source: str, start: int, quote: str) -> tuple[int, str, int]:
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
            return j + 1, decode_c_string(source[start + 1 : j]), newlines
        if c == "\n":
            newlines += 1
        j += 1
    return n, decode_c_string(source[start + 1 : n]), newlines


def _tokenize_lua(source: str) -> list[Token]:
    """Pure-stdlib Lua lexer handling `--` / `--[=[...]=]` comments and quoted/long-bracket strings."""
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

        # Comments `--[=[ ... ]=]` or `-- ...`
        if ch == "-" and i + 1 < n and source[i + 1] == "-":
            long_c = _try_lua_long_bracket(source, i + 2)
            if long_c is not None:
                end_pos, _body, added = long_c
                line += added
                i = end_pos
                continue
            nl = source.find("\n", i + 2)
            if nl == -1:
                break
            line += 1
            i = nl + 1
            continue

        # Long bracket string `[=[ ... ]=]`
        if ch == "[":
            long_s = _try_lua_long_bracket(source, i)
            if long_s is not None:
                end_pos, body, added = long_s
                if body.startswith("\r\n"):
                    body = body[2:]
                elif body.startswith("\n"):
                    body = body[1:]
                tokens.append(Token("RAW_STRING", body, line))
                line += added
                i = end_pos
                continue

        # Quoted strings `'...'` and `"..."`
        if ch in {'"', "'"}:
            end_pos, val, added = _scan_lua_quoted(source, i, ch)
            tokens.append(Token("STRING", val, line))
            line += added
            i = end_pos
            continue

        # Identifiers
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(Token("IDENT", source[i:j], line))
            i = j
            continue

        # Numbers
        if ch.isdigit():
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "."):
                j += 1
            tokens.append(Token("NUMBER", source[i:j], line))
            i = j
            continue

        tokens.append(Token("PUNCT", ch, line))
        i += 1

    return tokens


def _read_first_lua_arg(
    tokens: Sequence[Token],
    open_paren_idx: int,
) -> tuple[list[Token], str | None]:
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


def _is_lua_member_access(tokens: Sequence[Token], idx: int) -> bool:
    if idx == 0:
        return False
    prev = tokens[idx - 1]
    if prev.kind != "PUNCT" or prev.value not in {".", ":"}:
        return False
    # Reject Lua `..` concat, `...` vararg, and `::label::` delimiters
    if idx >= 2 and tokens[idx - 2].kind == "PUNCT" and tokens[idx - 2].value == prev.value:
        return False
    return True


def _is_lua_stmt_start(tokens: Sequence[Token], idx: int) -> bool:
    if idx == 0:
        return True
    prev = tokens[idx - 1]
    if prev.line < tokens[idx].line:
        return True
    if prev.kind == "PUNCT" and prev.value in {";", ")"}:
        return True
    if prev.kind == "IDENT" and prev.value in {"do", "then", "else", "end", "repeat"}:
        return True
    return False


def discover_lua_tests(path: Path) -> DiscoveredFileTests:
    """Extract busted (`describe`/`context`/`it`/`pending`) and LuaUnit test functions."""
    source = path.read_text(encoding="utf-8")
    tokens = _tokenize_lua(source)
    total = len(tokens)

    # Track `end`-terminated Lua blocks: `function`, `if`, `do` (covers `for..do`, `while..do`, bare `do`)
    block_stack: list[str | None] = []
    brace_depth = 0
    describe_fn_indices: dict[int, str] = {}
    raw_literals: list[tuple[tuple[str, ...], str]] = []
    dynamic_count = 0

    i = 0
    while i < total:
        tk = tokens[i]

        if tk.kind == "PUNCT":
            if tk.value == "{":
                brace_depth += 1
            elif tk.value == "}":
                brace_depth = max(0, brace_depth - 1)
            i += 1
            continue

        # `end` pops innermost `end`-terminated block
        if tk.kind == "IDENT" and tk.value == "end" and not _is_lua_member_access(tokens, i):
            if block_stack:
                block_stack.pop()
            i += 1
            continue

        # `if` and `do` open an `end`-terminated block
        if (
            tk.kind == "IDENT"
            and tk.value in {"if", "do"}
            and not _is_lua_member_access(tokens, i)
        ):
            block_stack.append(None)
            i += 1
            continue

        # `function` opens an `end`-terminated block + checks LuaUnit non-local declarations
        if tk.kind == "IDENT" and tk.value == "function" and not _is_lua_member_access(tokens, i):
            suite_name = describe_fn_indices.pop(i, None)
            block_stack.append(suite_name)
            is_local = i > 0 and tokens[i - 1].kind == "IDENT" and tokens[i - 1].value == "local"
            if not is_local and len(block_stack) == 1:
                # Named function: `function [M.]Suite[:|.]testMethod(` or `function test_something(`
                if i + 1 < total and tokens[i + 1].kind == "IDENT":
                    parts = [tokens[i + 1].value]
                    pos = i + 2
                    while (
                        pos + 1 < total
                        and tokens[pos].kind == "PUNCT"
                        and tokens[pos].value == "."
                        and tokens[pos + 1].kind == "IDENT"
                    ):
                        parts.append(tokens[pos + 1].value)
                        pos += 2
                    if (
                        pos + 1 < total
                        and tokens[pos].kind == "PUNCT"
                        and tokens[pos].value == ":"
                        and tokens[pos + 1].kind == "IDENT"
                    ):
                        parts.append(tokens[pos + 1].value)
                        pos += 2
                    if pos < total and tokens[pos].kind == "PUNCT" and tokens[pos].value == "(":
                        if len(parts) >= 2:
                            if parts[-1].lower().startswith("test"):
                                raw_literals.append(((), ".".join(parts)))
                        elif _LUA_TOP_TEST_NAME_RE.match(parts[0]):
                            raw_literals.append(((), parts[0]))
                # Assigned anonymous function: `[M.]Suite.testAdd = function() end` or `test_foo = function() end`
                elif (
                    brace_depth == 0
                    and i + 1 < total
                    and tokens[i + 1].kind == "PUNCT"
                    and tokens[i + 1].value == "("
                    and i >= 2
                    and tokens[i - 1].kind == "PUNCT"
                    and tokens[i - 1].value == "="
                    and tokens[i - 2].kind == "IDENT"
                ):
                    parts = [tokens[i - 2].value]
                    pos = i - 3
                    while (
                        pos >= 1
                        and tokens[pos].kind == "PUNCT"
                        and tokens[pos].value == "."
                        and tokens[pos - 1].kind == "IDENT"
                    ):
                        parts.append(tokens[pos - 1].value)
                        pos -= 2
                    parts.reverse()
                    lhs_start = pos + 1
                    lhs_is_local = (
                        lhs_start > 0
                        and tokens[lhs_start - 1].kind == "IDENT"
                        and tokens[lhs_start - 1].value == "local"
                    )
                    if not lhs_is_local and _is_lua_stmt_start(tokens, lhs_start):
                        if len(parts) >= 2:
                            if parts[-1].lower().startswith("test"):
                                raw_literals.append(((), ".".join(parts)))
                        elif _LUA_TOP_TEST_NAME_RE.match(parts[0]):
                            raw_literals.append(((), parts[0]))
            i += 1
            continue

        # busted `describe("suite", function() ... end)` / `context("suite", function() ... end)`
        if (
            tk.kind == "IDENT"
            and tk.value in {"describe", "context"}
            and not _is_lua_member_access(tokens, i)
            and _is_lua_stmt_start(tokens, i)
            and (i == 0 or not (tokens[i - 1].kind == "IDENT" and tokens[i - 1].value == "function"))
            and i + 1 < total
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].value == "("
        ):
            arg_tokens, term = _read_first_lua_arg(tokens, i + 1)
            if (
                term == ","
                and len(arg_tokens) == 1
                and arg_tokens[0].kind in {"STRING", "RAW_STRING"}
            ):
                suite_title = arg_tokens[0].value
                after_call = skip_balanced(tokens, i + 1, "(", ")")
                limit = after_call - 1 if after_call is not None else total
                # Locate callback `function` inside remaining args
                scan = i + 2
                depth = 0
                saw_comma = False
                while scan < limit:
                    stk = tokens[scan]
                    if stk.kind == "PUNCT" and stk.value in {"(", "[", "{"}:
                        depth += 1
                    elif stk.kind == "PUNCT" and stk.value in {")", "]", "}"}:
                        depth = max(0, depth - 1)
                    elif stk.kind == "PUNCT" and stk.value == "," and depth == 0:
                        saw_comma = True
                    elif saw_comma and depth == 0 and stk.kind == "IDENT" and stk.value == "function":
                        describe_fn_indices[scan] = suite_title
                        break
                    scan += 1
            i += 2
            continue

        # busted `it("name", function() ... end)` / `pending("name", ...)`
        if (
            tk.kind == "IDENT"
            and tk.value in {"it", "pending"}
            and not _is_lua_member_access(tokens, i)
            and _is_lua_stmt_start(tokens, i)
            and (i == 0 or not (tokens[i - 1].kind == "IDENT" and tokens[i - 1].value == "function"))
            and i + 1 < total
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].value == "("
        ):
            arg_tokens, term = _read_first_lua_arg(tokens, i + 1)
            valid_term = term == "," or (tk.value == "pending" and term == ")")
            if valid_term and arg_tokens:
                scope = tuple(s for s in block_stack if s is not None)
                if len(arg_tokens) == 1 and arg_tokens[0].kind in {"STRING", "RAW_STRING"}:
                    raw_literals.append((scope, arg_tokens[0].value))
                else:
                    dynamic_count += 1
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
