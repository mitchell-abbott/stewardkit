"""Static R (`test-*.R` / `test_*.R` `testthat` `test_that` & `describe`/`it`) test discovery."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from pathlib import Path
import re

from stewardkit.test_parsers._c_family import (
    DiscoveredFileTests,
    Token,
    decode_c_string,
)

_R_TEST_FILE_RE = re.compile(r"^test[-_].*\.[Rr]$")
_R_RAW_CLOSERS = {"(": ")", "{": "}", "[": "]"}


def is_r_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches R `testthat` naming (`test-*.R`, `test_*.R`, case-insensitive `.r`)."""
    del rel_posix
    return bool(_R_TEST_FILE_RE.search(path.name))


def _try_r_raw_string(source: str, start: int) -> tuple[int, str, int] | None:
    """Match R 4.0+ raw strings `r"(...)"`, `r"-(...)-"`, `r"{...}"`, `r"[...]"`, `R'(...)'`."""
    n = len(source)
    if start + 3 >= n or source[start] not in {"r", "R"} or source[start + 1] not in {'"', "'"}:
        return None
    quote = source[start + 1]
    p = start + 2
    dash_start = p
    while p < n and source[p] == "-":
        p += 1
    if p >= n or source[p] not in _R_RAW_CLOSERS:
        return None
    dashes = p - dash_start
    close_bracket = _R_RAW_CLOSERS[source[p]]
    closing = close_bracket + ("-" * dashes) + quote
    body_start = p + 1
    end = source.find(closing, body_start)
    if end == -1:
        body = source[body_start:]
        return n, body, body.count("\n")
    body = source[body_start:end]
    return end + len(closing), body, body.count("\n")


def _scan_r_quoted(source: str, start: int, quote: str) -> tuple[int, str, int]:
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


def _tokenize_r(source: str) -> list[Token]:
    """Pure-stdlib R lexer handling `#` comments, strings, R 4.0+ raw strings, and backtick idents."""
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

        # R 4.0+ raw string `r"(...)"`, `R'-(...)-'`
        if ch in {"r", "R"}:
            raw_s = _try_r_raw_string(source, i)
            if raw_s is not None:
                end_pos, body, added = raw_s
                tokens.append(Token("RAW_STRING", body, line))
                line += added
                i = end_pos
                continue

        # Quoted strings `'...'` / `"..."`
        if ch in {'"', "'"}:
            end_pos, val, added = _scan_r_quoted(source, i, ch)
            tokens.append(Token("STRING", val, line))
            line += added
            i = end_pos
            continue

        # Backtick identifier `` `...` ``
        if ch == "`":
            j = i + 1
            while j < n:
                if source[j] == "\\":
                    if j + 1 < n and source[j + 1] == "\n":
                        line += 1
                    j += 2
                    continue
                if source[j] == "`":
                    tokens.append(Token("BACKTICK_IDENT", source[i + 1 : j], line))
                    i = j + 1
                    break
                if source[j] == "\n":
                    line += 1
                j += 1
            else:
                tokens.append(Token("BACKTICK_IDENT", source[i + 1 :], line))
                i = n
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


def _is_r_valid_testthat_call(tokens: Sequence[Token], idx: int) -> bool:
    """Return True if `tokens[idx]` is a bare or `testthat::`-qualified call (never `obj$fn` or `other::fn`)."""
    if idx == 0:
        return True
    prev = tokens[idx - 1]
    if prev.kind == "PUNCT" and prev.value in {"$", "@", "."}:
        return False
    if prev.kind == "PUNCT" and prev.value == ":":
        # Allow `testthat::fn` only; reject `otherpkg::fn` and `my.testthat::fn`
        if (
            idx >= 3
            and tokens[idx - 2].kind == "PUNCT"
            and tokens[idx - 2].value == ":"
            and tokens[idx - 3].kind == "IDENT"
            and tokens[idx - 3].value == "testthat"
            and not (
                idx >= 4
                and tokens[idx - 4].kind == "PUNCT"
                and tokens[idx - 4].value in {".", "$", "@", ":"}
            )
        ):
            return True
        return False
    return True


def _split_r_call_args(
    tokens: Sequence[Token],
    open_paren_idx: int,
) -> tuple[list[tuple[str | None, list[Token], int]], int]:
    """Split `(...)` into `(kw_name | None, value_tokens, value_start_idx)` entries."""
    total = len(tokens)
    raw_args: list[tuple[list[Token], int]] = []
    cur: list[Token] = []
    cur_start = open_paren_idx + 1
    depth = 0
    pos = open_paren_idx + 1

    while pos < total:
        tk = tokens[pos]
        if tk.kind == "PUNCT":
            if tk.value in {"(", "[", "{"}:
                depth += 1
                cur.append(tk)
            elif tk.value in {")", "]", "}"}:
                if depth == 0 and tk.value == ")":
                    if cur or raw_args:
                        raw_args.append((cur, cur_start))
                    pos += 1
                    break
                depth = max(0, depth - 1)
                cur.append(tk)
            elif tk.value == "," and depth == 0:
                raw_args.append((cur, cur_start))
                cur = []
                cur_start = pos + 1
            else:
                cur.append(tk)
        else:
            cur.append(tk)
        pos += 1
    else:
        if cur:
            raw_args.append((cur, cur_start))

    parsed: list[tuple[str | None, list[Token], int]] = []
    for arg_toks, start in raw_args:
        if (
            len(arg_toks) >= 2
            and arg_toks[0].kind == "IDENT"
            and arg_toks[1].kind == "PUNCT"
            and arg_toks[1].value == "="
            and not (len(arg_toks) >= 3 and arg_toks[2].kind == "PUNCT" and arg_toks[2].value == "=")
        ):
            parsed.append((arg_toks[0].value, arg_toks[2:], start + 2))
        else:
            parsed.append((None, arg_toks, start))
    return parsed, pos


def _matches_r_desc_kw(name: str | None, kw_name: str) -> bool:
    """Match exact `kw_name` or unique R partial argument prefix (excluding prefixes of `code`)."""
    if not name:
        return False
    if name == kw_name:
        return True
    return kw_name.startswith(name) and not "code".startswith(name)


def _extract_r_desc_arg(
    args: Sequence[tuple[str | None, list[Token], int]],
    kw_name: str,
) -> list[Token]:
    """Extract exact or unique-prefix `kw_name = ...` argument, or fall back to first positional arg."""
    for name, val_toks, _start in args:
        if name == kw_name:
            return val_toks
    for name, val_toks, _start in args:
        if _matches_r_desc_kw(name, kw_name):
            return val_toks
    for name, val_toks, _start in args:
        if name is None:
            return val_toks
    return []


def _find_r_describe_body_braces(tokens: Sequence[Token]) -> dict[int, str]:
    """Map the opening `{` index of each `describe("suite", { ... })` body to its suite title."""
    braces: dict[int, str] = {}
    total = len(tokens)
    idx = 0

    while idx < total:
        tk = tokens[idx]
        if (
            tk.kind != "IDENT"
            or tk.value != "describe"
            or not _is_r_valid_testthat_call(tokens, idx)
            or idx + 1 >= total
            or tokens[idx + 1].kind != "PUNCT"
            or tokens[idx + 1].value != "("
        ):
            idx += 1
            continue

        call_idx = idx + 1
        args, _after = _split_r_call_args(tokens, call_idx)
        desc_toks = _extract_r_desc_arg(args, "description")
        if len(desc_toks) == 1 and desc_toks[0].kind in {"STRING", "RAW_STRING"}:
            suite_title = desc_toks[0].value
            # Locate `code = { ... }` or the second argument's opening `{`
            code_start: int | None = None
            for name, val_toks, vstart in args:
                if name == "code" and val_toks and val_toks[0].kind == "PUNCT" and val_toks[0].value == "{":
                    code_start = vstart
                    break
            if code_start is None:
                for name, val_toks, vstart in args:
                    if name is None and val_toks and val_toks[0].kind == "PUNCT" and val_toks[0].value == "{":
                        code_start = vstart
                        break
            if code_start is not None:
                braces[code_start] = suite_title
        idx = call_idx + 1

    return braces


def discover_r_tests(path: Path) -> DiscoveredFileTests:
    """Extract `testthat` `test_that(...)` and `describe(...)`/`it(...)` cases from an R test file."""
    source = path.read_text(encoding="utf-8")
    tokens = _tokenize_r(source)
    total = len(tokens)

    # Pass 1: enclosing `describe(...)` scopes per token position
    describe_braces = _find_r_describe_body_braces(tokens)
    brace_stack: list[str | None] = []
    scope_at_token: list[tuple[str, ...]] = [()] * total
    for i, tk in enumerate(tokens):
        scope_at_token[i] = tuple(s for s in brace_stack if s is not None)
        if tk.kind == "PUNCT" and tk.value == "{":
            brace_stack.append(describe_braces.get(i))
        elif tk.kind == "PUNCT" and tk.value == "}":
            if brace_stack:
                brace_stack.pop()

    # Pass 2: collect `test_that(...)` and `it(...)` registrations
    raw_literals: list[tuple[tuple[str, ...], str]] = []
    dynamic_count = 0

    idx = 0
    while idx < total:
        tk = tokens[idx]
        if (
            tk.kind != "IDENT"
            or tk.value not in {"test_that", "it"}
            or not _is_r_valid_testthat_call(tokens, idx)
            or idx + 1 >= total
            or tokens[idx + 1].kind != "PUNCT"
            or tokens[idx + 1].value != "("
        ):
            idx += 1
            continue

        call_idx = idx + 1
        args, _after = _split_r_call_args(tokens, call_idx)
        kw_name = "desc" if tk.value == "test_that" else "description"
        desc_toks = _extract_r_desc_arg(args, kw_name)
        scope = scope_at_token[idx]

        # `test_that` requires >= 2 args (or explicit/prefix `desc=`); `it` allows pending 1-arg string inside `describe`
        has_enough_args = (
            len(args) >= 2
            or any(_matches_r_desc_kw(name, kw_name) for name, _v, _s in args)
            or (
                tk.value == "it"
                and bool(scope)
                and len(desc_toks) == 1
                and desc_toks[0].kind in {"STRING", "RAW_STRING"}
            )
        )
        if has_enough_args and desc_toks:
            if len(desc_toks) == 1 and desc_toks[0].kind in {"STRING", "RAW_STRING"}:
                raw_literals.append((scope, desc_toks[0].value))
            else:
                dynamic_count += 1

        idx = call_idx + 1

    title_counts = Counter(title for _suites, title in raw_literals)
    literals: list[str] = []
    for suites, title in raw_literals:
        if title_counts[title] > 1 and suites:
            literals.append(" > ".join((*suites, title)))
        else:
            literals.append(title)

    return DiscoveredFileTests(literal_tests=literals, dynamic_count=dynamic_count)
