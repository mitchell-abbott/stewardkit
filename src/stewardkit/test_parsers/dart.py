"""Static Dart / Flutter (`group`, `test`, `testWidgets`) test discovery."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from stewardkit.test_parsers._c_family import (
    DiscoveredFileTests,
    LexerConfig,
    Token,
    skip_balanced,
    tokenize_c_family,
)

_DART_LEXER_CONFIG = LexerConfig(
    nested_block_comments=True,
    single_quote_strings=True,
    dart_strings=True,
)

_DART_DECL_PREV_IDENTS = frozenset(
    {
        "void",
        "Future",
        "Stream",
        "class",
        "mixin",
        "enum",
        "typedef",
        "extension",
        "var",
        "final",
        "const",
        "dynamic",
        "Function",
        "bool",
        "int",
        "double",
        "num",
        "String",
        "get",
        "set",
    }
)


def is_dart_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` is a Dart/Flutter test file (`*_test.dart`)."""
    del rel_posix
    return path.name.endswith("_test.dart")


def _read_first_dart_arg(
    tokens: Sequence[Token],
    open_paren_idx: int,
) -> tuple[list[Token], str | None, int]:
    """Read tokens of the first argument inside `(...)` up to top-level `,` or `)`."""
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
    return arg_tokens, term, scan


def _static_dart_string_literal(arg_tokens: Sequence[Token]) -> str | None:
    """Return concatenated static string value if `arg_tokens` is purely static Dart strings."""
    if not arg_tokens:
        return None
    if all(tk.kind in {"STRING", "RAW_STRING"} for tk in arg_tokens):
        return "".join(tk.value for tk in arg_tokens)
    return None


def _is_dart_member_or_decl(tokens: Sequence[Token], idx: int) -> bool:
    if idx == 0:
        return False
    prev = tokens[idx - 1]
    if prev.kind == "PUNCT" and prev.value in {".", ">"}:
        return True
    if prev.kind == "IDENT" and prev.value in _DART_DECL_PREV_IDENTS:
        return True
    return False


def _find_dart_group_body_braces(tokens: Sequence[Token]) -> dict[int, str]:
    """Map the opening `{` index of each `group("suite", () { ... })` callback to its title."""
    braces: dict[int, str] = {}
    total = len(tokens)
    idx = 0

    while idx < total:
        tk = tokens[idx]
        if (
            tk.kind != "IDENT"
            or tk.value != "group"
            or _is_dart_member_or_decl(tokens, idx)
            or idx + 1 >= total
            or tokens[idx + 1].kind != "PUNCT"
            or tokens[idx + 1].value != "("
        ):
            idx += 1
            continue

        call_idx = idx + 1
        arg_tokens, term, comma_idx = _read_first_dart_arg(tokens, call_idx)
        suite_title = _static_dart_string_literal(arg_tokens) if term == "," else None
        if suite_title is not None:
            close_call = skip_balanced(tokens, call_idx, "(", ")")
            limit = close_call - 1 if close_call is not None else total
            scan = comma_idx + 1
            paren_depth = 0
            bracket_depth = 0
            while scan < limit:
                stk = tokens[scan]
                if stk.kind == "PUNCT":
                    if stk.value == "(":
                        paren_depth += 1
                    elif stk.value == ")":
                        paren_depth = max(0, paren_depth - 1)
                    elif stk.value == "[":
                        bracket_depth += 1
                    elif stk.value == "]":
                        bracket_depth = max(0, bracket_depth - 1)
                    elif stk.value == "{" and paren_depth == 0 and bracket_depth == 0:
                        prev = tokens[scan - 1] if scan > 0 else None
                        is_callback = prev is not None and (
                            (prev.kind == "PUNCT" and prev.value in {")", "*"})
                            or (prev.kind == "IDENT" and prev.value in {"async", "sync"})
                        )
                        if is_callback:
                            braces[scan] = suite_title
                            break
                        after_map = skip_balanced(tokens, scan, "{", "}")
                        if after_map is None:
                            break
                        scan = after_map
                        continue
                scan += 1
        idx = call_idx + 1

    return braces


def discover_dart_tests(path: Path) -> DiscoveredFileTests:
    """Extract literal and dynamic `test(...)` / `testWidgets(...)` calls with `group(...)` scoping."""
    source = path.read_text(encoding="utf-8")
    tokens = tokenize_c_family(source, _DART_LEXER_CONFIG)
    total = len(tokens)

    # Pass 1: enclosing `group(...)` scope stack for every token position
    group_braces = _find_dart_group_body_braces(tokens)
    brace_stack: list[str | None] = []
    scope_at_token: list[tuple[str, ...]] = [()] * total
    for i, tk in enumerate(tokens):
        scope_at_token[i] = tuple(s for s in brace_stack if s is not None)
        if tk.kind == "PUNCT" and tk.value == "{":
            brace_stack.append(group_braces.get(i))
        elif tk.kind == "PUNCT" and tk.value == "}":
            if brace_stack:
                brace_stack.pop()

    # Pass 2: collect `test(...)` and `testWidgets(...)` calls
    raw_literals: list[tuple[tuple[str, ...], str]] = []
    dynamic_count = 0

    idx = 0
    while idx < total:
        tk = tokens[idx]
        if (
            tk.kind != "IDENT"
            or tk.value not in {"test", "testWidgets"}
            or _is_dart_member_or_decl(tokens, idx)
            or idx + 1 >= total
            or tokens[idx + 1].kind != "PUNCT"
            or tokens[idx + 1].value != "("
        ):
            idx += 1
            continue

        call_idx = idx + 1
        arg_tokens, term, _end = _read_first_dart_arg(tokens, call_idx)
        if term == "," and arg_tokens:
            literal_name = _static_dart_string_literal(arg_tokens)
            if literal_name is not None:
                raw_literals.append((scope_at_token[idx], literal_name))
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
