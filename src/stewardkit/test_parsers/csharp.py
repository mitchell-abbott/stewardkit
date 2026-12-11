"""Static C# (xUnit, NUnit, MSTest) test discovery."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
import re

from stewardkit.test_parsers._c_family import (
    DiscoveredFileTests,
    LexerConfig,
    Token,
    skip_angle_brackets,
    skip_balanced,
    tokenize_c_family,
)

_CSHARP_TEST_FILE_RE = re.compile(r"Tests?\.cs$")

_CSHARP_LEXER_CONFIG = LexerConfig(
    single_quote_strings=True,
    csharp_verbatim_strings=True,
    csharp_raw_strings=True,
    csharp_interpolated_strings=True,
    c_preprocessor_diagnostics=True,
)

_CSHARP_TEST_ATTRS = frozenset(
    {
        "Fact",
        "Theory",
        "Test",
        "TestCase",
        "TestCaseSource",
        "TestMethod",
        "DataTestMethod",
    }
)
_CSHARP_TYPE_KEYWORDS = frozenset({"class", "record", "struct"})
_CSHARP_TYPE_MODIFIERS = frozenset(
    {
        "public",
        "private",
        "protected",
        "internal",
        "file",
        "static",
        "abstract",
        "sealed",
        "partial",
        "readonly",
        "ref",
        "unsafe",
        "new",
    }
)
_CSHARP_NON_TYPE_NAMES = frozenset({"where", "in", "is", "as", "switch"})
_CSHARP_METHOD_MODIFIERS = frozenset(
    {
        "public",
        "private",
        "protected",
        "internal",
        "static",
        "virtual",
        "override",
        "abstract",
        "sealed",
        "extern",
        "unsafe",
        "async",
        "new",
        "partial",
        "readonly",
    }
)


def is_csharp_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches C# test file naming conventions (`*Test.cs`, `*Tests.cs`)."""
    del rel_posix
    return bool(_CSHARP_TEST_FILE_RE.search(path.name))


def _is_csharp_test_attr_name(name: str) -> bool:
    if name in _CSHARP_TEST_ATTRS:
        return True
    if name.endswith("Attribute") and name[: -len("Attribute")] in _CSHARP_TEST_ATTRS:
        return True
    return False


def _attribute_list_has_test_attr(
    tokens: Sequence[Token],
    lbracket_idx: int,
    close_after: int,
) -> bool:
    """Return True if a `[...]` C# attribute list contains an xUnit/NUnit/MSTest test attribute."""
    pos = lbracket_idx + 1
    end = close_after - 1  # index of `]`
    if pos >= end:
        return False

    # Optional target specifier (`[method: Fact]`, `[assembly: ...]`)
    if (
        pos + 1 < end
        and tokens[pos].kind == "IDENT"
        and tokens[pos + 1].kind == "PUNCT"
        and tokens[pos + 1].value == ":"
    ):
        target = tokens[pos].value
        if target != "method":
            return False
        pos += 2

    while pos < end:
        # Skip optional `global::`
        if (
            pos + 2 < end
            and tokens[pos].kind == "IDENT"
            and tokens[pos].value == "global"
            and tokens[pos + 1].kind == "PUNCT"
            and tokens[pos + 1].value == ":"
            and tokens[pos + 2].kind == "PUNCT"
            and tokens[pos + 2].value == ":"
        ):
            pos += 3

        if pos >= end or tokens[pos].kind != "IDENT":
            return False

        last_seg = tokens[pos].value
        pos += 1
        while (
            pos + 1 < end
            and tokens[pos].kind == "PUNCT"
            and tokens[pos].value == "."
            and tokens[pos + 1].kind == "IDENT"
        ):
            last_seg = tokens[pos + 1].value
            pos += 2

        # Optional generic attribute args `<...>`
        if pos < end and tokens[pos].kind == "PUNCT" and tokens[pos].value == "<":
            after_gen = skip_angle_brackets(tokens, pos)
            if after_gen is None or after_gen > end:
                return False
            pos = after_gen

        # Optional constructor/named args `(...)`
        if pos < end and tokens[pos].kind == "PUNCT" and tokens[pos].value == "(":
            after_args = skip_balanced(tokens, pos, "(", ")")
            if after_args is None or after_args > end:
                return False
            pos = after_args

        if _is_csharp_test_attr_name(last_seg):
            return True

        if pos < end and tokens[pos].kind == "PUNCT" and tokens[pos].value == ",":
            pos += 1
            continue
        break

    return False


def _is_csharp_type_decl_context(tokens: Sequence[Token], idx: int) -> bool:
    """Return True if a `class`/`record`/`struct` keyword at `idx` can start a type declaration."""
    if idx == 0:
        return True
    prev = tokens[idx - 1]
    if prev.kind == "PUNCT":
        return prev.value in {"{", "}", ";", "]"}
    if prev.kind == "IDENT":
        return prev.value in _CSHARP_TYPE_MODIFIERS
    return False


def _find_csharp_type_body_brace(tokens: Sequence[Token], start_idx: int) -> int | None:
    """Locate the opening `{` of a C# `class`/`record`/`struct`, or `None` if body-less (`;`)."""
    total = len(tokens)
    pos = start_idx
    while pos < total:
        tk = tokens[pos]
        if tk.kind == "PUNCT":
            if tk.value == "{":
                return pos
            if tk.value in {";", "}", "=", ")", "]"}:
                return None
            if tk.value == "(":
                after = skip_balanced(tokens, pos, "(", ")")
                if after is None:
                    return None
                pos = after
                continue
            if tk.value == "<":
                after = skip_angle_brackets(tokens, pos)
                if after is None:
                    return None
                pos = after
                continue
        pos += 1
    return None


def _scan_csharp_method_after_test_attr(
    tokens: Sequence[Token],
    start_idx: int,
) -> tuple[str | None, int]:
    """Consume stacked `[...]` attributes, modifiers, return type, and `<MethodName>[<T>](`."""
    total = len(tokens)
    pos = start_idx

    # 1. Consume any stacked `[...]` attribute lists and method modifiers
    while pos < total:
        tk = tokens[pos]
        if tk.kind == "PUNCT" and tk.value == "[":
            after_attr = skip_balanced(tokens, pos, "[", "]")
            if after_attr is None:
                return None, pos + 1
            pos = after_attr
            continue
        if tk.kind == "IDENT" and tk.value in _CSHARP_METHOD_MODIFIERS:
            pos += 1
            continue
        break

    # 2. Scan return type + method name up to parameter list `(`
    last_ident: str | None = None
    saw_return_type = False
    after_dot_or_colon = False
    while pos < total:
        tk = tokens[pos]
        if tk.kind == "PUNCT":
            if tk.value == "(":
                # Handle C# tuple return types `(int a, string b)[?][[]...] MethodName(...)`
                if not saw_return_type and last_ident is None:
                    after_tuple = skip_balanced(tokens, pos, "(", ")")
                    if after_tuple is not None:
                        scan = after_tuple
                        while scan < total and tokens[scan].kind == "PUNCT":
                            if tokens[scan].value == "?":
                                scan += 1
                                continue
                            if tokens[scan].value == "[":
                                after_arr = skip_balanced(tokens, scan, "[", "]")
                                if after_arr is None:
                                    return None, pos + 1
                                scan = after_arr
                                continue
                            break
                        if scan < total and tokens[scan].kind == "IDENT":
                            saw_return_type = True
                            after_dot_or_colon = False
                            pos = scan
                            continue
                    return None, pos
                if last_ident is not None and saw_return_type and not after_dot_or_colon:
                    after_params = skip_balanced(tokens, pos, "(", ")")
                    return last_ident, (after_params if after_params is not None else pos + 1)
                return None, pos
            if tk.value in {"{", "}", ";", "="}:
                return None, pos
            if tk.value == "<":
                after_gen = skip_angle_brackets(tokens, pos)
                if after_gen is None:
                    return None, pos + 1
                # If `<T>` is immediately followed by `(`, `last_ident` is the generic method name
                if (
                    after_gen < total
                    and tokens[after_gen].kind == "PUNCT"
                    and tokens[after_gen].value == "("
                    and last_ident is not None
                    and saw_return_type
                ):
                    after_params = skip_balanced(tokens, after_gen, "(", ")")
                    return last_ident, (after_params if after_params is not None else after_gen + 1)
                after_dot_or_colon = False
                pos = after_gen
                continue
            if tk.value == "[":
                after_arr = skip_balanced(tokens, pos, "[", "]")
                if after_arr is None:
                    return None, pos + 1
                after_dot_or_colon = False
                pos = after_arr
                continue
            if tk.value in {".", ":"}:
                if last_ident is None:
                    return None, pos
                after_dot_or_colon = True
                pos += 1
                continue
            if tk.value == "?":
                if last_ident is None:
                    return None, pos
                after_dot_or_colon = False
                pos += 1
                continue
            return None, pos

        if tk.kind == "IDENT":
            if tk.value in _CSHARP_TYPE_KEYWORDS or tk.value in {"interface", "enum", "namespace"}:
                return None, pos
            if last_ident is not None and not after_dot_or_colon:
                saw_return_type = True
            last_ident = tk.value
            after_dot_or_colon = False
            pos += 1
            continue

        return None, pos

    return None, pos


def discover_csharp_tests(path: Path) -> DiscoveredFileTests:
    """Extract xUnit, NUnit, and MSTest attributed test methods from a C# test file."""
    source = path.read_text(encoding="utf-8")
    tokens = tokenize_c_family(source, _CSHARP_LEXER_CONFIG)
    total = len(tokens)

    brace_depth = 0
    type_stack: list[tuple[int, str]] = []
    type_open_braces: dict[int, str] = {}
    after_attr_list = False
    found: list[str] = []

    i = 0
    while i < total:
        tk = tokens[i]

        if tk.kind == "PUNCT" and tk.value == "{":
            brace_depth += 1
            tname = type_open_braces.pop(i, None)
            if tname is not None:
                type_stack.append((brace_depth, tname))
            after_attr_list = False
            i += 1
            continue

        if tk.kind == "PUNCT" and tk.value == "}":
            if type_stack and type_stack[-1][0] == brace_depth:
                type_stack.pop()
            brace_depth = max(0, brace_depth - 1)
            after_attr_list = False
            i += 1
            continue

        # Track `class` / `record [class|struct]` / `struct` declarations (ignoring `where T : class`
        # and contextual `record` identifiers in loops/methods such as `foreach (var record in items)`)
        if (
            tk.kind == "IDENT"
            and tk.value in _CSHARP_TYPE_KEYWORDS
            and (not type_stack or type_stack[-1][0] == brace_depth)
            and _is_csharp_type_decl_context(tokens, i)
        ):
            name_idx = i + 1
            if (
                tk.value == "record"
                and name_idx < total
                and tokens[name_idx].kind == "IDENT"
                and tokens[name_idx].value in {"class", "struct"}
            ):
                name_idx += 1
            if (
                name_idx < total
                and tokens[name_idx].kind == "IDENT"
                and tokens[name_idx].value not in _CSHARP_NON_TYPE_NAMES
            ):
                tname = tokens[name_idx].value
                open_brace = _find_csharp_type_body_brace(tokens, name_idx + 1)
                if open_brace is not None:
                    type_open_braces[open_brace] = tname
                after_attr_list = False
                i = name_idx + 1
                continue

        # Attribute list `[...]` (only at member/top-level depth, never array indexing `arr[i]`)
        if tk.kind == "PUNCT" and tk.value == "[":
            after_attr = skip_balanced(tokens, i, "[", "]")
            if after_attr is not None:
                at_member_depth = not type_stack or type_stack[-1][0] == brace_depth
                prev_is_indexing = (
                    not after_attr_list
                    and i > 0
                    and (
                        tokens[i - 1].kind == "IDENT"
                        or (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value in {")", "]"})
                    )
                )
                if at_member_depth and not prev_is_indexing:
                    if _attribute_list_has_test_attr(tokens, i, after_attr):
                        method_name, next_pos = _scan_csharp_method_after_test_attr(
                            tokens, after_attr
                        )
                        if method_name is not None:
                            prefix = [name for _depth, name in type_stack]
                            qual = ".".join((*prefix, method_name)) if prefix else method_name
                            found.append(qual)
                            after_attr_list = False
                            i = next_pos
                            continue
                    after_attr_list = True
                    i = after_attr
                    continue
                after_attr_list = False
                i = after_attr
                continue

        after_attr_list = False
        i += 1

    return DiscoveredFileTests(literal_tests=found)
