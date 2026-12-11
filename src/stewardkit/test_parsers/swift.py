"""Static Swift (XCTest and Swift Testing `@Test`) test discovery."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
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

_SWIFT_TEST_FILE_RE = re.compile(r"Tests?\.swift$")

_SWIFT_LEXER_CONFIG = LexerConfig(
    nested_block_comments=True,
    single_quote_strings=False,
    triple_quote_strings=True,
    swift_extended_strings=True,
    swift_interpolated_strings=True,
)

_SWIFT_TYPE_KEYWORDS = frozenset({"class", "struct", "actor", "enum"})
_SWIFT_DECL_STARTER_KEYWORDS = frozenset(
    {
        "struct",
        "actor",
        "enum",
        "extension",
        "func",
        "protocol",
        "import",
        "init",
        "deinit",
        "subscript",
        "var",
        "let",
        "typealias",
    }
)
_SWIFT_CLASS_MEMBER_KEYWORDS = frozenset({"func", "var", "let", "subscript"})
_SWIFT_FUNC_MODIFIERS = frozenset(
    {
        "private",
        "fileprivate",
        "internal",
        "public",
        "open",
        "package",
        "static",
        "class",
        "override",
        "final",
        "mutating",
        "nonmutating",
        "dynamic",
        "nonisolated",
        "distributed",
        "consuming",
        "borrowing",
    }
)


def is_swift_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches Swift test file naming conventions (`*Test.swift`, `*Tests.swift`)."""
    del rel_posix
    return bool(_SWIFT_TEST_FILE_RE.search(path.name))


def _precompute_swift_delims(
    tokens: Sequence[Token],
) -> tuple[int, dict[int, int], dict[int, int], dict[int, int]]:
    """Precompute `last_open_brace`, balanced `(...)`, `[...]`, and `<...>` matches in O(N)."""
    last_open_brace = -1
    paren_match: dict[int, int] = {}
    bracket_match: dict[int, int] = {}
    angle_match: dict[int, int] = {}
    paren_stack: list[int] = []
    bracket_stack: list[int] = []
    # Each entry: (open_idx, paren_depth_at_open, bracket_depth_at_open)
    angle_stack: list[tuple[int, int, int]] = []
    paren_depth = 0
    bracket_depth = 0

    for idx, tk in enumerate(tokens):
        if tk.kind != "PUNCT":
            continue
        val = tk.value
        if val == "{":
            last_open_brace = idx
            angle_stack.clear()
        elif val in {"}", ";"}:
            angle_stack.clear()
        elif val == "(":
            paren_stack.append(idx)
            paren_depth += 1
        elif val == ")":
            if paren_stack:
                paren_match[paren_stack.pop()] = idx + 1
            while angle_stack and angle_stack[-1][1] >= paren_depth:
                angle_stack.pop()
            paren_depth -= 1
        elif val == "[":
            bracket_stack.append(idx)
            bracket_depth += 1
        elif val == "]":
            if bracket_stack:
                bracket_match[bracket_stack.pop()] = idx + 1
            while angle_stack and angle_stack[-1][2] >= bracket_depth:
                angle_stack.pop()
            bracket_depth -= 1
        elif val == "<":
            angle_stack.append((idx, paren_depth, bracket_depth))
        elif val == ">":
            if (
                idx > 0
                and tokens[idx - 1].kind == "PUNCT"
                and tokens[idx - 1].value in {"=", "-"}
            ):
                continue
            if angle_stack:
                open_idx, open_pd, open_bd = angle_stack.pop()
                if paren_depth == open_pd and bracket_depth == open_bd:
                    angle_match[open_idx] = idx + 1

    return last_open_brace, paren_match, bracket_match, angle_match


def _consume_swift_attribute(
    tokens: Sequence[Token],
    at_idx: int,
    *,
    paren_match: Mapping[int, int] | None = None,
) -> tuple[list[str], int]:
    """Parse `@Name` / `@Testing.Test(...)` starting at `at_idx`; return `(parts, next_idx)`."""
    total = len(tokens)
    pos = at_idx + 1
    if pos >= total or tokens[pos].kind != "IDENT":
        return [], at_idx + 1

    parts = [tokens[pos].value]
    pos += 1
    while (
        pos + 1 < total
        and tokens[pos].kind == "PUNCT"
        and tokens[pos].value == "."
        and tokens[pos + 1].kind == "IDENT"
    ):
        parts.append(tokens[pos + 1].value)
        pos += 2

    if pos < total and tokens[pos].kind == "PUNCT" and tokens[pos].value == "(":
        after_args = (
            paren_match.get(pos) if paren_match is not None else skip_balanced(tokens, pos, "(", ")")
        )
        if after_args is not None:
            pos = after_args

    return parts, pos


def _scan_swift_type_header(
    tokens: Sequence[Token],
    start_idx: int,
    *,
    is_class: bool,
    known_xctest_classes: set[str],
    last_open_brace: int | None = None,
    paren_match: Mapping[int, int] | None = None,
    bracket_match: Mapping[int, int] | None = None,
    angle_match: Mapping[int, int] | None = None,
) -> tuple[int | None, bool]:
    """Find the opening `{` of a Swift type and detect whether a `class` inherits `XCTestCase`."""
    if last_open_brace is not None and start_idx > last_open_brace:
        return None, False

    total = len(tokens)
    pos = start_idx
    in_inheritance = False
    inherits_xctest = False

    while pos < total:
        tk = tokens[pos]
        if tk.kind == "PUNCT":
            if tk.value == "{":
                return pos, inherits_xctest
            if tk.value in {";", "}", ")", "]"}:
                return None, False
            if tk.value == ">":
                if not (
                    pos > 0
                    and tokens[pos - 1].kind == "PUNCT"
                    and tokens[pos - 1].value in {"-", "="}
                ):
                    return None, False
                pos += 1
                continue
            if tk.value == "<":
                after = (
                    angle_match.get(pos)
                    if angle_match is not None
                    else skip_angle_brackets(tokens, pos)
                )
                if after is None:
                    return None, False
                pos = after
                continue
            if tk.value == "(":
                after = (
                    paren_match.get(pos)
                    if paren_match is not None
                    else skip_balanced(tokens, pos, "(", ")")
                )
                if after is None:
                    return None, False
                pos = after
                continue
            if tk.value == "[":
                after = (
                    bracket_match.get(pos)
                    if bracket_match is not None
                    else skip_balanced(tokens, pos, "[", "]")
                )
                if after is None:
                    return None, False
                pos = after
                continue
            if tk.value == ":":
                in_inheritance = True
                pos += 1
                continue
        elif tk.kind == "IDENT":
            if tk.value in _SWIFT_DECL_STARTER_KEYWORDS:
                return None, False
            if tk.value == "class" and not (
                pos > 0 and tokens[pos - 1].kind == "PUNCT" and tokens[pos - 1].value == ":"
            ):
                return None, False
            if tk.value == "where":
                in_inheritance = False
            elif is_class and in_inheritance and tk.value in known_xctest_classes:
                inherits_xctest = True
        pos += 1

    return None, False


def _swift_func_returns_void(
    tokens: Sequence[Token],
    after_params: int,
    *,
    paren_match: Mapping[int, int] | None = None,
) -> bool:
    """Return True iff a Swift func header after `)` omits a return type or returns `Void`/`Swift.Void`/`()`."""
    total = len(tokens)
    pos = after_params
    while pos < total:
        tk = tokens[pos]
        if tk.kind == "PUNCT":
            if tk.value in {"{", ";", "}"}:
                return True
            if (
                tk.value == "-"
                and pos + 1 < total
                and tokens[pos + 1].kind == "PUNCT"
                and tokens[pos + 1].value == ">"
            ):
                ret_idx = pos + 2
                if (
                    ret_idx + 1 < total
                    and tokens[ret_idx].kind == "PUNCT"
                    and tokens[ret_idx].value == "("
                    and tokens[ret_idx + 1].kind == "PUNCT"
                    and tokens[ret_idx + 1].value == ")"
                ):
                    after_ret = ret_idx + 2
                elif (
                    ret_idx < total
                    and tokens[ret_idx].kind == "IDENT"
                    and tokens[ret_idx].value == "Void"
                ):
                    after_ret = ret_idx + 1
                elif (
                    ret_idx + 2 < total
                    and tokens[ret_idx].kind == "IDENT"
                    and tokens[ret_idx].value == "Swift"
                    and tokens[ret_idx + 1].kind == "PUNCT"
                    and tokens[ret_idx + 1].value == "."
                    and tokens[ret_idx + 2].kind == "IDENT"
                    and tokens[ret_idx + 2].value == "Void"
                ):
                    after_ret = ret_idx + 3
                else:
                    return False
                if after_ret >= total:
                    return True
                nxt = tokens[after_ret]
                return (nxt.kind == "PUNCT" and nxt.value in {"{", ";"}) or (
                    nxt.kind == "IDENT" and nxt.value == "where"
                )
            if tk.value == "(":
                # Typed throws: `throws(MyError)`
                after_group = (
                    paren_match.get(pos)
                    if paren_match is not None
                    else skip_balanced(tokens, pos, "(", ")")
                )
                if after_group is None:
                    return False
                pos = after_group
                continue
            return False
        if tk.kind == "IDENT":
            if tk.value in {"async", "throws", "rethrows"}:
                pos += 1
                continue
            if tk.value == "where":
                return True
            return False
        return False
    return True


def discover_swift_tests(path: Path) -> DiscoveredFileTests:
    """Extract Swift Testing `@Test` functions and `XCTestCase` `func test*()` methods."""
    source = path.read_text(encoding="utf-8")
    tokens = tokenize_c_family(source, _SWIFT_LEXER_CONFIG)
    total = len(tokens)
    last_open_brace, paren_match, bracket_match, angle_match = _precompute_swift_delims(tokens)

    brace_depth = 0
    # Each entry: (brace_depth, type_name, is_xctest_subclass, trie_node_id)
    type_stack: list[tuple[int, str, bool, int]] = []
    type_open_braces: dict[int, tuple[str, bool, int]] = {}
    known_xctest_classes: set[str] = {"XCTestCase"}
    # O(1)-per-node prefix trie for qualified nested XCTestCase class lookup (root = 0)
    xctest_trie_children: dict[tuple[int, str], int] = {}
    xctest_trie_valid: set[int] = set()

    has_test_attr = False
    attr_brace_depth = -1
    pending_modifiers: set[str] = set()
    found: list[str] = []

    i = 0
    while i < total:
        tk = tokens[i]

        if tk.kind == "PUNCT" and tk.value == "{":
            brace_depth += 1
            entry = type_open_braces.pop(i, None)
            if entry is not None:
                type_stack.append((brace_depth, entry[0], entry[1], entry[2]))
            has_test_attr = False
            pending_modifiers.clear()
            i += 1
            continue

        if tk.kind == "PUNCT" and tk.value == "}":
            if type_stack and type_stack[-1][0] == brace_depth:
                type_stack.pop()
            brace_depth = max(0, brace_depth - 1)
            has_test_attr = False
            pending_modifiers.clear()
            i += 1
            continue

        # Attribute `@Test`, `@Testing.Test(...)`, `@MainActor`, `@available(...)`
        if tk.kind == "PUNCT" and tk.value == "@":
            parts, after_annot = _consume_swift_attribute(tokens, i, paren_match=paren_match)
            if parts == ["Test"] or parts == ["Testing", "Test"]:
                has_test_attr = True
                attr_brace_depth = brace_depth
            i = after_annot
            continue

        # Type declarations: `class`, `struct`, `actor`, `enum` (skipping `class func`, `class override func`, etc.)
        if (
            tk.kind == "IDENT"
            and tk.value in _SWIFT_TYPE_KEYWORDS
            and (i == 0 or not (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value in {".", ":"}))
            and i + 1 < total
            and tokens[i + 1].kind == "IDENT"
            and not (
                tk.value == "class"
                and tokens[i + 1].value in (_SWIFT_CLASS_MEMBER_KEYWORDS | _SWIFT_FUNC_MODIFIERS)
            )
        ):
            tname = tokens[i + 1].value
            is_class = tk.value == "class"
            open_brace, is_xctest = _scan_swift_type_header(
                tokens,
                i + 2,
                is_class=is_class,
                known_xctest_classes=known_xctest_classes,
                last_open_brace=last_open_brace,
                paren_match=paren_match,
                bracket_match=bracket_match,
                angle_match=angle_match,
            )
            if open_brace is not None:
                parent_id = type_stack[-1][3] if type_stack else 0
                node_id = xctest_trie_children.get((parent_id, tname))
                if node_id is None:
                    node_id = len(xctest_trie_children) + 1
                    xctest_trie_children[(parent_id, tname)] = node_id
                if is_xctest:
                    known_xctest_classes.add(tname)
                    xctest_trie_valid.add(node_id)
                type_open_braces[open_brace] = (tname, is_xctest, node_id)
            has_test_attr = False
            pending_modifiers.clear()
            i += 2
            continue

        # Extension scope: `extension Foo[.Bar] [: Proto] [where ...] { ... }`
        if (
            tk.kind == "IDENT"
            and tk.value == "extension"
            and (i == 0 or not (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value in {".", ":"}))
            and i + 1 < total
            and tokens[i + 1].kind == "IDENT"
        ):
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
            tname = ".".join(parts)
            open_brace, explicit_xctest = _scan_swift_type_header(
                tokens,
                pos,
                is_class=False,
                known_xctest_classes=known_xctest_classes,
                last_open_brace=last_open_brace,
                paren_match=paren_match,
                bracket_match=bracket_match,
                angle_match=angle_match,
            )
            if open_brace is not None:
                cur_node: int | None = 0
                for seg in parts:
                    cur_node = xctest_trie_children.get((cur_node, seg))
                    if cur_node is None:
                        break
                if cur_node is None and type_stack:
                    cur_node = type_stack[-1][3]
                    for seg in parts:
                        cur_node = xctest_trie_children.get((cur_node, seg))
                        if cur_node is None:
                            break
                ext_is_xctest = tname != "XCTestCase" and (
                    (cur_node is not None and cur_node in xctest_trie_valid)
                    or (len(parts) == 1 and tname in known_xctest_classes)
                    or explicit_xctest
                )
                if cur_node is None:
                    alloc_node = 0
                    for seg in parts:
                        nxt_node = xctest_trie_children.get((alloc_node, seg))
                        if nxt_node is None:
                            nxt_node = len(xctest_trie_children) + 1
                            xctest_trie_children[(alloc_node, seg)] = nxt_node
                        alloc_node = nxt_node
                    ext_node_id = alloc_node
                else:
                    ext_node_id = cur_node
                if ext_is_xctest:
                    xctest_trie_valid.add(ext_node_id)
                type_open_braces[open_brace] = (tname, ext_is_xctest, ext_node_id)
            has_test_attr = False
            pending_modifiers.clear()
            i = pos
            continue

        # Function declaration: `func <name>[<...>](...)`
        if tk.kind == "IDENT" and tk.value == "func":
            if i + 1 < total and tokens[i + 1].kind == "IDENT":
                func_name = tokens[i + 1].value
                scan = i + 2
                if scan < total and tokens[scan].kind == "PUNCT" and tokens[scan].value == "<":
                    after_gen = angle_match.get(scan)
                    if after_gen is not None:
                        scan = after_gen
                if scan < total and tokens[scan].kind == "PUNCT" and tokens[scan].value == "(":
                    after_params = paren_match.get(scan)
                    params_empty = after_params == scan + 2
                    is_swift_testing = has_test_attr and attr_brace_depth == brace_depth
                    in_xctest_body = bool(
                        type_stack
                        and type_stack[-1][2]
                        and type_stack[-1][0] == brace_depth
                    )
                    is_private = bool(pending_modifiers & {"private", "fileprivate"})
                    is_static = bool(pending_modifiers & {"static", "class"})
                    returns_void = (
                        after_params is not None
                        and _swift_func_returns_void(tokens, after_params, paren_match=paren_match)
                    )
                    is_xctest = (
                        in_xctest_body
                        and func_name.startswith("test")
                        and params_empty
                        and returns_void
                        and not is_private
                        and not is_static
                    )
                    if is_swift_testing or is_xctest:
                        prefix = [name for _depth, name, _xc, _node in type_stack]
                        qual = ".".join((*prefix, func_name)) if prefix else func_name
                        found.append(qual)
                    has_test_attr = False
                    pending_modifiers.clear()
                    i = after_params if after_params is not None else scan + 1
                    continue
            has_test_attr = False
            pending_modifiers.clear()
            i += 1
            continue

        if tk.kind == "IDENT" and tk.value in _SWIFT_FUNC_MODIFIERS:
            pending_modifiers.add(tk.value)
            i += 1
            continue

        # Any other token resets pending modifiers & test attribute
        has_test_attr = False
        pending_modifiers.clear()
        i += 1

    return DiscoveredFileTests(literal_tests=found)
