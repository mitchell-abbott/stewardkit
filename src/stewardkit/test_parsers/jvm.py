"""Static Java (JUnit 4/5 & TestNG) and Kotlin (`kotlin.test` / JUnit) test discovery."""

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

_JAVA_TEST_FILE_RE = re.compile(r"(?:Tests?|TestCase|IT)\.java$")
_KOTLIN_TEST_FILE_RE = re.compile(r"(?:Tests?|Spec)\.kt$")

_JAVA_LEXER_CONFIG = LexerConfig(
    single_quote_strings=True,
    triple_quote_strings=True,
    allow_dollar_ident=True,
)
_KOTLIN_LEXER_CONFIG = LexerConfig(
    nested_block_comments=True,
    single_quote_strings=True,
    triple_quote_strings=True,
    triple_quote_raw=True,
    backtick_identifiers=True,
    kotlin_interpolated_strings=True,
)

_JVM_TEST_ANNOTATIONS = frozenset(
    {"Test", "ParameterizedTest", "RepeatedTest", "TestFactory", "TestTemplate"}
)
_JAVA_TYPE_KEYWORDS = frozenset({"class", "interface", "record"})
_JAVA_METHOD_MODIFIERS = frozenset(
    {
        "public",
        "protected",
        "private",
        "static",
        "final",
        "synchronized",
        "abstract",
        "default",
        "strictfp",
        "native",
    }
)
_KOTLIN_TYPE_KEYWORDS = frozenset({"class", "object", "interface"})
_KOTLIN_FUN_MODIFIERS = frozenset(
    {
        "public",
        "private",
        "protected",
        "internal",
        "override",
        "open",
        "final",
        "abstract",
        "suspend",
        "inline",
        "infix",
        "operator",
        "tailrec",
        "external",
        "actual",
        "expect",
    }
)


def is_java_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches Java test file naming conventions."""
    del rel_posix
    return bool(_JAVA_TEST_FILE_RE.search(path.name))


def is_kotlin_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches Kotlin test file naming conventions."""
    del rel_posix
    return bool(_KOTLIN_TEST_FILE_RE.search(path.name))


def _consume_jvm_annotation(
    tokens: Sequence[Token],
    at_idx: int,
    *,
    allow_use_site_target: bool = False,
) -> tuple[str | None, int]:
    """Parse `@QualName(...)` starting at `at_idx`; return `(simple_name, next_idx)`."""
    total = len(tokens)
    pos = at_idx + 1
    if pos >= total or tokens[pos].kind != "IDENT":
        return None, at_idx + 1

    # Optional Kotlin use-site target (`@file:Suppress`, `@get:Test`)
    if (
        allow_use_site_target
        and pos + 2 < total
        and tokens[pos + 1].kind == "PUNCT"
        and tokens[pos + 1].value == ":"
        and tokens[pos + 2].kind == "IDENT"
    ):
        pos += 2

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
        after_args = skip_balanced(tokens, pos, "(", ")")
        if after_args is not None:
            pos = after_args

    return parts[-1], pos


def _find_type_body_brace(tokens: Sequence[Token], start_idx: int) -> int | None:
    """Locate the opening `{` of a Java/Kotlin type declaration, or `None` if body-less."""
    total = len(tokens)
    pos = start_idx
    while pos < total:
        tk = tokens[pos]
        if tk.kind == "PUNCT":
            if tk.value == "{":
                return pos
            if tk.value in {";", "}", "="}:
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
            if tk.value == "@":
                # Could be an annotation on the next declaration (body-less Kotlin data class)
                # or an annotation on a primary constructor / supertype. If we see `@` directly
                # after `)` without `:` or `constructor`, it's a subsequent declaration.
                if pos > start_idx and tokens[pos - 1].kind == "PUNCT" and tokens[pos - 1].value == ")":
                    return None
                _name, next_pos = _consume_jvm_annotation(tokens, pos, allow_use_site_target=True)
                pos = next_pos
                continue
        elif tk.kind == "IDENT" and tk.value in {
            "class",
            "interface",
            "object",
            "record",
            "enum",
            "fun",
            "val",
            "var",
            "package",
            "import",
        }:
            return None
        pos += 1
    return None


def _scan_java_method_after_test_annotation(
    tokens: Sequence[Token],
    start_idx: int,
) -> tuple[str | None, int]:
    """Scan stacked annotations, modifiers, optional generics, return type, and `<name>(`."""
    total = len(tokens)
    pos = start_idx

    # 1. Consume any stacked annotations and method modifiers
    while pos < total:
        tk = tokens[pos]
        if tk.kind == "PUNCT" and tk.value == "@":
            _simple, pos = _consume_jvm_annotation(tokens, pos)
            continue
        if tk.kind == "IDENT" and tk.value in _JAVA_METHOD_MODIFIERS:
            pos += 1
            continue
        break

    # 2. Optional leading method type parameters `<T extends ...>`
    if pos < total and tokens[pos].kind == "PUNCT" and tokens[pos].value == "<":
        after_gen = skip_angle_brackets(tokens, pos)
        if after_gen is not None:
            pos = after_gen

    # 3. Return type + method name before `(`
    last_ident: str | None = None
    ident_count = 0
    while pos < total:
        tk = tokens[pos]
        if tk.kind == "PUNCT":
            if tk.value == "(":
                # Java methods have a return type before the method name (>= 2 idents)
                if last_ident is not None and ident_count >= 2:
                    after_params = skip_balanced(tokens, pos, "(", ")")
                    return last_ident, (after_params if after_params is not None else pos + 1)
                return None, pos
            if tk.value in {"{", "}", ";", "="}:
                return None, pos
            if tk.value == "<":
                after_gen = skip_angle_brackets(tokens, pos)
                if after_gen is None:
                    return None, pos + 1
                pos = after_gen
                continue
            if tk.value == "[":
                after_arr = skip_balanced(tokens, pos, "[", "]")
                if after_arr is None:
                    return None, pos + 1
                pos = after_arr
                continue
            if tk.value == "@":
                _simple, pos = _consume_jvm_annotation(tokens, pos)
                continue
            if tk.value == ".":
                pos += 1
                continue
            return None, pos
        if tk.kind == "IDENT":
            if tk.value in _JAVA_TYPE_KEYWORDS or tk.value == "enum":
                return None, pos
            last_ident = tk.value
            ident_count += 1
            pos += 1
            continue
        return None, pos

    return None, pos


def discover_java_tests(path: Path) -> DiscoveredFileTests:
    """Extract JUnit 4/5 and TestNG annotated test methods from a Java test file."""
    source = path.read_text(encoding="utf-8")
    tokens = tokenize_c_family(source, _JAVA_LEXER_CONFIG)
    total = len(tokens)

    brace_depth = 0
    type_stack: list[tuple[int, str]] = []
    type_open_braces: dict[int, str] = {}
    found: list[str] = []

    i = 0
    while i < total:
        tk = tokens[i]

        if tk.kind == "PUNCT" and tk.value == "{":
            brace_depth += 1
            tname = type_open_braces.pop(i, None)
            if tname is not None:
                type_stack.append((brace_depth, tname))
            i += 1
            continue

        if tk.kind == "PUNCT" and tk.value == "}":
            if type_stack and type_stack[-1][0] == brace_depth:
                type_stack.pop()
            brace_depth = max(0, brace_depth - 1)
            i += 1
            continue

        # Track class / interface / record declarations (ignoring `Foo.class` and `@interface`)
        if (
            tk.kind == "IDENT"
            and tk.value in _JAVA_TYPE_KEYWORDS
            and (i == 0 or not (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value in {".", "@"}))
            and i + 1 < total
            and tokens[i + 1].kind == "IDENT"
        ):
            tname = tokens[i + 1].value
            open_brace = _find_type_body_brace(tokens, i + 2)
            if open_brace is not None:
                type_open_braces[open_brace] = tname
            i += 2
            continue

        # Annotation `@...`
        if tk.kind == "PUNCT" and tk.value == "@":
            simple_name, after_annot = _consume_jvm_annotation(tokens, i)
            if simple_name in _JVM_TEST_ANNOTATIONS:
                method_name, next_pos = _scan_java_method_after_test_annotation(tokens, after_annot)
                if method_name is not None:
                    prefix = [name for _depth, name in type_stack]
                    qual = ".".join((*prefix, method_name)) if prefix else method_name
                    found.append(qual)
                    i = next_pos
                    continue
                # Not a method (e.g. class-level annotation); resume at `after_annot`
            i = after_annot
            continue

        i += 1

    return DiscoveredFileTests(literal_tests=found)


def discover_kotlin_tests(path: Path) -> DiscoveredFileTests:
    """Extract `@Test` / JUnit annotated Kotlin functions (including backtick names and top-level)."""
    source = path.read_text(encoding="utf-8")
    tokens = tokenize_c_family(source, _KOTLIN_LEXER_CONFIG)
    total = len(tokens)

    brace_depth = 0
    type_stack: list[tuple[int, str]] = []
    type_open_braces: dict[int, str] = {}
    has_test_attr = False
    attr_brace_depth = -1
    found: list[str] = []

    i = 0
    while i < total:
        tk = tokens[i]

        if tk.kind == "PUNCT" and tk.value == "{":
            brace_depth += 1
            tname = type_open_braces.pop(i, None)
            if tname is not None:
                type_stack.append((brace_depth, tname))
            has_test_attr = False
            i += 1
            continue

        if tk.kind == "PUNCT" and tk.value == "}":
            if type_stack and type_stack[-1][0] == brace_depth:
                type_stack.pop()
            brace_depth = max(0, brace_depth - 1)
            has_test_attr = False
            i += 1
            continue

        # Track class / object / interface declarations (skipping `Foo::class`, anonymous `object : ...`)
        if (
            tk.kind == "IDENT"
            and tk.value in _KOTLIN_TYPE_KEYWORDS
            and (i == 0 or not (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value in {":", "."}))
            and i + 1 < total
            and tokens[i + 1].kind in {"IDENT", "BACKTICK_IDENT"}
        ):
            has_test_attr = False
            tname = tokens[i + 1].value
            open_brace = _find_type_body_brace(tokens, i + 2)
            if open_brace is not None:
                type_open_braces[open_brace] = tname
            i += 2
            continue

        # Annotation `@...`
        if tk.kind == "PUNCT" and tk.value == "@":
            simple_name, after_annot = _consume_jvm_annotation(
                tokens, i, allow_use_site_target=True
            )
            if simple_name in _JVM_TEST_ANNOTATIONS:
                has_test_attr = True
                attr_brace_depth = brace_depth
            i = after_annot
            continue

        # Function declaration: `fun [<T>] (ident | `backtick ident`)(`
        if tk.kind == "IDENT" and tk.value == "fun":
            scan = i + 1
            if scan < total and tokens[scan].kind == "PUNCT" and tokens[scan].value == "<":
                after_gen = skip_angle_brackets(tokens, scan)
                if after_gen is not None:
                    scan = after_gen
            if scan < total and tokens[scan].kind in {"IDENT", "BACKTICK_IDENT"}:
                fn_name = tokens[scan].value
                if (
                    scan + 1 < total
                    and tokens[scan + 1].kind == "PUNCT"
                    and tokens[scan + 1].value == "("
                ):
                    if has_test_attr and attr_brace_depth == brace_depth:
                        prefix = [name for _depth, name in type_stack]
                        qual = ".".join((*prefix, fn_name)) if prefix else fn_name
                        found.append(qual)
                    has_test_attr = False
                    i = scan + 2
                    continue
            has_test_attr = False
            i += 1
            continue

        if has_test_attr and attr_brace_depth == brace_depth:
            if tk.kind == "IDENT" and tk.value in _KOTLIN_FUN_MODIFIERS:
                i += 1
                continue
            has_test_attr = False

        i += 1

    return DiscoveredFileTests(literal_tests=found)
