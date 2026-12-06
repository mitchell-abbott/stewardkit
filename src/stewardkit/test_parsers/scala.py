"""Static Scala (MUnit, ScalaTest FunSuite/FunSpec/FlatSpec/WordSpec, ZIO Test, JUnit) test discovery."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from pathlib import Path
import re

from stewardkit.test_parsers._c_family import (
    DiscoveredFileTests,
    LexerConfig,
    Token,
    skip_balanced,
    tokenize_c_family,
)

_SCALA_TEST_FILE_RE = re.compile(r"(?:Spec|Tests?|Suite)\.scala$")

_SCALA_LEXER_CONFIG = LexerConfig(
    nested_block_comments=True,
    single_quote_strings=False,
    rust_char_and_lifetimes=True,
    backtick_identifiers=True,
    triple_quote_strings=True,
    triple_quote_raw=True,
    scala_strings=True,
)

_SCALA_TYPE_KEYWORDS = frozenset({"class", "object", "trait"})
_SCALA_DECL_PREV_IDENTS = frozenset(
    {"def", "val", "var", "class", "object", "trait", "case", "type", "import", "package"}
)
_SCALA_JUNIT_ANNOTATIONS = frozenset(
    {"Test", "ParameterizedTest", "RepeatedTest", "TestFactory", "TestTemplate"}
)
_SCALA_DEF_MODIFIERS = frozenset(
    {"override", "final", "private", "protected", "implicit", "inline", "lazy", "sealed", "abstract"}
)
_SCALA_MUNIT_NAME_MODIFIERS = frozenset({"only", "ignore", "flaky", "fail", "tag"})
_SCALA_FLATSPEC_VERBS = frozenset({"should", "must", "can"})


def is_scala_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches Scala test file naming conventions."""
    del rel_posix
    return bool(_SCALA_TEST_FILE_RE.search(path.name))


def _is_scala_member_or_decl(tokens: Sequence[Token], idx: int) -> bool:
    if idx == 0:
        return False
    prev = tokens[idx - 1]
    if prev.kind == "PUNCT" and prev.value == ".":
        return True
    if prev.kind == "IDENT" and prev.value in _SCALA_DECL_PREV_IDENTS:
        return True
    return False


def _read_first_scala_arg(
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


def _extract_scala_test_name_arg(arg_tokens: Sequence[Token]) -> str | None:
    """Return static test name from `("name")` or MUnit `("name".only)` / `("name".ignore)`."""
    if not arg_tokens:
        return None
    if len(arg_tokens) == 1 and arg_tokens[0].kind in {"STRING", "RAW_STRING"}:
        return arg_tokens[0].value
    if (
        len(arg_tokens) >= 3
        and arg_tokens[0].kind in {"STRING", "RAW_STRING"}
        and arg_tokens[1].kind == "PUNCT"
        and arg_tokens[1].value == "."
        and arg_tokens[2].kind == "IDENT"
        and arg_tokens[2].value in _SCALA_MUNIT_NAME_MODIFIERS
    ):
        return arg_tokens[0].value
    return None


def _compute_suite_scopes(tokens: Sequence[Token]) -> list[tuple[str, ...]]:
    """Compute enclosing `describe("suite") { ... }` / `suite("suite")(...)` scope per token."""
    total = len(tokens)
    enters: dict[int, list[str]] = {}
    exits: dict[int, int] = {}

    idx = 0
    while idx < total:
        tk = tokens[idx]
        if (
            tk.kind == "IDENT"
            and tk.value in {"describe", "suite"}
            and not _is_scala_member_or_decl(tokens, idx)
            and idx + 1 < total
            and tokens[idx + 1].kind == "PUNCT"
            and tokens[idx + 1].value == "("
        ):
            call_idx = idx + 1
            arg_tokens, _term, _end = _read_first_scala_arg(tokens, call_idx)
            suite_title = _extract_scala_test_name_arg(arg_tokens)
            after_call = skip_balanced(tokens, call_idx, "(", ")")
            if suite_title is not None and after_call is not None and after_call < total:
                body_tk = tokens[after_call]
                if body_tk.kind == "PUNCT" and body_tk.value in {"{", "("}:
                    close_ch = "}" if body_tk.value == "{" else ")"
                    after_body = skip_balanced(tokens, after_call, body_tk.value, close_ch)
                    if after_body is not None:
                        enters.setdefault(after_call, []).append(suite_title)
                        exits[after_body - 1] = exits.get(after_body - 1, 0) + 1
            idx = call_idx + 1
            continue
        idx += 1

    scope_at: list[tuple[str, ...]] = [()] * total
    active: list[str] = []
    for pos in range(total):
        if pos in enters:
            active.extend(enters[pos])
        scope_at[pos] = tuple(active)
        pop_count = exits.get(pos, 0)
        for _ in range(pop_count):
            if active:
                active.pop()
    return scope_at


def _consume_scala_annotation(tokens: Sequence[Token], at_idx: int) -> tuple[str | None, int]:
    """Parse `@QualName(...)` starting at `at_idx`; return `(simple_name, next_idx)`."""
    total = len(tokens)
    pos = at_idx + 1
    if pos >= total or tokens[pos].kind != "IDENT":
        return None, at_idx + 1

    last_seg = tokens[pos].value
    pos += 1
    while (
        pos + 1 < total
        and tokens[pos].kind == "PUNCT"
        and tokens[pos].value == "."
        and tokens[pos + 1].kind == "IDENT"
    ):
        last_seg = tokens[pos + 1].value
        pos += 2

    if pos < total and tokens[pos].kind == "PUNCT" and tokens[pos].value == "(":
        after_args = skip_balanced(tokens, pos, "(", ")")
        if after_args is not None:
            pos = after_args
    return last_seg, pos


def _find_scala_type_body_brace(tokens: Sequence[Token], start_idx: int) -> int | None:
    """Locate opening `{` of a Scala `class`/`object`/`trait`, or `None` if body-less."""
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
            if tk.value == "[":
                after = skip_balanced(tokens, pos, "[", "]")
                if after is None:
                    return None
                pos = after
                continue
            if tk.value == "@":
                if pos > start_idx and tokens[pos - 1].kind == "PUNCT" and tokens[pos - 1].value == ")":
                    return None
                _name, pos = _consume_scala_annotation(tokens, pos)
                continue
        elif tk.kind == "IDENT" and tk.value in {
            "class",
            "object",
            "trait",
            "def",
            "val",
            "var",
            "package",
            "import",
        }:
            return None
        pos += 1
    return None


def discover_scala_tests(path: Path) -> DiscoveredFileTests:
    """Extract MUnit, ScalaTest (FunSuite/FunSpec/FlatSpec/WordSpec), ZIO Test, and JUnit Scala tests."""
    source = path.read_text(encoding="utf-8")
    tokens = tokenize_c_family(source, _SCALA_LEXER_CONFIG)
    total = len(tokens)

    suite_scope_at = _compute_suite_scopes(tokens)

    brace_depth = 0
    type_stack: list[tuple[int, str]] = []
    type_open_braces: dict[int, str] = {}
    has_junit_test = False
    junit_depth = -1

    raw_literals: list[tuple[tuple[str, ...], str]] = []
    dynamic_count = 0

    i = 0
    while i < total:
        tk = tokens[i]

        if tk.kind == "PUNCT" and tk.value == "{":
            brace_depth += 1
            tname = type_open_braces.pop(i, None)
            if tname is not None:
                type_stack.append((brace_depth, tname))
            has_junit_test = False
            i += 1
            continue

        if tk.kind == "PUNCT" and tk.value == "}":
            if type_stack and type_stack[-1][0] == brace_depth:
                type_stack.pop()
            brace_depth = max(0, brace_depth - 1)
            has_junit_test = False
            i += 1
            continue

        # JUnit annotation `@Test` / `@org.junit...Test`
        if tk.kind == "PUNCT" and tk.value == "@":
            simple_name, after_annot = _consume_scala_annotation(tokens, i)
            if simple_name in _SCALA_JUNIT_ANNOTATIONS:
                has_junit_test = True
                junit_depth = brace_depth
            i = after_annot
            continue

        # Type declaration `class` / `object` / `trait`
        if (
            tk.kind == "IDENT"
            and tk.value in _SCALA_TYPE_KEYWORDS
            and (i == 0 or not (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value == "."))
            and i + 1 < total
            and tokens[i + 1].kind in {"IDENT", "BACKTICK_IDENT"}
        ):
            has_junit_test = False
            tname = tokens[i + 1].value
            open_brace = _find_scala_type_body_brace(tokens, i + 2)
            if open_brace is not None:
                type_open_braces[open_brace] = tname
            i += 2
            continue

        # JUnit-annotated `def <name>`
        if tk.kind == "IDENT" and tk.value == "def":
            if i + 1 < total and tokens[i + 1].kind in {"IDENT", "BACKTICK_IDENT"}:
                if has_junit_test and junit_depth == brace_depth:
                    fn_name = tokens[i + 1].value
                    prefix = [name for _depth, name in type_stack]
                    qual = ".".join((*prefix, fn_name)) if prefix else fn_name
                    raw_literals.append(((), qual))
            has_junit_test = False
            i += 2 if i + 1 < total else 1
            continue

        if has_junit_test and junit_depth == brace_depth:
            if tk.kind == "IDENT" and tk.value in _SCALA_DEF_MODIFIERS:
                i += 1
                continue
            has_junit_test = False

        # ScalaTest FlatSpec / WordSpec: `(it | they | "subject") (should | must | can) "desc" in`
        if (
            i + 3 < total
            and (
                (tk.kind == "IDENT" and tk.value in {"it", "they"} and not _is_scala_member_or_decl(tokens, i))
                or tk.kind in {"STRING", "RAW_STRING"}
            )
            and tokens[i + 1].kind == "IDENT"
            and tokens[i + 1].value in _SCALA_FLATSPEC_VERBS
            and tokens[i + 2].kind in {"STRING", "RAW_STRING", "TEMPLATE_DYNAMIC"}
            and tokens[i + 3].kind == "IDENT"
            and tokens[i + 3].value == "in"
        ):
            desc_tk = tokens[i + 2]
            if desc_tk.kind in {"STRING", "RAW_STRING"}:
                raw_literals.append((suite_scope_at[i], desc_tk.value))
            else:
                dynamic_count += 1
            i += 4
            continue

        # MUnit / ScalaTest FunSuite / FunSpec / ZIO Test: `test(...)`, `property(...)`, `it(...)`, `ignore(...)`
        if (
            tk.kind == "IDENT"
            and tk.value in {"test", "property", "it", "ignore"}
            and not _is_scala_member_or_decl(tokens, i)
            and i + 1 < total
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].value == "("
        ):
            call_idx = i + 1
            arg_tokens, _term, _end = _read_first_scala_arg(tokens, call_idx)
            after_call = skip_balanced(tokens, call_idx, "(", ")")
            has_valid_continuation = False
            if after_call is not None and after_call < total and tokens[after_call].kind == "PUNCT":
                cont = tokens[after_call].value
                if cont in {"{", "("}:
                    has_valid_continuation = True
                elif cont == ":":
                    # Scala 3 indentation block (`test("name"):`), not `::` list cons
                    has_valid_continuation = not (
                        after_call + 1 < total
                        and tokens[after_call + 1].kind == "PUNCT"
                        and tokens[after_call + 1].value == ":"
                    )
                elif cont == "=" and tk.value == "property":
                    # ScalaCheck `property("name") = forAll { ... }`, not `==` or `=>`
                    has_valid_continuation = not (
                        after_call + 1 < total
                        and tokens[after_call + 1].kind == "PUNCT"
                        and tokens[after_call + 1].value in {"=", ">"}
                    )
            if arg_tokens and has_valid_continuation:
                literal_name = _extract_scala_test_name_arg(arg_tokens)
                if literal_name is not None:
                    raw_literals.append((suite_scope_at[i], literal_name))
                else:
                    dynamic_count += 1
            i = after_call if after_call is not None else call_idx + 1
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
