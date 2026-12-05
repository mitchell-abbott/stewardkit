"""Static PHP (PHPUnit & Pest PHP) test discovery."""

from __future__ import annotations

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

_PHP_TEST_FILE_RE = re.compile(r"Tests?\.php$")

_PHP_LEXER_CONFIG = LexerConfig(
    hash_line_comments=True,
    emit_docblocks=True,
    single_quote_strings=True,
    php_heredoc=True,
    allow_dollar_ident=True,
    php_interpolated_strings=True,
)

_PHP_DOCBLOCK_TEST_RE = re.compile(r"(?:^|[\s*])@test(?:\s|$)", re.MULTILINE)
_PHP_VISIBILITY_MODIFIERS = frozenset({"public", "protected", "private"})
_PHP_OTHER_MODIFIERS = frozenset({"static", "final", "abstract"})
_PHP_PEST_SKIP_PREV_IDENTS = frozenset({"function", "class", "new", "extends", "implements"})
_PHP_ANON_CLASS_CONTINUATIONS = frozenset({"extends", "implements"})


def is_php_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches PHP test file naming conventions (`*Test.php`, `*Tests.php`)."""
    del rel_posix
    return bool(_PHP_TEST_FILE_RE.search(path.name))


def _php_attribute_has_test(
    tokens: Sequence[Token],
    lbracket_idx: int,
    close_after: int,
) -> bool:
    """Return True if a PHP 8 `#[...]` attribute list contains `Test` or `...\\Test`."""
    pos = lbracket_idx + 1
    end = close_after - 1  # index of `]`
    while pos < end:
        # Optional leading `\`
        if tokens[pos].kind == "PUNCT" and tokens[pos].value == "\\":
            pos += 1
        if pos >= end or tokens[pos].kind != "IDENT":
            return False

        last_seg = tokens[pos].value
        pos += 1
        while (
            pos + 1 < end
            and tokens[pos].kind == "PUNCT"
            and tokens[pos].value == "\\"
            and tokens[pos + 1].kind == "IDENT"
        ):
            last_seg = tokens[pos + 1].value
            pos += 2

        if pos < end and tokens[pos].kind == "PUNCT" and tokens[pos].value == "(":
            after_args = skip_balanced(tokens, pos, "(", ")")
            if after_args is None or after_args > end:
                return False
            pos = after_args

        if last_seg.lower() == "test":
            return True

        if pos < end and tokens[pos].kind == "PUNCT" and tokens[pos].value == ",":
            pos += 1
            continue
        break

    return False


def _is_preceded_by_php_new(tokens: Sequence[Token], class_idx: int) -> bool:
    """Return True if `class` at `class_idx` is an anonymous `new [#[...]] [readonly] class`."""
    pos = class_idx - 1
    while pos >= 0:
        tk = tokens[pos]
        if tk.kind == "IDENT" and tk.value.lower() == "readonly":
            pos -= 1
            continue
        if tk.kind == "PUNCT" and tk.value == "]":
            depth = 1
            scan = pos - 1
            while scan >= 0 and depth > 0:
                if tokens[scan].kind == "PUNCT":
                    if tokens[scan].value == "]":
                        depth += 1
                    elif tokens[scan].value == "[":
                        depth -= 1
                scan -= 1
            if (
                depth == 0
                and scan >= 0
                and tokens[scan].kind == "PUNCT"
                and tokens[scan].value == "#"
            ):
                pos = scan - 1
                continue
            return False
        return tk.kind == "IDENT" and tk.value.lower() == "new"
    return False


def _find_php_body_brace(tokens: Sequence[Token], start_idx: int) -> int | None:
    """Locate the opening `{` of a PHP `class` or named `function`, or `None` if abstract (`;`)."""
    total = len(tokens)
    pos = start_idx
    while pos < total:
        tk = tokens[pos]
        if tk.kind == "PUNCT":
            if tk.value == "{":
                return pos
            if tk.value in {";", "}"}:
                return None
            if tk.value == "(":
                after = skip_balanced(tokens, pos, "(", ")")
                if after is None:
                    return None
                pos = after
                continue
        pos += 1
    return None


def _read_first_php_call_arg(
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


def discover_php_tests(path: Path) -> DiscoveredFileTests:
    """Extract PHPUnit test methods (`#[Test]`, `@test`, `test*`) and Pest `test(...)`/`it(...)` calls."""
    source = path.read_text(encoding="utf-8")
    tokens = tokenize_c_family(source, _PHP_LEXER_CONFIG)
    total = len(tokens)

    brace_depth = 0
    class_stack: list[tuple[int, str]] = []
    class_open_braces: dict[int, str] = {}
    named_fn_depths: set[int] = set()
    named_fn_open_braces: set[int] = set()

    has_test_attr = False
    attr_brace_depth = -1
    has_test_docblock = False
    docblock_brace_depth = -1
    visibility: str | None = None

    found: list[str] = []
    dynamic_count = 0

    i = 0
    while i < total:
        tk = tokens[i]

        if tk.kind == "PUNCT" and tk.value == "{":
            brace_depth += 1
            cname = class_open_braces.pop(i, None)
            if cname is not None:
                class_stack.append((brace_depth, cname))
            if i in named_fn_open_braces:
                named_fn_open_braces.discard(i)
                named_fn_depths.add(brace_depth)
            has_test_attr = False
            has_test_docblock = False
            visibility = None
            i += 1
            continue

        if tk.kind == "PUNCT" and tk.value == "}":
            if class_stack and class_stack[-1][0] == brace_depth:
                class_stack.pop()
            named_fn_depths.discard(brace_depth)
            brace_depth = max(0, brace_depth - 1)
            has_test_attr = False
            has_test_docblock = False
            visibility = None
            i += 1
            continue

        # PHPUnit `/** ... @test ... */` docblock
        if tk.kind == "DOCBLOCK":
            if _PHP_DOCBLOCK_TEST_RE.search(tk.value):
                has_test_docblock = True
                docblock_brace_depth = brace_depth
            i += 1
            continue

        # PHP 8 attribute `#[...]`
        if (
            tk.kind == "PUNCT"
            and tk.value == "#"
            and i + 1 < total
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].value == "["
        ):
            after_attr = skip_balanced(tokens, i + 1, "[", "]")
            if after_attr is not None:
                if _php_attribute_has_test(tokens, i + 1, after_attr):
                    has_test_attr = True
                    attr_brace_depth = brace_depth
                i = after_attr
                continue
            i += 2
            continue

        # Class declaration (ignoring `Foo::class` and anonymous `new [#[...]] [readonly] class`)
        if (
            tk.kind == "IDENT"
            and tk.value.lower() == "class"
            and (i == 0 or not (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value == ":"))
            and not _is_preceded_by_php_new(tokens, i)
            and i + 1 < total
            and tokens[i + 1].kind == "IDENT"
            and tokens[i + 1].value.lower() not in _PHP_ANON_CLASS_CONTINUATIONS
        ):
            cname = tokens[i + 1].value
            open_brace = _find_php_body_brace(tokens, i + 2)
            if open_brace is not None:
                class_open_braces[open_brace] = cname
            has_test_attr = False
            has_test_docblock = False
            visibility = None
            i += 2
            continue

        # Function / method declaration
        if tk.kind == "IDENT" and tk.value == "function":
            name_idx = i + 1
            if (
                name_idx < total
                and tokens[name_idx].kind == "PUNCT"
                and tokens[name_idx].value == "&"
            ):
                name_idx += 1
            if (
                name_idx + 1 < total
                and tokens[name_idx].kind == "IDENT"
                and tokens[name_idx + 1].kind == "PUNCT"
                and tokens[name_idx + 1].value == "("
            ):
                method_name = tokens[name_idx].value
                in_class_body = bool(class_stack and class_stack[-1][0] == brace_depth)
                if in_class_body:
                    is_accessible = visibility not in {"private", "protected"}
                    marked_by_attr = has_test_attr and attr_brace_depth == brace_depth
                    marked_by_doc = has_test_docblock and docblock_brace_depth == brace_depth
                    marked_by_name = method_name.startswith("test")
                    if is_accessible and (marked_by_attr or marked_by_doc or marked_by_name):
                        prefix = [name for _depth, name in class_stack]
                        found.append(".".join((*prefix, method_name)))
                else:
                    fn_brace = _find_php_body_brace(tokens, name_idx + 1)
                    if fn_brace is not None:
                        named_fn_open_braces.add(fn_brace)
                has_test_attr = False
                has_test_docblock = False
                visibility = None
                after_params = skip_balanced(tokens, name_idx + 1, "(", ")")
                i = after_params if after_params is not None else name_idx + 2
                continue
            # Anonymous closure `function (...)`
            has_test_attr = False
            has_test_docblock = False
            visibility = None
            i += 1
            continue

        # Visibility / method modifiers
        if tk.kind == "IDENT" and tk.value in _PHP_VISIBILITY_MODIFIERS:
            visibility = tk.value
            i += 1
            continue
        if tk.kind == "IDENT" and tk.value in _PHP_OTHER_MODIFIERS:
            i += 1
            continue

        # Pest PHP: `test("name", ...)` / `it("name", ...)` outside classes and named helper functions
        if (
            not class_stack
            and not named_fn_depths
            and tk.kind == "IDENT"
            and tk.value in {"test", "it"}
            and i + 1 < total
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].value == "("
        ):
            is_member_or_decl = False
            if i > 0:
                prev = tokens[i - 1]
                if prev.kind == "PUNCT" and prev.value in {">", ":"}:
                    is_member_or_decl = True
                elif prev.kind == "IDENT" and prev.value in _PHP_PEST_SKIP_PREV_IDENTS:
                    is_member_or_decl = True
            if not is_member_or_decl:
                arg_tokens, term, end_arg_idx = _read_first_php_call_arg(tokens, i + 1)
                if arg_tokens:
                    if len(arg_tokens) == 1 and arg_tokens[0].kind in {"STRING", "RAW_STRING"}:
                        if term == ",":
                            found.append(arg_tokens[0].value)
                        elif (
                            term == ")"
                            and end_arg_idx + 2 < total
                            and tokens[end_arg_idx + 1].kind == "PUNCT"
                            and tokens[end_arg_idx + 1].value == "-"
                            and tokens[end_arg_idx + 2].kind == "PUNCT"
                            and tokens[end_arg_idx + 2].value == ">"
                        ):
                            found.append(arg_tokens[0].value)
                    elif term == ",":
                        dynamic_count += 1
                has_test_attr = False
                has_test_docblock = False
                visibility = None
                i += 2
                continue

        # Any other token resets pending PHPUnit attributes/docblocks/modifiers
        has_test_attr = False
        has_test_docblock = False
        visibility = None
        i += 1

    return DiscoveredFileTests(literal_tests=found, dynamic_count=dynamic_count)
