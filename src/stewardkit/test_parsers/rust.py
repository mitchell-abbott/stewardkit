"""Static Rust test discovery (`#[test]`, `#[<path>::test]`, `#[rstest]`, `#[test_case]`, `#[wasm_bindgen_test]`)."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path, PurePosixPath
import re

from stewardkit.test_parsers._c_family import (
    DiscoveredFileTests,
    LexerConfig,
    Token,
    skip_angle_brackets,
    skip_balanced,
    tokenize_c_family,
)
from stewardkit.test_parsers._doc_readers import read_regular_utf8_bounded

_RUST_LEXER_CONFIG = LexerConfig(
    nested_block_comments=True,
    single_quote_strings=False,
    rust_char_and_lifetimes=True,
    rust_raw_strings=True,
)

_RUST_TEST_FILENAME_RE = re.compile(r"(?:^test_.*|_tests?)\.rs$")
_RUST_NON_TEST_MOD_NAMES = frozenset({"mod.rs", "common.rs"})
_RUST_TEST_ATTR_RE = re.compile(
    r"#\[\s*(?:"
    r"test\s*\]"
    r"|cfg\(\s*test\s*\)"
    r"|[A-Za-z0-9_:]*(?:::test)\s*(?:\(|\])"
    r"|(?:[A-Za-z0-9_:]*::)?(?:rstest|test_case|wasm_bindgen_test)\s*(?:\(|\])"
    r")"
)
_RUST_FN_MODIFIERS = frozenset({"default", "const", "async", "unsafe"})
_RUST_EXACT_MACRO_NAMES = frozenset({"rstest", "test_case", "wasm_bindgen_test"})


def is_rust_test_file(path: Path, rel_posix: str) -> bool:
    """Classify a contained regular `.rs` file as a Rust test file by name, `tests/` path, or test attributes."""
    fname = path.name
    if not fname.endswith(".rs"):
        return False
    if _RUST_TEST_FILENAME_RE.search(fname):
        return True
    parts = PurePosixPath(rel_posix).parts[:-1]
    if "tests" in parts and fname not in _RUST_NON_TEST_MOD_NAMES:
        return True
    try:
        content = read_regular_utf8_bounded(path, nofollow=True)
    except (OSError, ValueError):
        return False
    return bool(_RUST_TEST_ATTR_RE.search(content))


def _is_rust_test_attribute(tokens: Sequence[Token], lbracket_idx: int, close_after: int) -> bool:
    """Inspect tokens inside `#[...]` and return True if the attribute marks a Rust test function."""
    pos = lbracket_idx + 1
    end = close_after - 1  # index of closing `]`
    if pos >= end:
        return False

    # Allow optional leading `::`
    if (
        pos + 1 < end
        and tokens[pos].kind == "PUNCT"
        and tokens[pos].value == ":"
        and tokens[pos + 1].kind == "PUNCT"
        and tokens[pos + 1].value == ":"
    ):
        pos += 2

    segments: list[str] = []
    if pos >= end or tokens[pos].kind != "IDENT":
        return False
    segments.append(tokens[pos].value)
    pos += 1

    while (
        pos + 2 < end
        and tokens[pos].kind == "PUNCT"
        and tokens[pos].value == ":"
        and tokens[pos + 1].kind == "PUNCT"
        and tokens[pos + 1].value == ":"
        and tokens[pos + 2].kind == "IDENT"
    ):
        segments.append(tokens[pos + 2].value)
        pos += 3

    # Must be followed by `]` or `(` (reject `#[test = "..."]` key-value forms)
    if pos < end and not (tokens[pos].kind == "PUNCT" and tokens[pos].value == "("):
        return False

    last = segments[-1]
    if last == "test":
        # `#[test]` or `#[<path>::test]` / `#[<path>::test(...)]`
        if len(segments) == 1:
            return pos == end
        return True
    return last in _RUST_EXACT_MACRO_NAMES


def discover_rust_tests(path: Path) -> DiscoveredFileTests:
    """Extract Rust test functions decorated with test attributes, qualified by enclosing `mod`s."""
    source = path.read_text(encoding="utf-8")
    tokens = tokenize_c_family(source, _RUST_LEXER_CONFIG)
    total = len(tokens)

    brace_depth = 0
    mod_stack: list[tuple[int, str]] = []
    pending_mod_name: str | None = None
    has_test_attr = False
    attr_brace_depth = -1
    found: list[str] = []

    i = 0
    while i < total:
        tk = tokens[i]

        # Inner attribute `#![...]` — skip without altering test-attribute state
        if (
            tk.kind == "PUNCT"
            and tk.value == "#"
            and i + 2 < total
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].value == "!"
            and tokens[i + 2].kind == "PUNCT"
            and tokens[i + 2].value == "["
        ):
            after = skip_balanced(tokens, i + 2, "[", "]")
            i = after if after is not None else i + 3
            continue

        # Outer attribute `#[...]`
        if (
            tk.kind == "PUNCT"
            and tk.value == "#"
            and i + 1 < total
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].value == "["
        ):
            after = skip_balanced(tokens, i + 1, "[", "]")
            if after is not None:
                if _is_rust_test_attribute(tokens, i + 1, after):
                    has_test_attr = True
                    attr_brace_depth = brace_depth
                i = after
                continue
            i += 2
            continue

        # Track braces and inline `mod <name> { ... }` scope
        if tk.kind == "PUNCT" and tk.value == "{":
            brace_depth += 1
            if pending_mod_name is not None:
                mod_stack.append((brace_depth, pending_mod_name))
                pending_mod_name = None
            has_test_attr = False
            i += 1
            continue

        if tk.kind == "PUNCT" and tk.value == "}":
            if mod_stack and mod_stack[-1][0] == brace_depth:
                mod_stack.pop()
            brace_depth = max(0, brace_depth - 1)
            pending_mod_name = None
            has_test_attr = False
            i += 1
            continue

        # Inline module declaration: `mod <name> {`
        if (
            tk.kind == "IDENT"
            and tk.value == "mod"
            and (i == 0 or not (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value in {".", ":"}))
            and i + 2 < total
            and tokens[i + 1].kind == "IDENT"
        ):
            has_test_attr = False
            if tokens[i + 2].kind == "PUNCT" and tokens[i + 2].value == "{":
                pending_mod_name = tokens[i + 1].value
            i += 2
            continue

        # Function declaration: `fn <name>[<...>](`
        if tk.kind == "IDENT" and tk.value == "fn":
            if i + 1 < total and tokens[i + 1].kind == "IDENT":
                fn_name = tokens[i + 1].value
                scan = i + 2
                if scan < total and tokens[scan].kind == "PUNCT" and tokens[scan].value == "<":
                    after_gen = skip_angle_brackets(tokens, scan)
                    if after_gen is not None:
                        scan = after_gen
                if scan < total and tokens[scan].kind == "PUNCT" and tokens[scan].value == "(":
                    if has_test_attr and attr_brace_depth == brace_depth:
                        prefix = [m for _depth, m in mod_stack]
                        qual = ".".join((*prefix, fn_name)) if prefix else fn_name
                        found.append(qual)
                    has_test_attr = False
                    i = scan + 1
                    continue
            has_test_attr = False
            i += 1
            continue

        # Modifiers allowed between `#[test]` and `fn`
        if has_test_attr and attr_brace_depth == brace_depth:
            if tk.kind == "IDENT" and tk.value == "pub":
                if i + 1 < total and tokens[i + 1].kind == "PUNCT" and tokens[i + 1].value == "(":
                    after_vis = skip_balanced(tokens, i + 1, "(", ")")
                    if after_vis is not None:
                        i = after_vis
                        continue
                i += 1
                continue
            if tk.kind == "IDENT" and tk.value == "extern":
                if i + 1 < total and tokens[i + 1].kind == "STRING":
                    i += 2
                    continue
                i += 1
                continue
            if tk.kind == "IDENT" and tk.value in _RUST_FN_MODIFIERS:
                i += 1
                continue
            # Any other token breaks the attribute -> fn attachment
            has_test_attr = False

        i += 1

    return DiscoveredFileTests(literal_tests=found)
