"""Static C/C++ (GoogleTest, Catch2, doctest) test discovery."""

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

_CPP_TEST_FILE_RE = re.compile(r"(?:^test_.*|_test|Tests?)\.(?:c|cc|cpp|cxx)$")

_CPP_LEXER_CONFIG = LexerConfig(
    single_quote_strings=True,
    cpp_raw_strings=True,
    c_preprocessor_diagnostics=True,
)

_GTEST_MACROS = frozenset({"TEST", "TEST_F", "TEST_P", "TYPED_TEST", "TYPED_TEST_P"})
_CATCH_FIRST_ARG_MACROS = frozenset({"TEST_CASE", "SCENARIO", "TEMPLATE_TEST_CASE"})
_CATCH_SECOND_ARG_MACROS = frozenset({"TEST_CASE_METHOD"})


def is_cpp_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches C/C++ test file naming conventions."""
    del rel_posix
    return bool(_CPP_TEST_FILE_RE.search(path.name))


def _read_call_args(tokens: Sequence[Token], open_paren_idx: int) -> tuple[list[list[Token]], int]:
    """Split tokens inside `(...)` into top-level comma-separated argument token lists."""
    total = len(tokens)
    args: list[list[Token]] = []
    cur: list[Token] = []
    depth = 0
    pos = open_paren_idx + 1

    while pos < total:
        tk = tokens[pos]
        if tk.kind == "PUNCT":
            if tk.value in {"(", "[", "{"}:
                depth += 1
                cur.append(tk)
            elif tk.value == "<" and depth == 0:
                after_ang = skip_angle_brackets(tokens, pos)
                if after_ang is not None:
                    cur.extend(tokens[pos:after_ang])
                    pos = after_ang
                    continue
                cur.append(tk)
            elif tk.value in {")", "]", "}"}:
                if depth == 0 and tk.value == ")":
                    if cur or args:
                        args.append(cur)
                    return args, pos + 1
                depth = max(0, depth - 1)
                cur.append(tk)
            elif tk.value == "," and depth == 0:
                args.append(cur)
                cur = []
            else:
                cur.append(tk)
        else:
            cur.append(tk)
        pos += 1

    if cur:
        args.append(cur)
    return args, total


def _extract_cpp_string_arg(arg_tokens: Sequence[Token]) -> str | None:
    """Return concatenated string literal value if `arg_tokens` is purely static string literals."""
    if not arg_tokens:
        return None
    if all(tk.kind in {"STRING", "RAW_STRING"} for tk in arg_tokens):
        return "".join(tk.value for tk in arg_tokens)
    return None


def discover_cpp_tests(path: Path) -> DiscoveredFileTests:
    """Extract GoogleTest and Catch2/doctest test registrations from a C/C++ test file."""
    source = path.read_text(encoding="utf-8")
    source_lines = source.split("\n")
    tokens = tokenize_c_family(source, _CPP_LEXER_CONFIG)
    total = len(tokens)

    literal_tests: list[str] = []
    dynamic_count = 0

    i = 0
    while i < total:
        tk = tokens[i]

        # Skip preprocessor `#define ...` lines (including trailing `\` continuations)
        if (
            tk.kind == "PUNCT"
            and tk.value == "#"
            and (i == 0 or tokens[i - 1].line < tk.line)
            and i + 1 < total
            and tokens[i + 1].kind == "IDENT"
            and tokens[i + 1].value == "define"
        ):
            end_line = tk.line
            while end_line <= len(source_lines) and source_lines[end_line - 1].rstrip().endswith("\\"):
                end_line += 1
            while i < total and tokens[i].line <= end_line:
                i += 1
            continue

        if (
            tk.kind == "IDENT"
            and i + 1 < total
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].value == "("
            and (i == 0 or not (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value in {".", ">", ":"}))
        ):
            macro = tk.value
            if macro in _GTEST_MACROS:
                args, next_idx = _read_call_args(tokens, i + 1)
                if (
                    len(args) >= 2
                    and len(args[0]) == 1
                    and args[0][0].kind == "IDENT"
                    and len(args[1]) == 1
                    and args[1][0].kind == "IDENT"
                ):
                    literal_tests.append(f"{args[0][0].value}.{args[1][0].value}")
                i = next_idx
                continue

            if macro in _CATCH_FIRST_ARG_MACROS or macro in _CATCH_SECOND_ARG_MACROS:
                args, next_idx = _read_call_args(tokens, i + 1)
                arg_index = 1 if macro in _CATCH_SECOND_ARG_MACROS else 0
                if len(args) > arg_index and args[arg_index]:
                    literal_name = _extract_cpp_string_arg(args[arg_index])
                    if literal_name is not None:
                        literal_tests.append(literal_name)
                    else:
                        dynamic_count += 1
                i = next_idx
                continue

            # Skip over parameter list of unrelated macros/calls? No — walk normally so nested code is seen
            if macro == "static_assert":
                after = skip_balanced(tokens, i + 1, "(", ")")
                i = after if after is not None else i + 2
                continue

        i += 1

    return DiscoveredFileTests(literal_tests=literal_tests, dynamic_count=dynamic_count)
