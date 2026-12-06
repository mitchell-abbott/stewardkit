"""Static Gleam (`*_test.gleam` Gleeunit `pub fn <name>_test()`) test discovery."""

from __future__ import annotations

from pathlib import Path

from stewardkit.test_parsers._c_family import (
    DiscoveredFileTests,
    LexerConfig,
    tokenize_c_family,
)

_GLEAM_LEXER_CONFIG = LexerConfig(
    block_comments=False,
    single_quote_strings=False,
)


def is_gleam_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` is a Gleam test file (`*_test.gleam`)."""
    del rel_posix
    return path.name.endswith("_test.gleam")


def discover_gleam_tests(path: Path) -> DiscoveredFileTests:
    """Extract top-level zero-arity `pub fn <name>_test()` Gleeunit functions."""
    source = path.read_text(encoding="utf-8")
    tokens = tokenize_c_family(source, _GLEAM_LEXER_CONFIG)
    total = len(tokens)

    brace_depth = 0
    found: list[str] = []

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

        if (
            brace_depth == 0
            and tk.kind == "IDENT"
            and tk.value == "pub"
            and i + 4 < total
            and tokens[i + 1].kind == "IDENT"
            and tokens[i + 1].value == "fn"
            and tokens[i + 2].kind == "IDENT"
            and tokens[i + 2].value.endswith("_test")
            and tokens[i + 3].kind == "PUNCT"
            and tokens[i + 3].value == "("
            and tokens[i + 4].kind == "PUNCT"
            and tokens[i + 4].value == ")"
        ):
            found.append(tokens[i + 2].value)
            i += 5
            continue

        i += 1

    return DiscoveredFileTests(literal_tests=found)
