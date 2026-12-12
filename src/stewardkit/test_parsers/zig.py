"""Static Zig (`test "name" { ... }`, `test ident { ... }`, `test { ... }`) test discovery."""

from __future__ import annotations

from pathlib import Path, PurePosixPath
import re

from stewardkit.test_parsers._c_family import (
    DiscoveredFileTests,
    LexerConfig,
    tokenize_c_family,
)
from stewardkit.test_parsers._doc_readers import read_regular_utf8_bounded

_ZIG_LEXER_CONFIG = LexerConfig(
    block_comments=False,
    single_quote_strings=True,
    zig_multiline_strings=True,
)

_ZIG_TEST_FILENAME_RE = re.compile(r"(?:^test_.*|_test)\.zig$")
_ZIG_TEST_DIR_NAMES = frozenset({"tests", "test"})
_ZIG_TEST_DECL_RE = re.compile(
    r"(?:^|[;{},])\s*test(?:\s+(?:@?\"(?:[^\"\\]|\\.)*\"|[A-Za-z_][A-Za-z0-9_]*))?\s*\{",
    re.MULTILINE,
)


def is_zig_test_file(path: Path, rel_posix: str) -> bool:
    """Classify a contained regular `.zig` file as a Zig test file by name, path, or `test` blocks."""
    fname = path.name
    if not fname.endswith(".zig"):
        return False
    if _ZIG_TEST_FILENAME_RE.search(fname):
        return True
    parts = PurePosixPath(rel_posix).parts[:-1]
    if any(part in _ZIG_TEST_DIR_NAMES for part in parts):
        return True
    try:
        content = read_regular_utf8_bounded(path, nofollow=True)
    except (OSError, ValueError):
        return False
    return bool(_ZIG_TEST_DECL_RE.search(content))


def discover_zig_tests(path: Path) -> DiscoveredFileTests:
    """Extract Zig named, identifier, and anonymous `test` blocks at statement boundaries."""
    source = path.read_text(encoding="utf-8")
    tokens = tokenize_c_family(source, _ZIG_LEXER_CONFIG)
    total = len(tokens)

    literal_tests: list[str] = []
    dynamic_count = 0

    i = 0
    while i < total:
        tk = tokens[i]
        if tk.kind != "IDENT" or tk.value != "test":
            i += 1
            continue

        at_boundary = i == 0 or (
            tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value in {";", "}", "{", ","}
        )
        if not at_boundary:
            i += 1
            continue

        # `test "description" { ... }`
        if (
            i + 2 < total
            and tokens[i + 1].kind == "STRING"
            and tokens[i + 2].kind == "PUNCT"
            and tokens[i + 2].value == "{"
        ):
            literal_tests.append(tokens[i + 1].value)
            i += 3
            continue

        # `test @"escaped ident" { ... }`
        if (
            i + 3 < total
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].value == "@"
            and tokens[i + 2].kind == "STRING"
            and tokens[i + 3].kind == "PUNCT"
            and tokens[i + 3].value == "{"
        ):
            literal_tests.append(tokens[i + 2].value)
            i += 4
            continue

        # `test Ident { ... }` (decltest)
        if (
            i + 2 < total
            and tokens[i + 1].kind == "IDENT"
            and tokens[i + 2].kind == "PUNCT"
            and tokens[i + 2].value == "{"
        ):
            literal_tests.append(tokens[i + 1].value)
            i += 3
            continue

        # Anonymous `test { ... }`
        if i + 1 < total and tokens[i + 1].kind == "PUNCT" and tokens[i + 1].value == "{":
            dynamic_count += 1
            i += 2
            continue

        i += 1

    return DiscoveredFileTests(literal_tests=literal_tests, dynamic_count=dynamic_count)
