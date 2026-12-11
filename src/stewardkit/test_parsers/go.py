"""Static Go (`*_test.go`) test discovery."""

from __future__ import annotations

from pathlib import Path

from stewardkit.test_parsers._c_family import (
    DiscoveredFileTests,
    LexerConfig,
    tokenize_c_family,
)

_GO_LEXER_CONFIG = LexerConfig(
    single_quote_strings=True,
    backtick_raw_strings=True,
)

_GO_TEST_PREFIXES = ("Test", "Benchmark", "Fuzz", "Example")


def is_go_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` is a Go test file (`*_test.go`)."""
    del rel_posix
    return path.name.endswith("_test.go")


def _is_go_test_func_name(name: str) -> bool:
    """Match Go's `go test` naming rule for Test/Benchmark/Fuzz/Example, excluding `TestMain`."""
    if name == "TestMain":
        return False
    for prefix in _GO_TEST_PREFIXES:
        if name == prefix:
            return True
        if name.startswith(prefix):
            nxt = name[len(prefix)]
            return not ("a" <= nxt <= "z")
    return False


def discover_go_tests(path: Path) -> DiscoveredFileTests:
    """Extract top-level Go `Test*`, `Benchmark*`, `Fuzz*`, and `Example*` functions."""
    source = path.read_text(encoding="utf-8")
    tokens = tokenize_c_family(source, _GO_LEXER_CONFIG)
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
            and tk.value == "func"
            and i + 2 < total
            and tokens[i + 1].kind == "IDENT"
            and tokens[i + 2].kind == "PUNCT"
            and tokens[i + 2].value == "("
        ):
            name = tokens[i + 1].value
            if _is_go_test_func_name(name):
                is_valid = True
                if name.startswith("Example"):
                    is_valid = (
                        i + 4 < total
                        and tokens[i + 3].kind == "PUNCT"
                        and tokens[i + 3].value == ")"
                        and tokens[i + 4].kind == "PUNCT"
                        and tokens[i + 4].value == "{"
                    )
                if is_valid:
                    found.append(name)
            i += 2
            continue

        i += 1

    return DiscoveredFileTests(literal_tests=found)
