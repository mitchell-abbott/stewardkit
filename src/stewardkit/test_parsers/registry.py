"""Language adapter registry and supported/unsupported language metadata."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
import re

from stewardkit.test_parsers._c_family import DiscoveredFileTests
from stewardkit.test_parsers.csharp import discover_csharp_tests, is_csharp_test_file
from stewardkit.test_parsers.go import discover_go_tests, is_go_test_file
from stewardkit.test_parsers.jvm import (
    discover_java_tests,
    discover_kotlin_tests,
    is_java_test_file,
    is_kotlin_test_file,
)
from stewardkit.test_parsers.php import discover_php_tests, is_php_test_file
from stewardkit.test_parsers.rust import discover_rust_tests, is_rust_test_file
from stewardkit.test_parsers.swift import discover_swift_tests, is_swift_test_file


@dataclass(frozen=True)
class LanguageAdapter:
    """Static test-file matcher and parser adapter for one language."""

    name: str
    matches_file: Callable[[Path, str], bool]
    discover: Callable[[Path], DiscoveredFileTests]


SUPPORTED_LANGUAGE_NAMES: tuple[str, ...] = (
    "Python",
    "JS/TS/TSX",
    "Go",
    "Rust",
    "Java",
    "Kotlin",
    "C#",
    "Swift",
    "PHP",
)
SUPPORTED_LANGUAGE_SUMMARY: str = ", ".join(SUPPORTED_LANGUAGE_NAMES)

C_FAMILY_ADAPTERS: tuple[LanguageAdapter, ...] = (
    LanguageAdapter(name="Go", matches_file=is_go_test_file, discover=discover_go_tests),
    LanguageAdapter(name="Rust", matches_file=is_rust_test_file, discover=discover_rust_tests),
    LanguageAdapter(name="Java", matches_file=is_java_test_file, discover=discover_java_tests),
    LanguageAdapter(name="Kotlin", matches_file=is_kotlin_test_file, discover=discover_kotlin_tests),
    LanguageAdapter(name="C#", matches_file=is_csharp_test_file, discover=discover_csharp_tests),
    LanguageAdapter(name="Swift", matches_file=is_swift_test_file, discover=discover_swift_tests),
    LanguageAdapter(name="PHP", matches_file=is_php_test_file, discover=discover_php_tests),
)

UNSUPPORTED_TEST_FILE_RE = re.compile(
    r"(?:"
    r"(?:_spec|_test)\.rb"
    r"|_test\.zig"
    r"|_test\.(?:c|cc|cpp|cxx)"
    r"|Tests?\.(?:cc|cpp|cxx)"
    r"|_test\.dart"
    r"|_test\.exs"
    r"|_test\.gleam"
    r"|(?:Spec|Test|Suite)\.scala"
    r"|(?:_spec|_test)\.lua"
    r"|\.t"
    r"|\.bats"
    r"|\.Tests\.ps1"
    r"|Tests?\.vb"
    r"|_test\.sql"
    r"|_test\.(?:cbl|cob)"
    r")$"
    r"|^(?:test[-_][^/]*\.R|test_.*\.sql)$"
)
