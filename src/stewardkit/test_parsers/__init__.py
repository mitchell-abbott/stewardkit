"""Modular pure-stdlib static test parsers for C-family languages."""

from __future__ import annotations

from stewardkit.test_parsers._c_family import (
    DiscoveredFileTests,
    LexerConfig,
    Token,
    skip_angle_brackets,
    skip_balanced,
    tokenize_c_family,
)
from stewardkit.test_parsers.csharp import discover_csharp_tests, is_csharp_test_file
from stewardkit.test_parsers.go import discover_go_tests, is_go_test_file
from stewardkit.test_parsers.jvm import (
    discover_java_tests,
    discover_kotlin_tests,
    is_java_test_file,
    is_kotlin_test_file,
)
from stewardkit.test_parsers.php import discover_php_tests, is_php_test_file
from stewardkit.test_parsers.registry import (
    C_FAMILY_ADAPTERS,
    SUPPORTED_LANGUAGE_NAMES,
    SUPPORTED_LANGUAGE_SUMMARY,
    UNSUPPORTED_TEST_FILE_RE,
    LanguageAdapter,
)
from stewardkit.test_parsers.rust import discover_rust_tests, is_rust_test_file
from stewardkit.test_parsers.swift import discover_swift_tests, is_swift_test_file

__all__ = [
    "C_FAMILY_ADAPTERS",
    "DiscoveredFileTests",
    "LanguageAdapter",
    "LexerConfig",
    "SUPPORTED_LANGUAGE_NAMES",
    "SUPPORTED_LANGUAGE_SUMMARY",
    "Token",
    "UNSUPPORTED_TEST_FILE_RE",
    "discover_csharp_tests",
    "discover_go_tests",
    "discover_java_tests",
    "discover_kotlin_tests",
    "discover_php_tests",
    "discover_rust_tests",
    "discover_swift_tests",
    "is_csharp_test_file",
    "is_go_test_file",
    "is_java_test_file",
    "is_kotlin_test_file",
    "is_php_test_file",
    "is_rust_test_file",
    "is_swift_test_file",
    "skip_angle_brackets",
    "skip_balanced",
    "tokenize_c_family",
]
