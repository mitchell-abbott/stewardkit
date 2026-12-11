"""Modular pure-stdlib static test parsers for non-Python/JS languages."""

from __future__ import annotations

from stewardkit.test_parsers._c_family import (
    DiscoveredFileTests,
    LexerConfig,
    Token,
    skip_angle_brackets,
    skip_balanced,
    tokenize_c_family,
)
from stewardkit.test_parsers._doc_readers import (
    DEFAULT_MAX_SCAN_BYTES,
    DocReaderFinding,
    looks_like_doc_ref,
    read_regular_utf8_bounded,
)
from stewardkit.test_parsers.bats import discover_bats_tests, is_bats_test_file
from stewardkit.test_parsers.cobol import discover_cobol_tests, is_cobol_test_file
from stewardkit.test_parsers.cpp import discover_cpp_tests, is_cpp_test_file
from stewardkit.test_parsers.csharp import discover_csharp_tests, is_csharp_test_file
from stewardkit.test_parsers.dart import discover_dart_tests, is_dart_test_file
from stewardkit.test_parsers.elixir import discover_elixir_tests, is_elixir_test_file
from stewardkit.test_parsers.gleam import discover_gleam_tests, is_gleam_test_file
from stewardkit.test_parsers.go import discover_go_tests, is_go_test_file
from stewardkit.test_parsers.helm import discover_helm_tests, is_helm_test_file
from stewardkit.test_parsers.jvm import (
    discover_java_tests,
    discover_kotlin_tests,
    is_java_test_file,
    is_kotlin_test_file,
)
from stewardkit.test_parsers.lua import discover_lua_tests, is_lua_test_file
from stewardkit.test_parsers.perl import discover_perl_tests, is_perl_test_file
from stewardkit.test_parsers.php import discover_php_tests, is_php_test_file
from stewardkit.test_parsers.powershell import (
    discover_powershell_tests,
    is_powershell_test_file,
)
from stewardkit.test_parsers.r_lang import discover_r_tests, is_r_test_file
from stewardkit.test_parsers.rego import discover_rego_tests, is_rego_test_file
from stewardkit.test_parsers.registry import (
    ALL_LANGUAGE_ADAPTERS,
    C_FAMILY_ADAPTERS,
    EXTRA_LANGUAGE_ADAPTERS,
    SUPPORTED_LANGUAGE_NAMES,
    SUPPORTED_LANGUAGE_SUMMARY,
    UNSUPPORTED_TEST_FILE_RE,
    VALID_DOC_READER_MODES,
    LanguageAdapter,
    is_js_test_file,
    is_python_test_file,
)
from stewardkit.test_parsers.ruby import discover_ruby_tests, is_ruby_test_file
from stewardkit.test_parsers.rust import discover_rust_tests, is_rust_test_file
from stewardkit.test_parsers.scala import discover_scala_tests, is_scala_test_file
from stewardkit.test_parsers.sql import discover_sql_tests, is_sql_test_file
from stewardkit.test_parsers.swift import discover_swift_tests, is_swift_test_file
from stewardkit.test_parsers.terraform import (
    discover_terraform_tests,
    is_terraform_test_file,
)
from stewardkit.test_parsers.vbnet import discover_vbnet_tests, is_vbnet_test_file
from stewardkit.test_parsers.zig import discover_zig_tests, is_zig_test_file

__all__ = [
    "ALL_LANGUAGE_ADAPTERS",
    "C_FAMILY_ADAPTERS",
    "DEFAULT_MAX_SCAN_BYTES",
    "DiscoveredFileTests",
    "DocReaderFinding",
    "EXTRA_LANGUAGE_ADAPTERS",
    "LanguageAdapter",
    "LexerConfig",
    "SUPPORTED_LANGUAGE_NAMES",
    "SUPPORTED_LANGUAGE_SUMMARY",
    "Token",
    "UNSUPPORTED_TEST_FILE_RE",
    "VALID_DOC_READER_MODES",
    "discover_bats_tests",
    "discover_cobol_tests",
    "discover_cpp_tests",
    "discover_csharp_tests",
    "discover_dart_tests",
    "discover_elixir_tests",
    "discover_gleam_tests",
    "discover_go_tests",
    "discover_helm_tests",
    "discover_java_tests",
    "discover_kotlin_tests",
    "discover_lua_tests",
    "discover_perl_tests",
    "discover_php_tests",
    "discover_powershell_tests",
    "discover_r_tests",
    "discover_rego_tests",
    "discover_ruby_tests",
    "discover_rust_tests",
    "discover_scala_tests",
    "discover_sql_tests",
    "discover_swift_tests",
    "discover_terraform_tests",
    "discover_vbnet_tests",
    "discover_zig_tests",
    "is_bats_test_file",
    "is_cobol_test_file",
    "is_cpp_test_file",
    "is_csharp_test_file",
    "is_dart_test_file",
    "is_elixir_test_file",
    "is_gleam_test_file",
    "is_go_test_file",
    "is_helm_test_file",
    "is_java_test_file",
    "is_js_test_file",
    "is_kotlin_test_file",
    "is_lua_test_file",
    "is_perl_test_file",
    "is_php_test_file",
    "is_powershell_test_file",
    "is_python_test_file",
    "is_r_test_file",
    "is_rego_test_file",
    "is_ruby_test_file",
    "is_rust_test_file",
    "is_scala_test_file",
    "is_sql_test_file",
    "is_swift_test_file",
    "is_terraform_test_file",
    "is_vbnet_test_file",
    "is_zig_test_file",
    "looks_like_doc_ref",
    "read_regular_utf8_bounded",
    "skip_angle_brackets",
    "skip_balanced",
    "tokenize_c_family",
]
