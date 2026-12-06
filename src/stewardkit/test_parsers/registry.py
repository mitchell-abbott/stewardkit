"""Language adapter registry and supported/unsupported language metadata."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
import re

from stewardkit.test_parsers._c_family import DiscoveredFileTests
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
    "Zig",
    "C/C++",
    "Dart",
    "Gleam",
    "Elixir",
    "Scala",
    "Ruby",
    "Lua",
    "Perl",
    "Bats",
    "PowerShell",
    "R",
    "VB.NET",
    "SQL",
    "COBOL",
    "Terraform/OpenTofu",
    "OPA/Rego",
    "Helm",
)
SUPPORTED_LANGUAGE_SUMMARY: str = ", ".join(SUPPORTED_LANGUAGE_NAMES)

EXTRA_LANGUAGE_ADAPTERS: tuple[LanguageAdapter, ...] = (
    LanguageAdapter(name="Go", matches_file=is_go_test_file, discover=discover_go_tests),
    LanguageAdapter(name="Rust", matches_file=is_rust_test_file, discover=discover_rust_tests),
    LanguageAdapter(name="Java", matches_file=is_java_test_file, discover=discover_java_tests),
    LanguageAdapter(name="Kotlin", matches_file=is_kotlin_test_file, discover=discover_kotlin_tests),
    LanguageAdapter(name="C#", matches_file=is_csharp_test_file, discover=discover_csharp_tests),
    LanguageAdapter(name="Swift", matches_file=is_swift_test_file, discover=discover_swift_tests),
    LanguageAdapter(name="PHP", matches_file=is_php_test_file, discover=discover_php_tests),
    LanguageAdapter(name="Zig", matches_file=is_zig_test_file, discover=discover_zig_tests),
    LanguageAdapter(name="C/C++", matches_file=is_cpp_test_file, discover=discover_cpp_tests),
    LanguageAdapter(name="Dart", matches_file=is_dart_test_file, discover=discover_dart_tests),
    LanguageAdapter(name="Gleam", matches_file=is_gleam_test_file, discover=discover_gleam_tests),
    LanguageAdapter(name="Elixir", matches_file=is_elixir_test_file, discover=discover_elixir_tests),
    LanguageAdapter(name="Scala", matches_file=is_scala_test_file, discover=discover_scala_tests),
    LanguageAdapter(name="Ruby", matches_file=is_ruby_test_file, discover=discover_ruby_tests),
    LanguageAdapter(name="Lua", matches_file=is_lua_test_file, discover=discover_lua_tests),
    LanguageAdapter(name="Perl", matches_file=is_perl_test_file, discover=discover_perl_tests),
    LanguageAdapter(name="Bats", matches_file=is_bats_test_file, discover=discover_bats_tests),
    LanguageAdapter(
        name="PowerShell",
        matches_file=is_powershell_test_file,
        discover=discover_powershell_tests,
    ),
    LanguageAdapter(name="R", matches_file=is_r_test_file, discover=discover_r_tests),
    LanguageAdapter(name="VB.NET", matches_file=is_vbnet_test_file, discover=discover_vbnet_tests),
    LanguageAdapter(name="SQL", matches_file=is_sql_test_file, discover=discover_sql_tests),
    LanguageAdapter(name="COBOL", matches_file=is_cobol_test_file, discover=discover_cobol_tests),
    LanguageAdapter(
        name="Terraform/OpenTofu",
        matches_file=is_terraform_test_file,
        discover=discover_terraform_tests,
    ),
    LanguageAdapter(name="OPA/Rego", matches_file=is_rego_test_file, discover=discover_rego_tests),
    LanguageAdapter(name="Helm", matches_file=is_helm_test_file, discover=discover_helm_tests),
)
# Backwards-compatible alias for callers importing `C_FAMILY_ADAPTERS`
C_FAMILY_ADAPTERS: tuple[LanguageAdapter, ...] = EXTRA_LANGUAGE_ADAPTERS

UNSUPPORTED_TEST_FILE_RE = re.compile(
    r"(?:"
    r"(?:Test|Spec)\.hs"
    r"|_test\.clj[sc]?"
    r"|Tests?\.fs"
    r"|(?:_SUITE|_tests)\.erl"
    r"|(?:^runtests|_test)\.jl"
    r"|(?:Test|Spec)\.groovy"
    r"|\.t\.sol"
    r")$"
)
