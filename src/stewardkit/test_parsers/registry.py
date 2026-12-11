"""Language adapter registry and supported/unsupported language metadata."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
import re

from stewardkit.test_parsers._c_family import DiscoveredFileTests
from stewardkit.test_parsers._doc_readers import (
    DocReaderFinding,
    make_lexer_doc_reader_checker,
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

VALID_DOC_READER_MODES: frozenset[str] = frozenset({"ast", "lexer", "non_file_io_dsl"})

_JS_TEST_FILE_RE = re.compile(r"\.(?:test|spec)\.(?:js|mjs|cjs|ts|tsx)$")


def is_python_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches Python test file naming (`test_*.py`, `*_test.py`)."""
    del rel_posix
    name = path.name
    return name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py"))


def is_js_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches JS/TS/TSX test file naming."""
    del rel_posix
    return bool(_JS_TEST_FILE_RE.search(path.name))


def _discover_python_adapter(path: Path) -> DiscoveredFileTests:
    from stewardkit.test_parity import discover_python_tests

    return DiscoveredFileTests(literal_tests=discover_python_tests(path))


def _check_python_doc_readers(fpath: Path, rel_file: str) -> list[DocReaderFinding]:
    from stewardkit.test_parity import scan_python_file_for_doc_readers

    return scan_python_file_for_doc_readers(fpath, rel_file)


def _discover_js_adapter(path: Path) -> DiscoveredFileTests:
    from stewardkit.test_parity import discover_js_tests

    js = discover_js_tests(path)
    return DiscoveredFileTests(
        literal_tests=list(js.literal_tests),
        dynamic_count=js.dynamic_count,
    )


@dataclass(frozen=True)
class LanguageAdapter:
    """Static test-file matcher, parser, and doc-reader contract for one language."""

    name: str
    matches_file: Callable[[Path, str], bool]
    discover: Callable[[Path], DiscoveredFileTests]
    doc_reader_mode: str = "lexer"  # "ast" | "lexer" | "non_file_io_dsl"
    check_doc_readers: Callable[[Path, str], list[DocReaderFinding]] | None = None
    doc_reader_note: str = ""


ALL_LANGUAGE_ADAPTERS: tuple[LanguageAdapter, ...] = (
    LanguageAdapter(
        name="Python",
        matches_file=is_python_test_file,
        discover=_discover_python_adapter,
        doc_reader_mode="ast",
        check_doc_readers=_check_python_doc_readers,
    ),
    LanguageAdapter(
        name="JS/TS/TSX",
        matches_file=is_js_test_file,
        discover=_discover_js_adapter,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("JS/TS/TSX"),
    ),
    LanguageAdapter(
        name="Go",
        matches_file=is_go_test_file,
        discover=discover_go_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("Go"),
    ),
    LanguageAdapter(
        name="Rust",
        matches_file=is_rust_test_file,
        discover=discover_rust_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("Rust"),
    ),
    LanguageAdapter(
        name="Java",
        matches_file=is_java_test_file,
        discover=discover_java_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("Java"),
    ),
    LanguageAdapter(
        name="Kotlin",
        matches_file=is_kotlin_test_file,
        discover=discover_kotlin_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("Kotlin"),
    ),
    LanguageAdapter(
        name="C#",
        matches_file=is_csharp_test_file,
        discover=discover_csharp_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("C#"),
    ),
    LanguageAdapter(
        name="Swift",
        matches_file=is_swift_test_file,
        discover=discover_swift_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("Swift"),
    ),
    LanguageAdapter(
        name="PHP",
        matches_file=is_php_test_file,
        discover=discover_php_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("PHP"),
    ),
    LanguageAdapter(
        name="Zig",
        matches_file=is_zig_test_file,
        discover=discover_zig_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("Zig"),
    ),
    LanguageAdapter(
        name="C/C++",
        matches_file=is_cpp_test_file,
        discover=discover_cpp_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("C/C++"),
    ),
    LanguageAdapter(
        name="Dart",
        matches_file=is_dart_test_file,
        discover=discover_dart_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("Dart"),
    ),
    LanguageAdapter(
        name="Gleam",
        matches_file=is_gleam_test_file,
        discover=discover_gleam_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("Gleam"),
    ),
    LanguageAdapter(
        name="Elixir",
        matches_file=is_elixir_test_file,
        discover=discover_elixir_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("Elixir"),
    ),
    LanguageAdapter(
        name="Scala",
        matches_file=is_scala_test_file,
        discover=discover_scala_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("Scala"),
    ),
    LanguageAdapter(
        name="Ruby",
        matches_file=is_ruby_test_file,
        discover=discover_ruby_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("Ruby"),
    ),
    LanguageAdapter(
        name="Lua",
        matches_file=is_lua_test_file,
        discover=discover_lua_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("Lua"),
    ),
    LanguageAdapter(
        name="Perl",
        matches_file=is_perl_test_file,
        discover=discover_perl_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("Perl"),
    ),
    LanguageAdapter(
        name="Bats",
        matches_file=is_bats_test_file,
        discover=discover_bats_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("Bats"),
    ),
    LanguageAdapter(
        name="PowerShell",
        matches_file=is_powershell_test_file,
        discover=discover_powershell_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("PowerShell"),
    ),
    LanguageAdapter(
        name="R",
        matches_file=is_r_test_file,
        discover=discover_r_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("R"),
    ),
    LanguageAdapter(
        name="VB.NET",
        matches_file=is_vbnet_test_file,
        discover=discover_vbnet_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("VB.NET"),
    ),
    LanguageAdapter(
        name="SQL",
        matches_file=is_sql_test_file,
        discover=discover_sql_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("SQL"),
    ),
    LanguageAdapter(
        name="COBOL",
        matches_file=is_cobol_test_file,
        discover=discover_cobol_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("COBOL"),
    ),
    LanguageAdapter(
        name="Terraform/OpenTofu",
        matches_file=is_terraform_test_file,
        discover=discover_terraform_tests,
        doc_reader_mode="lexer",
        check_doc_readers=make_lexer_doc_reader_checker("Terraform/OpenTofu"),
    ),
    LanguageAdapter(
        name="OPA/Rego",
        matches_file=is_rego_test_file,
        discover=discover_rego_tests,
        doc_reader_mode="non_file_io_dsl",
        check_doc_readers=None,
        doc_reader_note="OPA/Rego policy evaluation has no runtime filesystem-read builtins",
    ),
    LanguageAdapter(
        name="Helm",
        matches_file=is_helm_test_file,
        discover=discover_helm_tests,
        doc_reader_mode="non_file_io_dsl",
        check_doc_readers=None,
        doc_reader_note="helm-unittest YAML assertion specs have no runtime filesystem-read API",
    ),
)

SUPPORTED_LANGUAGE_NAMES: tuple[str, ...] = tuple(a.name for a in ALL_LANGUAGE_ADAPTERS)
SUPPORTED_LANGUAGE_SUMMARY: str = ", ".join(SUPPORTED_LANGUAGE_NAMES)

EXTRA_LANGUAGE_ADAPTERS: tuple[LanguageAdapter, ...] = tuple(
    a for a in ALL_LANGUAGE_ADAPTERS if a.name not in {"Python", "JS/TS/TSX"}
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
