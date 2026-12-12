"""Pure-stdlib static test discovery and `docs/tests.md` 1:1 parity checker."""

from __future__ import annotations

import ast
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
import fnmatch
import os
from pathlib import Path, PurePosixPath
import re

from stewardkit.config import (
    ConfigError,
    _is_anchored_path,
    _is_symlink_or_junction,
    assert_contained_path,
    resolve_path_strict_cycles,
)
from stewardkit.test_parsers import (
    ALL_LANGUAGE_ADAPTERS,
    C_FAMILY_ADAPTERS,
    EXTRA_LANGUAGE_ADAPTERS,
    SUPPORTED_LANGUAGE_NAMES,
    SUPPORTED_LANGUAGE_SUMMARY,
    UNSUPPORTED_TEST_FILE_RE,
    DiscoveredFileTests,
    DocReaderFinding,
    LanguageAdapter,
    discover_bats_tests,
    discover_cobol_tests,
    discover_cpp_tests,
    discover_csharp_tests,
    discover_dart_tests,
    discover_elixir_tests,
    discover_gleam_tests,
    discover_go_tests,
    discover_helm_tests,
    discover_java_tests,
    discover_kotlin_tests,
    discover_lua_tests,
    discover_perl_tests,
    discover_php_tests,
    discover_powershell_tests,
    discover_r_tests,
    discover_rego_tests,
    discover_ruby_tests,
    discover_rust_tests,
    discover_scala_tests,
    discover_sql_tests,
    discover_swift_tests,
    discover_terraform_tests,
    discover_vbnet_tests,
    discover_zig_tests,
    looks_like_doc_ref,
    read_regular_utf8_bounded,
)

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        "dist",
        "build",
        "target",
        "vendor",
        ".zig-cache",
        "zig-out",
        "_build",
        ".dart_tool",
        ".gradle",
        "bin",
        "obj",
        "deps",
        "out",
        ".next",
        ".nuxt",
        ".terraform",
        "coverage",
    }
)
_JS_TEST_RE = re.compile(r"\.(?:test|spec)\.(?:js|mjs|cjs|ts|tsx)$")

# Heading & bullet patterns for docs/tests.md
_H12_RE = re.compile(r"^#{1,2}[ \t]++")
_H3_RE = re.compile(r"^###[ \t]++(.+)$")
_BULLET_RE = re.compile(r"^- (.+)$")
_STUB_LINE_BREAK_RE = re.compile(r"[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]++")
_STUB_DISALLOWED_CTRL_RE = re.compile(
    r"[\x00-\x08\x0e-\x1b\x1f\x7f-\x84\x86-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]++"
)

_BACKTICK_QUOTED_RE = re.compile(
    r'^`("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\')`(?:\s*\([^)]*\))?\s*:'
)
_DOUBLE_QUOTED_RE = re.compile(r'^"((?:[^"\\]|\\.)*)"(?:\s*\([^)]*\))?\s*:')
_SINGLE_QUOTED_RE = re.compile(r"^'((?:[^'\\]|\\.)*)'(?:\s*\([^)]*\))?\s*:")
_BACKTICK_IDENT_RE = re.compile(r"^`([^`]+)`(?:\s*\([^)]*\))?\s*:")
_BARE_TEST_IDENT_RE = re.compile(
    r"^("
    r"[A-Za-z_][A-Za-z0-9_]*(?:(?:\.|::)[A-Za-z_][A-Za-z0-9_]*)+"
    r"|test_[A-Za-z0-9_]+"
    r"|(?:Test|Benchmark|Fuzz|Example)(?![a-z])[A-Za-z0-9_]*"
    r")(?:\s*\([^)]*\))?\s*:"
)
_SIMPLE_STUB_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:-]*+$")
_DYNAMIC_MISSING_RE = re.compile(r"^<dynamic test registration(?:\s++#\d++)?>$")

# Doc-reader static AST checks
_TMP_ANCHORS = frozenset({"tmp_path", "tmpdir", "tmp_path_factory", "temp_dir", "tempdir"})
_TMP_CALL_NAMES = frozenset({"TemporaryDirectory", "mkdtemp"})
_OPEN_CALLS = frozenset({"open"})
_READ_METHODS = frozenset({"read_text", "read_bytes", "open"})


@dataclass(frozen=True)
class JsDiscoveredFile:
    """Tests discovered statically in a JS/TS/TSX test file."""

    literal_tests: list[str]
    dynamic_count: int


@dataclass(frozen=True)
class DocTestEntry:
    """One test bullet parsed from `docs/tests.md` (or a file under a tests-doc directory)."""

    file: str
    name: str
    line: int
    is_descriptive: bool = False
    source_doc: str = ""


@dataclass(frozen=True)
class WrongSectionEntry:
    """A test found in code under `actual_file` but documented under `documented_file`."""

    name: str
    actual_file: str
    documented_file: str
    doc_line: int


@dataclass
class TestParityReport:
    """Full comparison between discovered test files and `docs/tests.md`."""

    __test__ = False

    discovered_count: int = 0
    documented_count: int = 0
    missing: list[str] = field(default_factory=list)
    extra: list[str] = field(default_factory=list)
    wrong_section: list[WrongSectionEntry] = field(default_factory=list)
    duplicates: list[str] = field(default_factory=list)
    doc_readers: list[DocReaderFinding] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)
    unsupported_test_files: list[str] = field(default_factory=list)
    discovered_by_file: dict[str, list[str]] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not (
            self.missing
            or self.extra
            or self.wrong_section
            or self.duplicates
            or self.doc_readers
            or self.parse_errors
        )


def _is_python_test_file(name: str) -> bool:
    return name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py"))


def _is_js_test_file(name: str) -> bool:
    return bool(_JS_TEST_RE.search(name))


def _is_contained_regular_file(fpath: Path, repo_root: Path) -> bool:
    """Return True iff `fpath` resolves inside `repo_root` to an existing regular file."""
    try:
        resolved = resolve_path_strict_cycles(fpath)
    except (OSError, RuntimeError):
        return False
    return resolved.is_file() and resolved.is_relative_to(repo_root)


def _match_extra_language_adapter(fpath: Path, rel_posix: str) -> LanguageAdapter | None:
    """Return the first registered non-Python/JS `LanguageAdapter` matching `fpath`, or `None`."""
    for adapter in EXTRA_LANGUAGE_ADAPTERS:
        if adapter.matches_file(fpath, rel_posix):
            return adapter
    return None


def _is_unsupported_language_test_file(fpath: Path, rel_posix: str) -> bool:
    if not UNSUPPORTED_TEST_FILE_RE.search(fpath.name):
        return False
    return _match_extra_language_adapter(fpath, rel_posix) is None


_TESTCASE_BASE_NAMES = frozenset({"TestCase", "IsolatedAsyncioTestCase"})


def _base_ident_name(base: ast.expr) -> str | None:
    if isinstance(base, ast.Name):
        return base.id
    if isinstance(base, ast.Attribute):
        return base.attr
    return None


def _is_testcase_subclass(node: ast.ClassDef, known_testcase_names: set[str]) -> bool:
    for base in node.bases:
        bname = _base_ident_name(base)
        if bname is not None and bname in known_testcase_names:
            return True
    return False


def _class_opted_out_of_tests(node: ast.ClassDef) -> bool:
    """Return True if `node.body` directly assigns `__test__ = False` (or annotated equivalent)."""
    opted_out = False
    for stmt in node.body:
        if isinstance(stmt, ast.Assign):
            if any(
                isinstance(target, ast.Name) and target.id == "__test__"
                for target in stmt.targets
            ):
                opted_out = isinstance(stmt.value, ast.Constant) and stmt.value.value is False
        elif isinstance(stmt, ast.AnnAssign):
            if (
                isinstance(stmt.target, ast.Name)
                and stmt.target.id == "__test__"
                and stmt.value is not None
            ):
                opted_out = isinstance(stmt.value, ast.Constant) and stmt.value.value is False
    return opted_out


def _iter_python_tests(
    tree: ast.Module,
) -> list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    """Collect top-level `test_*` functions and methods in `Test*` / `TestCase` / nested classes."""
    found: list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    known_testcase_names: set[str] = set(_TESTCASE_BASE_NAMES)

    def _walk_body(stmts: Sequence[ast.stmt], class_prefix: tuple[str, ...]) -> None:
        for node in stmts:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name.startswith("test_"):
                    qual = ".".join((*class_prefix, node.name)) if class_prefix else node.name
                    found.append((qual, node))
            elif isinstance(node, ast.ClassDef):
                is_tc = _is_testcase_subclass(node, known_testcase_names)
                if is_tc:
                    known_testcase_names.add(node.name)
                if _class_opted_out_of_tests(node):
                    continue
                if node.name.startswith("Test") or is_tc:
                    _walk_body(node.body, (*class_prefix, node.name))

    _walk_body(tree.body, ())
    return found


def discover_python_tests(path: Path) -> list[str]:
    """Extract top-level `test_*` functions and `Test*` / `unittest.TestCase` (including nested) methods."""
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    return [name for name, _node in _iter_python_tests(tree)]


_JS_REGEX_PRECEDING_KEYWORDS = frozenset(
    {
        "return",
        "case",
        "throw",
        "in",
        "of",
        "typeof",
        "void",
        "delete",
        "new",
        "yield",
        "await",
        "else",
        "do",
    }
)
_JS_DECL_KEYWORDS = frozenset(
    {"function", "const", "let", "var", "class", "import", "export"}
)


def _decode_js_string(raw: str) -> str:
    """Decode common JS string escape sequences."""
    out: list[str] = []
    i = 0
    n = len(raw)
    escapes = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "'": "'", "`": "`"}
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            out.append(escapes.get(nxt, nxt))
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _scan_js_template_literal(source: str, start_idx: int) -> tuple[int, bool]:
    """Scan a JS template literal starting at ``source[start_idx] == '`'``.

    Skips string literals, comments, and nested template literals while tracking
    ``{`` / ``}`` brace depth inside ``${...}`` interpolations.
    Returns ``(end_idx, is_dynamic)`` where ``end_idx`` is the closing backtick
    index (or ``len(source)`` if unclosed).
    """
    n = len(source)
    j = start_idx + 1
    dynamic = False
    brace_depth = 0
    while j < n:
        c = source[j]
        if brace_depth == 0:
            if c == "\\":
                j += 2
                continue
            if c == "$" and j + 1 < n and source[j + 1] == "{":
                dynamic = True
                brace_depth = 1
                j += 2
                continue
            if c == "`":
                return j, dynamic
            j += 1
            continue

        # Inside `${ ... }` JS expression
        if c == "/" and j + 1 < n and source[j + 1] == "/":
            nl = source.find("\n", j + 2)
            j = n if nl == -1 else nl + 1
            continue
        if c == "/" and j + 1 < n and source[j + 1] == "*":
            end = source.find("*/", j + 2)
            j = n if end == -1 else end + 2
            continue
        if c in {'"', "'"}:
            quote = c
            j += 1
            while j < n:
                sc = source[j]
                if sc == "\\":
                    j += 2
                    continue
                if sc == quote:
                    j += 1
                    break
                j += 1
            continue
        if c == "`":
            nested_end, _nested_dyn = _scan_js_template_literal(source, j)
            j = nested_end + 1 if nested_end < n else n
            continue
        if c == "{":
            brace_depth += 1
        elif c == "}":
            brace_depth -= 1
        j += 1

    return n, dynamic


def _tokenize_js(source: str) -> list[tuple[str, str]]:
    """Lightweight JS/TS/TSX lexer that strips comments/regexes and emits tokens."""
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(source)

    def _can_start_regex() -> bool:
        if not tokens:
            return True
        kind, val = tokens[-1]
        if kind == "IDENT":
            return val in _JS_REGEX_PRECEDING_KEYWORDS
        if kind == "PUNCT":
            return val not in {")", "]"}
        return False

    while i < n:
        ch = source[i]
        if ch.isspace():
            i += 1
            continue

        # Line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            nl = source.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue

        # Block comment
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            end = source.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue

        # JSX self-closing `/>` or closing `</` is never a regex literal
        if ch == "/" and (
            (i + 1 < n and source[i + 1] == ">")
            or (tokens and tokens[-1] == ("PUNCT", "<"))
        ):
            tokens.append(("PUNCT", ch))
            i += 1
            continue

        # Regex literal
        if ch == "/" and _can_start_regex():
            j = i + 1
            in_class = False
            closed = False
            while j < n:
                c = source[j]
                if c == "\\":
                    j += 2
                    continue
                if c == "[":
                    in_class = True
                elif c == "]":
                    in_class = False
                elif c == "/" and not in_class:
                    j += 1
                    while j < n and source[j].isalpha():
                        j += 1
                    closed = True
                    break
                elif c == "\n":
                    break
                j += 1
            if closed:
                tokens.append(("REGEX", source[i:j]))
                i = j
                continue

        # Single or double quoted string
        if ch in {'"', "'"}:
            quote = ch
            j = i + 1
            while j < n:
                c = source[j]
                if c == "\\":
                    j += 2
                    continue
                if c == quote:
                    break
                j += 1
            content = _decode_js_string(source[i + 1 : j])
            tokens.append(("STRING", content))
            i = j + 1 if j < n else n
            continue

        # Template literal
        if ch == "`":
            j, dynamic = _scan_js_template_literal(source, i)
            raw_inner = source[i + 1 : j]
            if dynamic:
                tokens.append(("TEMPLATE_DYNAMIC", raw_inner))
            else:
                tokens.append(("TEMPLATE_STATIC", _decode_js_string(raw_inner)))
            i = j + 1 if j < n else n
            continue

        # Identifier
        if ch.isalpha() or ch in {"_", "$"}:
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] in {"_", "$"}):
                j += 1
            tokens.append(("IDENT", source[i:j]))
            i = j
            continue

        # Number
        if ch.isdigit():
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] in {".", "_"}):
                j += 1
            tokens.append(("NUMBER", source[i:j]))
            i = j
            continue

        tokens.append(("PUNCT", ch))
        i += 1

    return tokens


_JS_SIMPLE_MODIFIERS = frozenset({"only", "skip", "todo", "concurrent", "fails"})
_JS_CURRIED_MODIFIERS = frozenset({"each", "for", "skipIf", "runIf"})
_JS_DESCRIBE_SIMPLE_MODIFIERS = frozenset({"only", "skip", "concurrent", "shuffle"})
_JS_DESCRIBE_CURRIED_MODIFIERS = frozenset({"each", "for", "skipIf", "runIf"})


def _skip_balanced_group(
    tokens: Sequence[tuple[str, str]],
    open_idx: int,
    open_char: str,
    close_char: str,
) -> int | None:
    """Return token index immediately after matching `close_char`, or `None` if unclosed."""
    depth = 0
    total = len(tokens)
    pos = open_idx
    while pos < total:
        tk_kind, tk_val = tokens[pos]
        if tk_kind == "PUNCT" and tk_val == open_char:
            depth += 1
        elif tk_kind == "PUNCT" and tk_val == close_char:
            depth -= 1
            if depth == 0:
                return pos + 1
        pos += 1
    return None


def _skip_ts_type_args(
    tokens: Sequence[tuple[str, str]],
    open_idx: int,
) -> int | None:
    """Return token index immediately after balanced TypeScript `<...>` type args, or `None`."""
    total = len(tokens)
    if open_idx >= total or tokens[open_idx] != ("PUNCT", "<"):
        return None
    angle_depth = 0
    paren_depth = 0
    bracket_depth = 0
    brace_depth = 0
    pos = open_idx
    while pos < total:
        tk_kind, tk_val = tokens[pos]
        if tk_kind == "PUNCT":
            if tk_val == "(":
                paren_depth += 1
            elif tk_val == ")":
                if paren_depth == 0:
                    return None
                paren_depth -= 1
            elif tk_val == "[":
                bracket_depth += 1
            elif tk_val == "]":
                if bracket_depth == 0:
                    return None
                bracket_depth -= 1
            elif tk_val == "{":
                brace_depth += 1
            elif tk_val == "}":
                if brace_depth == 0:
                    return None
                brace_depth -= 1
            elif tk_val == ";" and brace_depth == 0:
                return None
            elif tk_val == "<":
                angle_depth += 1
            elif tk_val == ">":
                if pos > open_idx and tokens[pos - 1] == ("PUNCT", "="):
                    pos += 1
                    continue
                angle_depth -= 1
                if angle_depth == 0:
                    if paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
                        return pos + 1
                    return None
        pos += 1
    return None


def _consume_js_modifiers(
    tokens: Sequence[tuple[str, str]],
    start_idx: int,
    simple_mods: frozenset[str],
    curried_mods: frozenset[str],
) -> tuple[int, set[str]] | None:
    """Consume chained `.modifier` / `.curried<T>(...)` / `.curried<T>`...`` calls after `test`/`it`/`describe`."""
    pos = start_idx
    total = len(tokens)
    seen: set[str] = set()
    while (
        pos + 1 < total
        and tokens[pos] == ("PUNCT", ".")
        and tokens[pos + 1][0] == "IDENT"
    ):
        mod = tokens[pos + 1][1]
        if mod in simple_mods:
            seen.add(mod)
            pos += 2
            continue
        if mod in curried_mods:
            seen.add(mod)
            pos += 2
            if pos < total and tokens[pos] == ("PUNCT", "<"):
                after_types = _skip_ts_type_args(tokens, pos)
                if after_types is None:
                    return None
                pos = after_types
            if pos < total and tokens[pos] == ("PUNCT", "("):
                after = _skip_balanced_group(tokens, pos, "(", ")")
                if after is None:
                    return None
                pos = after
                continue
            if pos < total and tokens[pos][0] in {"TEMPLATE_STATIC", "TEMPLATE_DYNAMIC"}:
                pos += 1
                continue
            return None
        break
    return pos, seen


def _read_first_call_arg(
    tokens: Sequence[tuple[str, str]],
    open_paren_idx: int,
) -> tuple[list[tuple[str, str]], str | None, int]:
    """Read tokens of the first argument inside `(...)` up to top-level `,` or `)`."""
    arg_tokens: list[tuple[str, str]] = []
    depth = 0
    scan = open_paren_idx + 1
    total = len(tokens)
    term: str | None = None
    while scan < total:
        tk_kind, tk_val = tokens[scan]
        if tk_kind == "PUNCT" and tk_val in {"(", "[", "{"}:
            depth += 1
            arg_tokens.append((tk_kind, tk_val))
        elif tk_kind == "PUNCT" and tk_val in {")", "]", "}"}:
            if depth == 0 and tk_val == ")":
                term = ")"
                break
            depth = max(0, depth - 1)
            arg_tokens.append((tk_kind, tk_val))
        elif tk_kind == "PUNCT" and tk_val == "," and depth == 0:
            term = ","
            break
        else:
            arg_tokens.append((tk_kind, tk_val))
        scan += 1
    return arg_tokens, term, scan


def _find_describe_body_braces(tokens: Sequence[tuple[str, str]]) -> dict[int, str]:
    """Map the opening `{` token index of each `describe(...)` callback body to its suite title."""
    braces: dict[int, str] = {}
    total = len(tokens)
    idx = 0
    while idx < total:
        kind, val = tokens[idx]
        is_describe = False
        if kind == "IDENT" and val == "describe":
            if idx == 0:
                is_describe = True
            else:
                prev_kind, prev_val = tokens[idx - 1]
                if prev_kind == "PUNCT" and prev_val == ".":
                    # Allow Playwright's `test.describe(...)` / `it.describe(...)`
                    if (
                        idx >= 2
                        and tokens[idx - 2][0] == "IDENT"
                        and tokens[idx - 2][1] in {"test", "it"}
                        and (idx < 3 or tokens[idx - 3] != ("PUNCT", "."))
                    ):
                        is_describe = True
                elif not (prev_kind == "IDENT" and prev_val in _JS_DECL_KEYWORDS):
                    is_describe = True

        if not is_describe:
            idx += 1
            continue

        consumed = _consume_js_modifiers(
            tokens,
            idx + 1,
            _JS_DESCRIBE_SIMPLE_MODIFIERS,
            _JS_DESCRIBE_CURRIED_MODIFIERS,
        )
        if consumed is None:
            idx += 1
            continue
        call_idx, _mods = consumed
        if call_idx >= total or tokens[call_idx] != ("PUNCT", "("):
            idx += 1
            continue

        arg_tokens, term, comma_idx = _read_first_call_arg(tokens, call_idx)
        if (
            term == ","
            and len(arg_tokens) == 1
            and arg_tokens[0][0] in {"STRING", "TEMPLATE_STATIC"}
        ):
            suite_title = arg_tokens[0][1]
            # Locate callback body `{` inside the remaining arguments of `describe(...)`
            close_call = _skip_balanced_group(tokens, call_idx, "(", ")")
            limit = close_call - 1 if close_call is not None else total
            scan = comma_idx + 1
            paren_depth = 0
            bracket_depth = 0
            while scan < limit:
                tk = tokens[scan]
                if tk == ("PUNCT", "("):
                    paren_depth += 1
                elif tk == ("PUNCT", ")"):
                    paren_depth = max(0, paren_depth - 1)
                elif tk == ("PUNCT", "["):
                    bracket_depth += 1
                elif tk == ("PUNCT", "]"):
                    bracket_depth = max(0, bracket_depth - 1)
                elif tk == ("PUNCT", "{") and paren_depth == 0 and bracket_depth == 0:
                    prev_is_arrow = (
                        scan >= 2
                        and tokens[scan - 2] == ("PUNCT", "=")
                        and tokens[scan - 1] == ("PUNCT", ">")
                    )
                    prev_is_fn_close = scan >= 1 and tokens[scan - 1] == ("PUNCT", ")")
                    if prev_is_arrow or prev_is_fn_close:
                        braces[scan] = suite_title
                        break
                    # Skip non-callback object literal (e.g., Vitest options `{ timeout: 5000 }`)
                    after_obj = _skip_balanced_group(tokens, scan, "{", "}")
                    if after_obj is None:
                        break
                    scan = after_obj
                    continue
                scan += 1
        idx = call_idx + 1

    return braces


def discover_js_tests(path: Path) -> JsDiscoveredFile:
    """Extract literal and dynamic `test(...)` / `it(...)` registrations from JS/TS/TSX."""
    source = path.read_text(encoding="utf-8")
    tokens = _tokenize_js(source)
    total = len(tokens)

    # Pass 1: track enclosing `describe(...)` suite scopes for every token position
    describe_braces = _find_describe_body_braces(tokens)
    brace_stack: list[str | None] = []
    scope_at_token: list[tuple[str, ...]] = [()] * total
    for i, tk in enumerate(tokens):
        scope_at_token[i] = tuple(s for s in brace_stack if s is not None)
        if tk == ("PUNCT", "{"):
            brace_stack.append(describe_braces.get(i))
        elif tk == ("PUNCT", "}"):
            if brace_stack:
                brace_stack.pop()

    # Pass 2: collect test/it registrations with modern modifiers
    raw_literals: list[tuple[tuple[str, ...], str]] = []
    dynamic_count = 0

    idx = 0
    while idx < total:
        kind, val = tokens[idx]
        if kind != "IDENT" or val not in {"test", "it"}:
            idx += 1
            continue

        # Skip property access (`regex.test(...)`, `obj.it(...)`) and declarations
        if idx > 0:
            prev_kind, prev_val = tokens[idx - 1]
            if prev_kind == "PUNCT" and prev_val == ".":
                idx += 1
                continue
            if prev_kind == "IDENT" and prev_val in _JS_DECL_KEYWORDS:
                idx += 1
                continue

        consumed = _consume_js_modifiers(
            tokens,
            idx + 1,
            _JS_SIMPLE_MODIFIERS,
            _JS_CURRIED_MODIFIERS,
        )
        if consumed is None:
            idx += 1
            continue
        call_idx, modifiers = consumed

        if call_idx >= total or tokens[call_idx] != ("PUNCT", "("):
            idx += 1
            continue

        arg_tokens, term, _scan = _read_first_call_arg(tokens, call_idx)
        if arg_tokens:
            if len(arg_tokens) == 1 and arg_tokens[0][0] in {"STRING", "TEMPLATE_STATIC"}:
                if term == "," or ("todo" in modifiers and term == ")"):
                    raw_literals.append((scope_at_token[idx], arg_tokens[0][1]))
            elif term == ",":
                dynamic_count += 1

        idx = call_idx + 1

    title_counts = Counter(title for _suites, title in raw_literals)
    literals: list[str] = []
    for suites, title in raw_literals:
        if title_counts[title] > 1 and suites:
            literals.append(" > ".join((*suites, title)))
        else:
            literals.append(title)

    return JsDiscoveredFile(literal_tests=literals, dynamic_count=dynamic_count)


def _unescape_quoted(text: str) -> str:
    return text.replace('\\"', '"').replace("\\'", "'").replace("\\\\", "\\")


def _split_lf_lines(text: str) -> list[str]:
    """Split text strictly on LF/CRLF/CR line endings (never C0/Unicode separators)."""
    if not text:
        return []
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if normalized.endswith("\n"):
        normalized = normalized[:-1]
    return normalized.split("\n")


def parse_tests_doc_entries(text: str, *, source_doc: str = "") -> list[DocTestEntry]:
    """Parse `docs/tests.md` Markdown text into per-file test entries, resetting context on `#`/`##`."""
    entries: list[DocTestEntry] = []
    current_file: str | None = None

    for line_no, raw_line in enumerate(_split_lf_lines(text), start=1):
        h3 = _H3_RE.match(raw_line)
        if h3:
            heading = h3.group(1).strip().strip("`").replace("\\", "/")
            if heading:
                current_file = heading
                continue
        if _H12_RE.match(raw_line):
            current_file = None
            continue
        if current_file is None:
            continue

        bullet = _BULLET_RE.match(raw_line)
        if not bullet:
            continue
        body = bullet.group(1).strip()

        m = _BACKTICK_QUOTED_RE.match(body)
        if m:
            quoted = m.group(1)
            entries.append(
                DocTestEntry(
                    file=current_file,
                    name=_unescape_quoted(quoted[1:-1]),
                    line=line_no,
                    is_descriptive=False,
                    source_doc=source_doc,
                )
            )
            continue

        m = _DOUBLE_QUOTED_RE.match(body)
        if m:
            entries.append(
                DocTestEntry(
                    file=current_file,
                    name=_unescape_quoted(m.group(1)),
                    line=line_no,
                    is_descriptive=False,
                    source_doc=source_doc,
                )
            )
            continue

        m = _SINGLE_QUOTED_RE.match(body)
        if m:
            entries.append(
                DocTestEntry(
                    file=current_file,
                    name=_unescape_quoted(m.group(1)),
                    line=line_no,
                    is_descriptive=False,
                    source_doc=source_doc,
                )
            )
            continue

        m = _BACKTICK_IDENT_RE.match(body)
        if m:
            name = m.group(1).strip().replace("::", ".")
            entries.append(
                DocTestEntry(
                    file=current_file,
                    name=name,
                    line=line_no,
                    is_descriptive=False,
                    source_doc=source_doc,
                )
            )
            continue

        m = _BARE_TEST_IDENT_RE.match(body)
        if m:
            name = m.group(1).strip().replace("::", ".")
            entries.append(
                DocTestEntry(
                    file=current_file,
                    name=name,
                    line=line_no,
                    is_descriptive=False,
                    source_doc=source_doc,
                )
            )
            continue

        # Non-quoted descriptive entry (e.g., loop-driven JS/TS test tables)
        if ":" in body:
            label = body.split(":", 1)[0].strip()
            entries.append(
                DocTestEntry(
                    file=current_file,
                    name=label,
                    line=line_no,
                    is_descriptive=True,
                    source_doc=source_doc,
                )
            )

    return entries


def parse_tests_doc(doc_path: Path, *, source_doc: str = "") -> list[DocTestEntry]:
    """Parse `docs/tests.md` file into per-file test entries, resetting file context on `#`/`##`."""
    return parse_tests_doc_entries(doc_path.read_text(encoding="utf-8"), source_doc=source_doc)


def _collect_tests_doc_files(doc_path: Path, repo_root: Path) -> list[Path]:
    """Collect sorted contained regular Markdown files from a file or tests-doc directory."""
    if doc_path.is_file():
        return [doc_path]
    if not doc_path.is_dir():
        return []

    collected: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(doc_path):
        base = Path(dirpath)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in _SKIP_DIRS and not _is_symlink_or_junction(base / d)
        )
        for fname in sorted(filenames):
            if not fname.lower().endswith(".md"):
                continue
            if fname.lower() == "readme.md":
                continue
            fpath = base / fname
            if _is_symlink_or_junction(fpath) or not _is_contained_regular_file(fpath, repo_root):
                continue
            rel = fpath.relative_to(repo_root).as_posix()
            collected.append((rel, fpath))

    collected.sort(key=lambda item: item[0])
    return [fpath for _rel, fpath in collected]


def _looks_like_doc_ref(value: str) -> bool:
    return looks_like_doc_ref(value)


def _expr_uses_tmp_anchor(node: ast.AST, tmp_vars: set[str] | frozenset[str] = _TMP_ANCHORS) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in tmp_vars:
            return True
        if isinstance(sub, ast.Call):
            if isinstance(sub.func, ast.Name) and sub.func.id in _TMP_CALL_NAMES:
                return True
            if isinstance(sub.func, ast.Attribute) and sub.func.attr in _TMP_CALL_NAMES:
                return True
    return False


def _extract_target_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        names: list[str] = []
        for elt in target.elts:
            names.extend(_extract_target_names(elt))
        return names
    if isinstance(target, ast.Starred):
        return _extract_target_names(target.value)
    return []


def _collect_target_assignments(
    target: ast.AST,
    value: ast.AST,
    out: list[tuple[list[str], ast.AST]],
) -> None:
    if (
        isinstance(target, (ast.Tuple, ast.List))
        and isinstance(value, (ast.Tuple, ast.List))
        and len(target.elts) == len(value.elts)
        and not any(isinstance(e, ast.Starred) for e in target.elts)
    ):
        for t_elt, v_elt in zip(target.elts, value.elts):
            _collect_target_assignments(t_elt, v_elt, out)
        return
    names = _extract_target_names(target)
    if names:
        out.append((names, value))


def _extract_doc_ref(
    node: ast.AST,
    doc_vars: dict[str, str],
    tmp_vars: set[str] | frozenset[str] = _TMP_ANCHORS,
) -> str | None:
    if _expr_uses_tmp_anchor(node, tmp_vars):
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value if _looks_like_doc_ref(node.value) else None
    if isinstance(node, ast.Name):
        return doc_vars.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        right = _extract_doc_ref(node.right, doc_vars, tmp_vars)
        if right:
            return right
        if isinstance(node.right, ast.Constant) and isinstance(node.right.value, str):
            left_parts = _path_literal_parts(node.left)
            combined = "/".join([*left_parts, node.right.value]) if left_parts else node.right.value
            if _looks_like_doc_ref(combined):
                return combined
        return None
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id == "Path":
            parts = _path_literal_parts(node)
            if parts:
                combined = "/".join(parts)
                if _looks_like_doc_ref(combined):
                    return combined
        if isinstance(node.func, ast.Attribute) and node.func.attr == "joinpath":
            if _expr_uses_tmp_anchor(node.func.value, tmp_vars):
                return None
            parts = _path_literal_parts(node.func.value)
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    parts.append(arg.value)
            combined = "/".join(parts)
            if _looks_like_doc_ref(combined):
                return combined
    return None


def _path_literal_parts(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _path_literal_parts(node.left) + _path_literal_parts(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Path":
        parts: list[str] = []
        for arg in node.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                parts.append(arg.value)
        return parts
    return []


def _collect_fixture_param_names(
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> set[str]:
    names: set[str] = set()
    args = func_node.args
    for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs):
        if arg.arg not in {"self", "cls"}:
            names.add(arg.arg)
    if args.vararg is not None and args.vararg.arg not in {"self", "cls"}:
        names.add(args.vararg.arg)
    if args.kwarg is not None and args.kwarg.arg not in {"self", "cls"}:
        names.add(args.kwarg.arg)
    return names


def _get_open_target_arg(node: ast.Call) -> ast.AST | None:
    if node.args:
        return node.args[0]
    for kw in node.keywords:
        if kw.arg in {"file", "filename"}:
            return kw.value
    return None


def _scan_function_for_doc_readers(
    rel_file: str,
    test_name: str,
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
    module_doc_vars: dict[str, str],
) -> list[DocReaderFinding]:
    tmp_vars: set[str] = set(_TMP_ANCHORS) | _collect_fixture_param_names(func_node)
    assignments: list[tuple[list[str], ast.AST]] = []
    for node in ast.walk(func_node):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                _collect_target_assignments(target, node.value, assignments)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            _collect_target_assignments(node.target, node.value, assignments)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    _collect_target_assignments(item.optional_vars, item.context_expr, assignments)

    # Fixed-point propagate variables derived from tmp_path / tmpdir / pytest fixtures
    changed = True
    while changed:
        changed = False
        for names, val in assignments:
            if _expr_uses_tmp_anchor(val, tmp_vars):
                for name in names:
                    if name not in tmp_vars:
                        tmp_vars.add(name)
                        changed = True

    doc_vars = dict(module_doc_vars)
    for name in tmp_vars:
        doc_vars.pop(name, None)

    changed = True
    while changed:
        changed = False
        for names, val in assignments:
            ref = _extract_doc_ref(val, doc_vars, tmp_vars)
            if ref:
                for name in names:
                    if name not in tmp_vars and doc_vars.get(name) != ref:
                        doc_vars[name] = ref
                        changed = True

    findings: list[DocReaderFinding] = []
    seen_lines: set[int] = set()

    for node in ast.walk(func_node):
        if not isinstance(node, ast.Call):
            continue
        doc_ref: str | None = None
        # open(<doc_ref>, ...) / open(file=<doc_ref>, ...) / io.open(...) / codecs.open(...)
        if isinstance(node.func, ast.Name) and node.func.id in _OPEN_CALLS:
            target_arg = _get_open_target_arg(node)
            if target_arg is not None:
                doc_ref = _extract_doc_ref(target_arg, doc_vars, tmp_vars)
        elif (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "open"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in {"io", "codecs"}
        ):
            target_arg = _get_open_target_arg(node)
            if target_arg is not None:
                doc_ref = _extract_doc_ref(target_arg, doc_vars, tmp_vars)
        # <doc_ref>.read_text() / .read_bytes() / .open()
        elif isinstance(node.func, ast.Attribute) and node.func.attr in _READ_METHODS:
            doc_ref = _extract_doc_ref(node.func.value, doc_vars, tmp_vars)

        if doc_ref and node.lineno not in seen_lines:
            seen_lines.add(node.lineno)
            findings.append(
                DocReaderFinding(
                    file=rel_file,
                    test_name=test_name,
                    line=node.lineno,
                    doc_ref=doc_ref,
                )
            )
    return findings


def _is_ignored(rel_file: str, fname: str, ignore_globs: Sequence[str]) -> bool:
    if not ignore_globs:
        return False
    norm_rel = rel_file.replace("\\", "/")
    posix = PurePosixPath(norm_rel)
    for raw_pattern in ignore_globs:
        pattern = raw_pattern.replace("\\", "/")
        if fnmatch.fnmatch(norm_rel, pattern) or fnmatch.fnmatch(fname, pattern):
            return True
        try:
            if posix.match(pattern):
                return True
        except ValueError:
            continue
    return False


def _resolve_contained_test_root(repo_root: Path, test_root: str) -> tuple[Path | None, str | None]:
    """Validate that `test_root` is a relative path resolving inside `repo_root`."""
    raw = test_root.strip()
    if not raw:
        return None, f"invalid test root {test_root!r}: must be a non-empty relative path inside {repo_root}"
    p = Path(raw)
    if _is_anchored_path(raw) or _is_anchored_path(p):
        return None, f"test root {test_root!r} must be a relative path inside {repo_root}"
    try:
        resolved = resolve_path_strict_cycles(repo_root / p)
    except (OSError, RuntimeError) as exc:
        return None, f"test root {test_root!r} cannot be resolved: {exc}"
    if not resolved.is_relative_to(repo_root):
        return None, f"test root {test_root!r} resolves outside repository root {repo_root}"
    return resolved, None


def _match_language_adapter(fpath: Path, rel_posix: str) -> LanguageAdapter | None:
    """Return the first registered `LanguageAdapter` matching `fpath`, or `None`."""
    for adapter in ALL_LANGUAGE_ADAPTERS:
        if adapter.matches_file(fpath, rel_posix):
            return adapter
    return None


def scan_python_file_for_doc_readers(fpath: Path, rel_file: str) -> list[DocReaderFinding]:
    """Scan one Python test file via AST for reads of repository Markdown docs."""
    tree = ast.parse(read_regular_utf8_bounded(fpath), filename=str(fpath))
    module_doc_vars: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            ref = _extract_doc_ref(node.value, module_doc_vars)
            if ref:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        module_doc_vars[target.id] = ref

    findings: list[DocReaderFinding] = []
    for test_name, func_node in _iter_python_tests(tree):
        findings.extend(
            _scan_function_for_doc_readers(
                rel_file,
                test_name,
                func_node,
                module_doc_vars,
            )
        )
    return findings


def find_doc_reader_tests(
    repo_root: Path,
    test_roots: Sequence[str] = ("tests",),
    ignore_globs: Sequence[str] = (),
    *,
    parse_errors: list[str] | None = None,
) -> list[DocReaderFinding]:
    """Flag tests across all supported languages that read repo Markdown docs."""
    root = resolve_path_strict_cycles(Path(repo_root).expanduser())
    findings: list[DocReaderFinding] = []
    visited_files: set[str] = set()

    for test_root in test_roots:
        abs_root, err = _resolve_contained_test_root(root, test_root)
        if err is not None:
            if parse_errors is not None:
                parse_errors.append(err)
                continue
            raise ValueError(err)
        if abs_root is None or not abs_root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(abs_root):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                rel_file = fpath.relative_to(root).as_posix()
                if rel_file in visited_files:
                    continue
                visited_files.add(rel_file)
                if _is_ignored(rel_file, fname, ignore_globs):
                    continue
                if not _is_contained_regular_file(fpath, root):
                    continue
                adapter = _match_language_adapter(fpath, rel_file)
                if (
                    adapter is None
                    or adapter.doc_reader_mode == "non_file_io_dsl"
                    or adapter.check_doc_readers is None
                ):
                    continue
                try:
                    findings.extend(adapter.check_doc_readers(fpath, rel_file))
                except SyntaxError as exc:
                    if parse_errors is not None:
                        parse_errors.append(f"{rel_file}: {adapter.name} syntax error: {exc}")
                    continue
                except UnicodeDecodeError as exc:
                    if parse_errors is not None:
                        parse_errors.append(f"{rel_file}: unable to decode UTF-8: {exc}")
                    continue
                except OSError as exc:
                    if parse_errors is not None:
                        parse_errors.append(f"{rel_file}: unable to read file: {exc}")
                    continue
    return findings


def find_unsupported_language_test_files(
    repo_root: Path,
    test_roots: Sequence[str] = ("tests",),
    ignore_globs: Sequence[str] = (),
) -> list[str]:
    """Return sorted repo-relative paths of unsupported-language test files under `test_roots`."""
    root = resolve_path_strict_cycles(Path(repo_root).expanduser())
    found: list[str] = []
    visited: set[str] = set()

    for test_root in test_roots:
        abs_root, err = _resolve_contained_test_root(root, test_root)
        if err is not None or abs_root is None or not abs_root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(abs_root):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            for fname in sorted(filenames):
                if _is_python_test_file(fname) or _is_js_test_file(fname):
                    continue
                fpath = Path(dirpath) / fname
                rel_file = fpath.relative_to(root).as_posix()
                if rel_file in visited:
                    continue
                visited.add(rel_file)
                if _is_ignored(rel_file, fname, ignore_globs):
                    continue
                if not _is_contained_regular_file(fpath, root):
                    continue
                if not _is_unsupported_language_test_file(fpath, rel_file):
                    continue
                found.append(rel_file)
    return sorted(found)


def check_tests_parity(
    repo_root: Path,
    docs_tests_path: str | Path = "docs/tests.md",
    test_roots: Sequence[str] = ("tests",),
    check_doc_readers: bool = True,
    ignore_globs: Sequence[str] = (),
) -> TestParityReport:
    """Compare statically discovered tests across supported languages against `docs/tests.md`."""
    root = resolve_path_strict_cycles(Path(repo_root).expanduser())
    doc_raw = str(docs_tests_path)
    doc_path = Path(docs_tests_path).expanduser()
    if not _is_anchored_path(doc_raw) and not _is_anchored_path(doc_path):
        doc_path = root / doc_path

    report = TestParityReport()

    try:
        doc_path = assert_contained_path(doc_path, root, allow_symlinks=False)
    except ConfigError as exc:
        report.parse_errors.append(str(exc))
        doc_exists = False
    else:
        doc_exists = doc_path.is_file() or doc_path.is_dir()
        if not doc_exists:
            report.parse_errors.append(f"tests doc not found: {doc_path}")

    # 1. Validate test_roots and discover tests across all contained test_roots
    valid_test_roots: list[str] = []
    resolved_roots: list[Path] = []
    for test_root in test_roots:
        abs_root, err = _resolve_contained_test_root(root, test_root)
        if err is not None:
            report.parse_errors.append(err)
            continue
        assert abs_root is not None
        valid_test_roots.append(test_root)
        resolved_roots.append(abs_root)

    code_named_by_file: dict[str, list[str]] = {}
    dynamic_counts_by_file: dict[str, int] = {}
    unsupported_files: list[str] = []
    visited_files: set[str] = set()

    for abs_root in resolved_roots:
        if not abs_root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(abs_root):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                rel_file = fpath.relative_to(root).as_posix()
                if rel_file in visited_files:
                    continue
                visited_files.add(rel_file)
                if _is_ignored(rel_file, fname, ignore_globs):
                    continue
                if not _is_contained_regular_file(fpath, root):
                    continue
                if _is_python_test_file(fname):
                    try:
                        tests = discover_python_tests(fpath)
                    except SyntaxError as exc:
                        report.parse_errors.append(f"{rel_file}: Python syntax error: {exc}")
                        continue
                    except UnicodeDecodeError as exc:
                        report.parse_errors.append(f"{rel_file}: unable to decode UTF-8: {exc}")
                        continue
                    except OSError as exc:
                        report.parse_errors.append(f"{rel_file}: unable to read file: {exc}")
                        continue
                    if tests:
                        code_named_by_file[rel_file] = list(tests)
                elif _is_js_test_file(fname):
                    try:
                        js_file = discover_js_tests(fpath)
                    except UnicodeDecodeError as exc:
                        report.parse_errors.append(f"{rel_file}: unable to decode UTF-8: {exc}")
                        continue
                    except OSError as exc:
                        report.parse_errors.append(f"{rel_file}: unable to read file: {exc}")
                        continue
                    if js_file.literal_tests:
                        code_named_by_file[rel_file] = list(js_file.literal_tests)
                    if js_file.dynamic_count:
                        dynamic_counts_by_file[rel_file] = js_file.dynamic_count
                else:
                    adapter = _match_extra_language_adapter(fpath, rel_file)
                    if adapter is not None:
                        try:
                            discovered = adapter.discover(fpath)
                        except UnicodeDecodeError as exc:
                            report.parse_errors.append(f"{rel_file}: unable to decode UTF-8: {exc}")
                            continue
                        except OSError as exc:
                            report.parse_errors.append(f"{rel_file}: unable to read file: {exc}")
                            continue
                        if discovered.parse_error:
                            report.parse_errors.append(f"{rel_file}: {discovered.parse_error}")
                            continue
                        if discovered.literal_tests:
                            code_named_by_file[rel_file] = list(discovered.literal_tests)
                        if discovered.dynamic_count:
                            dynamic_counts_by_file[rel_file] = discovered.dynamic_count
                    elif UNSUPPORTED_TEST_FILE_RE.search(fname):
                        unsupported_files.append(rel_file)

    report.unsupported_test_files = sorted(unsupported_files)

    # 2. Parse docs/tests.md or all *.md files inside a docs/tests/ directory (when present)
    doc_entries: list[DocTestEntry] = []
    if doc_exists:
        multi_doc = doc_path.is_dir()
        for df in _collect_tests_doc_files(doc_path, root):
            rel_doc = df.relative_to(root).as_posix() if multi_doc else ""
            try:
                doc_entries.extend(parse_tests_doc(df, source_doc=rel_doc))
            except UnicodeDecodeError as exc:
                report.parse_errors.append(f"{df}: unable to decode UTF-8: {exc}")
            except OSError as exc:
                report.parse_errors.append(f"{df}: unable to read file: {exc}")
    report.documented_count = len(doc_entries)

    doc_named_by_file: dict[str, dict[str, tuple[int, str]]] = defaultdict(dict)
    doc_descriptive_by_file: dict[str, list[DocTestEntry]] = defaultdict(list)

    for entry in doc_entries:
        if entry.is_descriptive:
            doc_descriptive_by_file[entry.file].append(entry)
            continue
        existing = doc_named_by_file[entry.file].get(entry.name)
        if existing is not None:
            existing_line, existing_doc = existing
            if existing_doc and entry.source_doc and existing_doc != entry.source_doc:
                report.duplicates.append(
                    f"{entry.file}::{entry.name} "
                    f"({existing_doc}:{existing_line} and {entry.source_doc}:{entry.line})"
                )
            else:
                report.duplicates.append(
                    f"{entry.file}::{entry.name} (lines {existing_line} and {entry.line})"
                )
        else:
            doc_named_by_file[entry.file][entry.name] = (entry.line, entry.source_doc)

    # 3. Compare named tests per file
    report.discovered_by_file = {k: list(v) for k, v in sorted(code_named_by_file.items())}
    report.discovered_count = sum(len(v) for v in code_named_by_file.values()) + sum(
        dynamic_counts_by_file.values()
    )

    unmatched_code: list[tuple[str, str]] = []
    unmatched_doc: list[tuple[str, str, int]] = []

    all_files = sorted(
        set(code_named_by_file)
        | set(doc_named_by_file)
        | set(dynamic_counts_by_file)
        | set(doc_descriptive_by_file)
    )

    for rel_file in all_files:
        code_names = code_named_by_file.get(rel_file, [])
        doc_map = doc_named_by_file.get(rel_file, {})

        code_set = set(code_names)
        for name in code_names:
            if name not in doc_map:
                unmatched_code.append((rel_file, name))
        for name, (line_no, _src_doc) in doc_map.items():
            if name not in code_set:
                unmatched_doc.append((rel_file, name, line_no))

        # Dynamic test registrations (e.g., JS/TS loops, Catch2 TEST_CASE(var), Pest PHP) vs descriptive bullets
        dyn_count = dynamic_counts_by_file.get(rel_file, 0)
        desc_entries = doc_descriptive_by_file.get(rel_file, [])

        if dyn_count > len(desc_entries):
            deficit = dyn_count - len(desc_entries)
            for idx in range(deficit):
                suffix = f" #{idx + 1}" if deficit > 1 else ""
                report.missing.append(f"{rel_file}::<dynamic test registration{suffix}>")
        elif len(desc_entries) > dyn_count:
            for extra_entry in desc_entries[dyn_count:]:
                report.extra.append(
                    f"{rel_file}::{extra_entry.name} (line {extra_entry.line})"
                )

    # 4. Pair unmatched code vs unmatched doc entries into wrong_section
    unmatched_doc_by_name: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for d_file, d_name, d_line in unmatched_doc:
        unmatched_doc_by_name[d_name].append((d_file, d_line))

    matched_doc_keys: set[tuple[str, str, int]] = set()
    for c_file, c_name in unmatched_code:
        candidates = unmatched_doc_by_name.get(c_name)
        if candidates:
            d_file, d_line = candidates.pop(0)
            matched_doc_keys.add((d_file, c_name, d_line))
            report.wrong_section.append(
                WrongSectionEntry(
                    name=c_name,
                    actual_file=c_file,
                    documented_file=d_file,
                    doc_line=d_line,
                )
            )
        else:
            report.missing.append(f"{c_file}::{c_name}")

    for d_file, d_name, d_line in unmatched_doc:
        if (d_file, d_name, d_line) not in matched_doc_keys:
            report.extra.append(f"{d_file}::{d_name} (line {d_line})")

    if check_doc_readers:
        report.doc_readers = find_doc_reader_tests(
            root,
            test_roots=valid_test_roots,
            ignore_globs=ignore_globs,
        )

    return report


def group_missing_tests_by_file(report: TestParityReport) -> dict[str, list[str]]:
    """Group `report.missing` by sorted relative file path, preserving exact source-file test order."""
    raw_by_file: dict[str, list[str]] = defaultdict(list)
    for item in report.missing:
        if "::" not in item:
            continue
        rel_file, name = item.split("::", 1)
        raw_by_file[rel_file].append(name)

    grouped: dict[str, list[str]] = {}
    for rel_file in sorted(raw_by_file):
        missing_names = raw_by_file[rel_file]
        source_order = report.discovered_by_file.get(rel_file, [])
        if source_order:
            missing_counts = Counter(missing_names)
            ordered: list[str] = []
            for src_name in source_order:
                if missing_counts[src_name] > 0:
                    ordered.append(src_name)
                    missing_counts[src_name] -= 1
            for name in missing_names:
                if missing_counts[name] > 0:
                    ordered.append(name)
                    missing_counts[name] -= 1
            grouped[rel_file] = ordered
        else:
            grouped[rel_file] = list(missing_names)
    return grouped


def _sanitize_stub_text(text: str) -> str:
    """Collapse all line-break characters to spaces and strip disallowed C0/C1/BiDi controls."""
    cleaned = _STUB_LINE_BREAK_RE.sub(" ", text)
    return _STUB_DISALLOWED_CTRL_RE.sub("", cleaned)


def _format_stub_bullet(name: str) -> str:
    if _DYNAMIC_MISSING_RE.fullmatch(name):
        return "- dynamic test registration: Describe behavior protected."
    safe_name = _sanitize_stub_text(name)
    if _SIMPLE_STUB_IDENT_RE.fullmatch(safe_name) and "::" not in safe_name:
        return f"- `{safe_name}`: Describe behavior protected."
    escaped = safe_name.replace("\\", "\\\\").replace('"', '\\"')
    if "`" in escaped:
        return f'- "{escaped}": Describe behavior protected.'
    return f'- `"{escaped}"`: Describe behavior protected.'


def render_missing_test_stubs(report: TestParityReport) -> str:
    """Render ready-to-paste `docs/tests.md` stub bullets for missing tests in source order."""
    missing_by_file = group_missing_tests_by_file(report)
    if not missing_by_file:
        return ""
    blocks: list[str] = []
    for rel_file, names in missing_by_file.items():
        safe_file = _sanitize_stub_text(rel_file).strip()
        lines = [f"### {safe_file}", ""]
        for name in names:
            lines.append(_format_stub_bullet(name))
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks) + "\n"
