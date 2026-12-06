"""Static Terraform / OpenTofu (`*.tftest.hcl`, `*.tftest.json`, `*.tofutest.*`) test discovery."""

from __future__ import annotations

import json
from pathlib import Path
import re

from stewardkit.test_parsers._c_family import DiscoveredFileTests, Token

_TERRAFORM_TEST_FILE_RE = re.compile(r"\.(?:tf|tofu)test\.(?:hcl|json)$", re.IGNORECASE)
_HEREDOC_MARKER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")

_HCL_SIMPLE_ESCAPES = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    '"': '"',
    "\\": "\\",
}


def is_terraform_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches Terraform/OpenTofu test naming (`*.tftest.{hcl,json}`, `*.tofutest.{hcl,json}`)."""
    del rel_posix
    return bool(_TERRAFORM_TEST_FILE_RE.search(path.name))


def _decode_unicode_escape(source: str, start: int, width: int) -> tuple[str, int] | None:
    """Decode `\\uXXXX` or `\\UXXXXXXXX` if valid hex; return `(char, next_pos)` or `None`."""
    end = start + width
    if end > len(source):
        return None
    hex_digits = source[start:end]
    try:
        codepoint = int(hex_digits, 16)
    except ValueError:
        return None
    if codepoint > 0x10FFFF or (0xD800 <= codepoint <= 0xDFFF):
        return None
    return chr(codepoint), end


def _try_scan_hcl_heredoc(source: str, start: int) -> tuple[int, int] | None:
    """Match an HCL2 `<<MARKER` or `<<-MARKER` heredoc; return `(end_pos, added_newlines)` or `None`."""
    n = len(source)
    if start + 2 >= n or source[start : start + 2] != "<<":
        return None
    p = start + 2
    indented = False
    if p < n and source[p] == "-":
        indented = True
        p += 1
    match = _HEREDOC_MARKER_RE.match(source, p)
    if match is None:
        return None
    marker = match.group(0)
    p = match.end()
    if p < n and source[p] == "\r":
        p += 1
    if p >= n or source[p] != "\n":
        return None

    newlines = 1
    pos = p + 1
    while pos < n:
        nl = source.find("\n", pos)
        if nl == -1:
            return n, newlines
        line_body = source[pos:nl].rstrip("\r")
        newlines += 1
        check = line_body.lstrip(" \t") if indented else line_body
        if check == marker:
            return nl + 1, newlines
        pos = nl + 1
    return n, newlines


def _scan_hcl_template_expr(source: str, start: int) -> tuple[int, int]:
    """Scan inside an HCL2 `${...}` interpolation or `%{...}` directive until matching `}`."""
    n = len(source)
    j = start
    depth = 1
    newlines = 0

    while j < n and depth > 0:
        c = source[j]
        if c == "\n":
            newlines += 1
            j += 1
            continue
        if c == "#":
            nl = source.find("\n", j + 1)
            if nl == -1:
                return n, newlines
            newlines += 1
            j = nl + 1
            continue
        if c == "/" and j + 1 < n and source[j + 1] == "/":
            nl = source.find("\n", j + 2)
            if nl == -1:
                return n, newlines
            newlines += 1
            j = nl + 1
            continue
        if c == "/" and j + 1 < n and source[j + 1] == "*":
            end = source.find("*/", j + 2)
            if end == -1:
                newlines += source.count("\n", j + 2)
                return n, newlines
            newlines += source.count("\n", j + 2, end)
            j = end + 2
            continue
        if c == '"':
            j, _val, _dyn, added = _scan_hcl_string(source, j)
            newlines += added
            continue
        if c == "<" and j + 1 < n and source[j + 1] == "<":
            heredoc = _try_scan_hcl_heredoc(source, j)
            if heredoc is not None:
                j, added = heredoc
                newlines += added
                continue
        if c == "{":
            depth += 1
            j += 1
            continue
        if c == "}":
            depth -= 1
            j += 1
            continue
        j += 1

    return j, newlines


def _scan_hcl_string(source: str, start: int) -> tuple[int, str, bool, int]:
    """Scan an HCL2 double-quoted string with escapes, `$${`/`%%{`, and `${...}`/`%{...}` templates."""
    n = len(source)
    j = start + 1
    newlines = 0
    is_dynamic = False
    out: list[str] = []

    while j < n:
        c = source[j]
        if c == '"':
            return j + 1, "".join(out), is_dynamic, newlines
        if c == "\\":
            if j + 1 >= n:
                return n, "".join(out), is_dynamic, newlines
            nxt = source[j + 1]
            if nxt in _HCL_SIMPLE_ESCAPES:
                out.append(_HCL_SIMPLE_ESCAPES[nxt])
                j += 2
                continue
            if nxt == "u":
                decoded = _decode_unicode_escape(source, j + 2, 4)
                if decoded is not None:
                    ch, j = decoded
                    out.append(ch)
                    continue
            if nxt == "U":
                decoded = _decode_unicode_escape(source, j + 2, 8)
                if decoded is not None:
                    ch, j = decoded
                    out.append(ch)
                    continue
            if nxt == "\n":
                newlines += 1
            out.append(nxt)
            j += 2
            continue
        # Escaped template sequences `$${` -> `${` and `%%{` -> `%{`
        if c in {"$", "%"} and j + 2 < n and source[j + 1] == c and source[j + 2] == "{":
            out.append(f"{c}{{")
            j += 3
            continue
        # Template interpolation `${...}` or directive `%{...}`
        if c in {"$", "%"} and j + 1 < n and source[j + 1] == "{":
            is_dynamic = True
            j, added = _scan_hcl_template_expr(source, j + 2)
            newlines += added
            continue
        if c == "\n":
            newlines += 1
        out.append(c)
        j += 1

    return n, "".join(out), is_dynamic, newlines


def _tokenize_hcl(source: str) -> list[Token]:
    """Pure-stdlib HCL2 lexer handling `#`, `//`, `/* */`, strings, templates, and heredocs."""
    tokens: list[Token] = []
    i = 0
    n = len(source)
    line = 1

    while i < n:
        ch = source[i]

        if ch in {" ", "\t", "\r"}:
            i += 1
            continue
        if ch == "\n":
            line += 1
            i += 1
            continue

        # `#` line comment
        if ch == "#":
            nl = source.find("\n", i + 1)
            if nl == -1:
                break
            line += 1
            i = nl + 1
            continue

        # `//` line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            nl = source.find("\n", i + 2)
            if nl == -1:
                break
            line += 1
            i = nl + 1
            continue

        # `/* ... */` non-nested block comment
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            end = source.find("*/", i + 2)
            if end == -1:
                line += source.count("\n", i + 2)
                break
            line += source.count("\n", i + 2, end)
            i = end + 2
            continue

        # Heredoc `<<MARKER` / `<<-MARKER`
        if ch == "<" and i + 1 < n and source[i + 1] == "<":
            heredoc = _try_scan_hcl_heredoc(source, i)
            if heredoc is not None:
                end_pos, added = heredoc
                tokens.append(Token("HEREDOC", "", line))
                line += added
                i = end_pos
                continue

        # Double-quoted string literal (with HCL2 template interpolation support)
        if ch == '"':
            end_pos, val, is_dynamic, added = _scan_hcl_string(source, i)
            kind = "TEMPLATE_DYNAMIC" if is_dynamic else "STRING"
            tokens.append(Token(kind, val, line))
            line += added
            i = end_pos
            continue

        # HCL2 identifier (`[A-Za-z_][A-Za-z0-9_-]*`)
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] in {"_", "-"}):
                j += 1
            tokens.append(Token("IDENT", source[i:j], line))
            i = j
            continue

        # Number
        if ch.isdigit():
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "."):
                j += 1
            tokens.append(Token("NUMBER", source[i:j], line))
            i = j
            continue

        tokens.append(Token("PUNCT", ch, line))
        i += 1

    return tokens


def _discover_terraform_json(source: str) -> DiscoveredFileTests:
    """Extract top-level `run` block names from a `.tftest.json` / `.tofutest.json` file."""
    try:
        data = json.loads(source)
    except json.JSONDecodeError as exc:
        return DiscoveredFileTests(literal_tests=[], parse_error=f"invalid JSON: {exc.msg}")

    if not isinstance(data, dict):
        return DiscoveredFileTests(literal_tests=[])

    run_block = data.get("run")
    found: list[str] = []
    if isinstance(run_block, dict):
        for key in run_block:
            if isinstance(key, str) and key:
                found.append(key)
    elif isinstance(run_block, list):
        for item in run_block:
            if isinstance(item, dict):
                for key in item:
                    if isinstance(key, str) and key:
                        found.append(key)

    return DiscoveredFileTests(literal_tests=found)


def _discover_terraform_hcl(source: str) -> DiscoveredFileTests:
    """Extract top-level `run <label> { ... }` block names from an HCL2 test file."""
    tokens = _tokenize_hcl(source)
    total = len(tokens)
    found: list[str] = []

    brace_depth = 0
    bracket_depth = 0
    paren_depth = 0

    i = 0
    while i < total:
        tk = tokens[i]

        if brace_depth == 0 and bracket_depth == 0 and paren_depth == 0:
            at_block_start = (
                i == 0
                or tokens[i - 1].line < tk.line
                or (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value == "}")
            )
            if (
                at_block_start
                and tk.kind == "IDENT"
                and tk.value == "run"
                and i + 2 < total
                and tokens[i + 1].line == tk.line
                and tokens[i + 1].kind in {"STRING", "IDENT"}
                and tokens[i + 1].value
                and tokens[i + 2].line == tk.line
                and tokens[i + 2].kind == "PUNCT"
                and tokens[i + 2].value == "{"
            ):
                found.append(tokens[i + 1].value)
                brace_depth += 1
                i += 3
                continue

        if tk.kind == "PUNCT":
            if tk.value == "{":
                brace_depth += 1
            elif tk.value == "}":
                brace_depth = max(0, brace_depth - 1)
            elif tk.value == "[":
                bracket_depth += 1
            elif tk.value == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif tk.value == "(":
                paren_depth += 1
            elif tk.value == ")":
                paren_depth = max(0, paren_depth - 1)

        i += 1

    return DiscoveredFileTests(literal_tests=found)


def discover_terraform_tests(path: Path) -> DiscoveredFileTests:
    """Discover top-level `run` blocks in Terraform/OpenTofu `.tftest`/`.tofutest` HCL or JSON files."""
    source = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".json":
        return _discover_terraform_json(source)
    return _discover_terraform_hcl(source)
