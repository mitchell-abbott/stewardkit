"""Static OPA / Rego (`*_test.rego`) test discovery."""

from __future__ import annotations

from pathlib import Path
import re

from stewardkit.test_parsers._c_family import DiscoveredFileTests, Token

_REGO_TEST_FILE_RE = re.compile(r"_test\.rego$", re.IGNORECASE)
_REGO_TWO_CHAR_OPS = frozenset({":=", "==", "!=", "<=", ">="})
_REGO_CONT_KEYWORDS = frozenset(
    {
        "default",
        "package",
        "import",
        "if",
        "else",
        "with",
        "as",
        "not",
        "some",
        "in",
        "contains",
        "every",
    }
)
_REGO_CONT_PUNCT = frozenset({"=", "<", ">", "+", "-", "*", "/", "%", "&", "|", ",", "."})


def is_rego_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches OPA/Rego test file naming (`*_test.rego`, case-insensitive)."""
    del rel_posix
    return bool(_REGO_TEST_FILE_RE.search(path.name))


def _scan_rego_double_string(source: str, start: int) -> tuple[int, str, int]:
    """Scan a Rego `"..."` double-quoted string with backslash escapes."""
    n = len(source)
    j = start + 1
    newlines = 0
    out: list[str] = []
    while j < n:
        c = source[j]
        if c == "\\" and j + 1 < n:
            if source[j + 1] == "\n":
                newlines += 1
            out.append(source[j + 1])
            j += 2
            continue
        if c == '"':
            return j + 1, "".join(out), newlines
        if c == "\n":
            newlines += 1
        out.append(c)
        j += 1
    return n, "".join(out), newlines


def _scan_rego_raw_string(source: str, start: int) -> tuple[int, str, int]:
    """Scan a Rego raw backtick string (multiline, no backslash escapes)."""
    n = len(source)
    end = source.find("`", start + 1)
    if end == -1:
        body = source[start + 1 :]
        return n, body, body.count("\n")
    body = source[start + 1 : end]
    return end + 1, body, body.count("\n")


def _scan_rego_interp_expr(source: str, start: int) -> tuple[int, int]:
    """Scan inside a Rego v1.9+ `$"...{expr}..."` or `$`...{expr}...`` interpolation until balanced `}`."""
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
        if c == "$" and j + 1 < n and source[j + 1] in {'"', "`"}:
            j, added = _scan_rego_template_string(source, j, raw=(source[j + 1] == "`"))
            newlines += added
            continue
        if c == '"':
            j, _val, added = _scan_rego_double_string(source, j)
            newlines += added
            continue
        if c == "`":
            j, _val, added = _scan_rego_raw_string(source, j)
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


def _scan_rego_template_string(source: str, start: int, *, raw: bool) -> tuple[int, int]:
    """Scan a Rego v1.9+ template string (`$"..."` or `` $`...` ``) with `\\{` escapes and `{...}`."""
    n = len(source)
    delim = "`" if raw else '"'
    j = start + 2
    newlines = 0

    while j < n:
        c = source[j]
        if raw:
            if c == "\\" and j + 1 < n and source[j + 1] == "{":
                j += 2
                continue
        elif c == "\\" and j + 1 < n:
            if source[j + 1] == "\n":
                newlines += 1
            j += 2
            continue
        if c == delim:
            return j + 1, newlines
        if c == "{":
            j, added = _scan_rego_interp_expr(source, j + 1)
            newlines += added
            continue
        if c == "\n":
            newlines += 1
        j += 1

    return n, newlines


def _tokenize_rego(source: str) -> list[Token]:
    """Pure-stdlib Rego lexer handling `#` comments, `"..."`, `` `...` ``, `$"..."`, `` $`...` ``, and `:=`."""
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

        # `#` line comment (only `#` is a comment in Rego; `//` is not)
        if ch == "#":
            nl = source.find("\n", i + 1)
            if nl == -1:
                break
            line += 1
            i = nl + 1
            continue

        # Template string `$"..."` or `` $`...` `` (OPA v1.9+)
        if ch == "$" and i + 1 < n and source[i + 1] in {'"', "`"}:
            end_pos, added = _scan_rego_template_string(source, i, raw=(source[i + 1] == "`"))
            tokens.append(Token("TEMPLATE_DYNAMIC", "", line))
            line += added
            i = end_pos
            continue

        # Double-quoted string `"..."`
        if ch == '"':
            end_pos, val, added = _scan_rego_double_string(source, i)
            tokens.append(Token("STRING", val, line))
            line += added
            i = end_pos
            continue

        # Raw backtick string `` `...` ``
        if ch == "`":
            end_pos, val, added = _scan_rego_raw_string(source, i)
            tokens.append(Token("RAW_STRING", val, line))
            line += added
            i = end_pos
            continue

        # Two-character operators (`:=`, `==`, `!=`, `<=`, `>=`)
        if i + 1 < n and source[i : i + 2] in _REGO_TWO_CHAR_OPS:
            tokens.append(Token("OP", source[i : i + 2], line))
            i += 2
            continue

        # Identifier
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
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


def discover_rego_tests(path: Path) -> DiscoveredFileTests:
    """Extract top-level zero-argument `test_*` complete rules from a Rego test file."""
    source = path.read_text(encoding="utf-8-sig")
    tokens = _tokenize_rego(source)
    total = len(tokens)

    found: list[str] = []
    seen: set[str] = set()
    brace_depth = 0
    paren_depth = 0
    bracket_depth = 0

    i = 0
    while i < total:
        tk = tokens[i]

        if brace_depth == 0 and paren_depth == 0 and bracket_depth == 0:
            prev = tokens[i - 1] if i > 0 else None
            prev_continues_expr = prev is not None and (
                prev.kind == "OP"
                or (prev.kind == "IDENT" and prev.value in _REGO_CONT_KEYWORDS)
                or (prev.kind == "PUNCT" and prev.value in _REGO_CONT_PUNCT)
            )
            at_line_start = (
                prev is None
                or prev.line < tk.line
                or (prev.kind == "PUNCT" and prev.value == ";")
            ) and not prev_continues_expr
            if (
                at_line_start
                and tk.kind == "IDENT"
                and tk.value.startswith("test_")
                and i + 1 < total
            ):
                nxt = tokens[i + 1]
                is_complete_rule = (
                    (nxt.kind == "PUNCT" and nxt.value in {"{", "="})
                    or (nxt.kind == "IDENT" and nxt.value == "if")
                    or (nxt.kind == "OP" and nxt.value == ":=")
                )
                if is_complete_rule and tk.value not in seen:
                    seen.add(tk.value)
                    found.append(tk.value)

        if tk.kind == "PUNCT":
            if tk.value == "{":
                brace_depth += 1
            elif tk.value == "}":
                brace_depth = max(0, brace_depth - 1)
            elif tk.value == "(":
                paren_depth += 1
            elif tk.value == ")":
                paren_depth = max(0, paren_depth - 1)
            elif tk.value == "[":
                bracket_depth += 1
            elif tk.value == "]":
                bracket_depth = max(0, bracket_depth - 1)

        i += 1

    return DiscoveredFileTests(literal_tests=found)
