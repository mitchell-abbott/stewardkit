"""Static VB.NET (xUnit, NUnit, MSTest) test discovery."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
import re

from stewardkit.test_parsers._c_family import DiscoveredFileTests, Token, skip_balanced

_VBNET_TEST_FILE_RE = re.compile(r"Tests?\.vb$", re.IGNORECASE)

_VB_PREPROC_DIRECTIVES = frozenset(
    {"if", "elseif", "else", "end", "region", "const", "externalsource", "disable", "enable"}
)
_VB_TEST_ATTRS = frozenset(
    {
        "fact",
        "theory",
        "test",
        "testcase",
        "testcasesource",
        "testmethod",
        "datatestmethod",
    }
)
_VB_TYPE_KEYWORDS = frozenset({"class", "module", "structure"})
_VB_BODY_KEYWORDS = frozenset({"sub", "function", "property", "operator"})
_VB_NO_BODY_MODIFIERS = frozenset({"mustoverride", "declare", "delegate"})
_VB_METHOD_MODIFIERS = frozenset(
    {
        "public",
        "private",
        "protected",
        "friend",
        "shared",
        "overloads",
        "overrides",
        "overridable",
        "notoverridable",
        "mustoverride",
        "async",
        "iterator",
        "partial",
        "readonly",
        "writeonly",
        "shadows",
        "default",
        "declare",
        "delegate",
        "ansi",
        "unicode",
        "auto",
    }
)


def is_vbnet_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches VB.NET test naming (`*Test.vb`, `*Tests.vb`, case-insensitive)."""
    del rel_posix
    return bool(_VBNET_TEST_FILE_RE.search(path.name))


def _scan_vb_double_quote(source: str, start: int) -> tuple[int, str, int]:
    """Scan VB.NET `"..."` string literal (doubled `""` escapes, multiline VB 14+ supported)."""
    n = len(source)
    j = start + 1
    newlines = 0
    out: list[str] = []
    while j < n:
        c = source[j]
        if c == '"':
            if j + 1 < n and source[j + 1] == '"':
                out.append('"')
                j += 2
                continue
            j += 1
            # Optional VB char literal suffix `"x"c` / `"x"C`
            if (
                len(out) == 1
                and j < n
                and source[j] in {"c", "C"}
                and (j + 1 == n or not (source[j + 1].isalnum() or source[j + 1] == "_"))
            ):
                j += 1
            return j, "".join(out), newlines
        if c == "\n":
            newlines += 1
        out.append(c)
        j += 1
    return n, "".join(out), newlines


def _scan_vb_interp_expr(source: str, start: int) -> tuple[int, int]:
    """Scan inside a VB.NET `$"...{expr[:format]}..."` interpolation until balanced `}`."""
    n = len(source)
    j = start
    depth = 1
    paren_depth = 0
    in_format_spec = False
    newlines = 0

    while j < n and depth > 0:
        c = source[j]
        if in_format_spec:
            if c == "}":
                return j + 1, newlines
            if c == '"':
                if j + 1 < n and source[j + 1] == '"':
                    j += 2
                    continue
                # Unclosed format spec hits the enclosing string terminator; stop without consuming `"`
                return j, newlines
            if c == "\n":
                newlines += 1
            j += 1
            continue

        if c == "\n":
            newlines += 1
            j += 1
            continue
        if c == "'":
            nl = source.find("\n", j + 1)
            if nl == -1:
                return n, newlines
            newlines += 1
            j = nl + 1
            continue
        if c == "$" and j + 1 < n and source[j + 1] == '"':
            j, _val, added = _scan_vb_interpolated_string(source, j)
            newlines += added
            continue
        if c == '"':
            j, _val, added = _scan_vb_double_quote(source, j)
            newlines += added
            continue
        if c == "[":
            end_br = source.find("]", j + 1)
            nl = source.find("\n", j + 1)
            if end_br != -1 and (nl == -1 or end_br < nl):
                j = end_br + 1
                continue
        if c == "#":
            end_dt = source.find("#", j + 1)
            nl = source.find("\n", j + 1)
            if end_dt != -1 and (nl == -1 or end_dt < nl):
                j = end_dt + 1
                continue
        if c == "(":
            paren_depth += 1
            j += 1
            continue
        if c == ")":
            paren_depth = max(0, paren_depth - 1)
            j += 1
            continue
        if depth == 1 and paren_depth == 0 and c == ":" and (j + 1 >= n or source[j + 1] != "="):
            in_format_spec = True
            j += 1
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


def _scan_vb_interpolated_string(source: str, start: int) -> tuple[int, str, int]:
    """Scan VB.NET `$"..."` interpolated string with `""`, `{{`, `}}`, and nested `{...}` handling."""
    n = len(source)
    j = start + 2
    newlines = 0
    while j < n:
        c = source[j]
        if c == '"':
            if j + 1 < n and source[j + 1] == '"':
                j += 2
                continue
            return j + 1, source[start + 2 : j], newlines
        if c == "{":
            if j + 1 < n and source[j + 1] == "{":
                j += 2
                continue
            j, added = _scan_vb_interp_expr(source, j + 1)
            newlines += added
            continue
        if c == "}" and j + 1 < n and source[j + 1] == "}":
            j += 2
            continue
        if c == "\n":
            newlines += 1
        j += 1
    return n, source[start + 2 :], newlines


def _is_vb_line_continuation(source: str, underscore_pos: int) -> int | None:
    """If `_` at `underscore_pos` is a VB line continuation (` _\\r?\\n`), return index after `\\n`."""
    if underscore_pos == 0 or source[underscore_pos - 1] not in {" ", "\t"}:
        return None
    n = len(source)
    p = underscore_pos + 1
    while p < n and source[p] in {" ", "\t", "\r"}:
        p += 1
    if p < n and source[p] == "\n":
        return p + 1
    return None


def _is_vb_preproc_line(source: str, hash_pos: int) -> bool:
    """Return True if `#` at `hash_pos` begins a VB.NET preprocessor directive line."""
    line_start = source.rfind("\n", 0, hash_pos) + 1
    if not all(c in {" ", "\t"} for c in source[line_start:hash_pos]):
        return False
    n = len(source)
    p = hash_pos + 1
    while p < n and source[p] in {" ", "\t"}:
        p += 1
    word_start = p
    while p < n and source[p].isalpha():
        p += 1
    return source[word_start:p].lower() in _VB_PREPROC_DIRECTIVES


def _tokenize_vbnet(source: str) -> list[Token]:
    """Pure-stdlib VB.NET lexer handling `'`, `REM`, strings, `$"..."`, `#...#`, `[ident]`, and ` _` continuations."""
    tokens: list[Token] = []
    i = 0
    n = len(source)
    line = 1

    while i < n:
        ch = source[i]

        if ch == "\n":
            tokens.append(Token("NEWLINE", "\n", line))
            line += 1
            i += 1
            continue

        if ch in {" ", "\t", "\r"}:
            i += 1
            continue

        # VB line continuation ` _\r?\n` (joins physical lines into one logical line)
        if ch == "_":
            after_cont = _is_vb_line_continuation(source, i)
            if after_cont is not None:
                line += 1
                i = after_cont
                continue

        # Single-quote comment `'` / `'''` (leave `\n` so logical newline is emitted)
        if ch == "'":
            nl = source.find("\n", i + 1)
            if nl == -1:
                break
            i = nl
            continue

        # Preprocessor directive `#If`, `#Region`, `#End`, `#Const`, etc., vs date literal `#1/1/2026#`
        if ch == "#":
            if _is_vb_preproc_line(source, i):
                nl = source.find("\n", i + 1)
                if nl == -1:
                    break
                i = nl
                continue
            end_dt = source.find("#", i + 1)
            nl = source.find("\n", i + 1)
            if end_dt != -1 and (nl == -1 or end_dt < nl):
                tokens.append(Token("DATE", source[i : end_dt + 1], line))
                i = end_dt + 1
                continue
            tokens.append(Token("PUNCT", "#", line))
            i += 1
            continue

        # Interpolated string `$"..."`
        if ch == "$" and i + 1 < n and source[i + 1] == '"':
            end_pos, raw_body, added = _scan_vb_interpolated_string(source, i)
            tokens.append(Token("TEMPLATE_DYNAMIC", raw_body, line))
            line += added
            i = end_pos
            continue

        # Double-quoted string `"..."`
        if ch == '"':
            end_pos, val, added = _scan_vb_double_quote(source, i)
            tokens.append(Token("STRING", val, line))
            line += added
            i = end_pos
            continue

        # Bracket-escaped identifier `[End]`, `[Class]`, `[Sub]`
        if ch == "[":
            end_br = source.find("]", i + 1)
            nl = source.find("\n", i + 1)
            if end_br != -1 and (nl == -1 or end_br < nl):
                tokens.append(Token("BRACKET_IDENT", source[i + 1 : end_br], line))
                i = end_br + 1
                continue
            tokens.append(Token("PUNCT", "[", line))
            i += 1
            continue

        # Identifier or statement-start `REM` comment
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            ident = source[i:j]
            if ident.lower() == "rem" and (j == n or source[j].isspace()):
                at_stmt = (
                    not tokens
                    or tokens[-1].kind == "NEWLINE"
                    or (tokens[-1].kind == "PUNCT" and tokens[-1].value == ":")
                )
                if at_stmt:
                    nl = source.find("\n", j)
                    if nl == -1:
                        break
                    i = nl
                    continue
            tokens.append(Token("IDENT", ident, line))
            i = j
            continue

        # Number
        if ch.isdigit():
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] in {".", "_"}):
                j += 1
            tokens.append(Token("NUMBER", source[i:j], line))
            i = j
            continue

        tokens.append(Token("PUNCT", ch, line))
        i += 1

    return tokens


def _is_vb_test_attr_name(name: str) -> bool:
    low = name.lower()
    if low in _VB_TEST_ATTRS:
        return True
    if low.endswith("attribute") and low[: -len("attribute")] in _VB_TEST_ATTRS:
        return True
    return False


def _skip_vb_attr_block(tokens: Sequence[Token], open_idx: int) -> int | None:
    """Return token index immediately after matching `>` of a VB.NET `<...>` attribute block."""
    total = len(tokens)
    if open_idx >= total or tokens[open_idx].kind != "PUNCT" or tokens[open_idx].value != "<":
        return None
    pos = open_idx + 1
    paren_depth = 0
    while pos < total:
        tk = tokens[pos]
        if tk.kind == "NEWLINE" and paren_depth == 0:
            # VB.NET implicit line continuation inside `<...>` is legal after `<`, `,`, `.`, `:`, or before `>`
            p_back = pos - 1
            while p_back > open_idx and tokens[p_back].kind == "NEWLINE":
                p_back -= 1
            prev_non_nl = tokens[p_back]

            p_fwd = pos + 1
            while p_fwd < total and tokens[p_fwd].kind == "NEWLINE":
                p_fwd += 1
            next_non_nl = tokens[p_fwd] if p_fwd < total else None

            if (prev_non_nl.kind == "PUNCT" and prev_non_nl.value in {"<", ",", ".", ":"}) or (
                next_non_nl is not None and next_non_nl.kind == "PUNCT" and next_non_nl.value == ">"
            ):
                pos = p_fwd
                continue
            return None
        if tk.kind == "PUNCT":
            if tk.value == "(":
                paren_depth += 1
            elif tk.value == ")":
                if paren_depth == 0:
                    return None
                paren_depth -= 1
            elif tk.value == ">" and paren_depth == 0:
                return pos + 1
            elif tk.value == "<" and paren_depth == 0:
                return None
        pos += 1
    return None


def _vb_attr_block_has_test_attr(
    tokens: Sequence[Token],
    open_idx: int,
    close_after: int,
) -> bool:
    """Return True if a VB.NET `<...>` attribute list contains an xUnit/NUnit/MSTest attribute."""
    inner = [t for t in tokens[open_idx + 1 : close_after - 1] if t.kind != "NEWLINE"]
    end = len(inner)
    pos = 0
    if pos >= end:
        return False

    # Optional target specifier: `<Method: Fact>`, `<Assembly: ...>`, `<Module: ...>`
    if (
        pos + 1 < end
        and inner[pos].kind == "IDENT"
        and inner[pos + 1].kind == "PUNCT"
        and inner[pos + 1].value == ":"
    ):
        target = inner[pos].value.lower()
        if target != "method":
            return False
        pos += 2

    while pos < end:
        # Optional `Global.` prefix
        if (
            pos + 1 < end
            and inner[pos].kind == "IDENT"
            and inner[pos].value.lower() == "global"
            and inner[pos + 1].kind == "PUNCT"
            and inner[pos + 1].value == "."
        ):
            pos += 2

        if pos >= end or inner[pos].kind not in {"IDENT", "BRACKET_IDENT"}:
            return False

        last_seg = inner[pos].value
        pos += 1
        while (
            pos + 1 < end
            and inner[pos].kind == "PUNCT"
            and inner[pos].value == "."
            and inner[pos + 1].kind in {"IDENT", "BRACKET_IDENT"}
        ):
            last_seg = inner[pos + 1].value
            pos += 2

        # Optional constructor/named args `(...)`
        if pos < end and inner[pos].kind == "PUNCT" and inner[pos].value == "(":
            after_args = skip_balanced(inner, pos, "(", ")")
            if after_args is None or after_args > end:
                return False
            pos = after_args

        if _is_vb_test_attr_name(last_seg):
            return True

        if pos < end and inner[pos].kind == "PUNCT" and inner[pos].value == ",":
            pos += 1
            continue
        break

    return False


def _is_vb_multiline_lambda(tokens: Sequence[Token], open_paren_idx: int) -> bool:
    """Return True if an anonymous `Sub(...)` / `Function(...)` lambda opens a multiline block."""
    after_params = skip_balanced(tokens, open_paren_idx, "(", ")")
    if after_params is None:
        return False
    total = len(tokens)
    pos = after_params
    # Skip optional return type `As <Type>` on the same logical line
    if pos < total and tokens[pos].kind == "IDENT" and tokens[pos].value.lower() == "as":
        pos += 1
        while pos < total and tokens[pos].kind != "NEWLINE":
            if tokens[pos].kind == "PUNCT" and tokens[pos].value == "(":
                after_of = skip_balanced(tokens, pos, "(", ")")
                if after_of is None:
                    return False
                pos = after_of
                continue
            if tokens[pos].kind in {"IDENT", "BRACKET_IDENT"} or (
                tokens[pos].kind == "PUNCT" and tokens[pos].value in {".", "?"}
            ):
                pos += 1
                continue
            break
    return pos < total and tokens[pos].kind == "NEWLINE"


def discover_vbnet_tests(path: Path) -> DiscoveredFileTests:
    """Extract xUnit, NUnit, and MSTest attributed `Sub`/`Function` tests from a VB.NET file."""
    source = path.read_text(encoding="utf-8")
    tokens = _tokenize_vbnet(source)
    total = len(tokens)

    type_stack: list[str] = []
    interface_depth = 0
    method_depth = 0
    has_test_attr = False
    pending_modifiers: set[str] = set()
    found: list[str] = []

    i = 0
    while i < total:
        tk = tokens[i]

        if tk.kind == "NEWLINE":
            # Newlines preserve `has_test_attr` (for attributes on the line above `Sub`/`Function`),
            # but clear modifiers that weren't followed by a declaration on the same logical line.
            pending_modifiers.clear()
            i += 1
            continue

        # `End Class` / `End Module` / `End Structure` / `End Interface` / `End Sub` / `End Function` / `End Property`
        if (
            tk.kind == "IDENT"
            and tk.value.lower() == "end"
            and (i == 0 or not (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value == "."))
            and i + 1 < total
            and tokens[i + 1].kind == "IDENT"
        ):
            nxt_low = tokens[i + 1].value.lower()
            if nxt_low in _VB_TYPE_KEYWORDS:
                if type_stack:
                    type_stack.pop()
                has_test_attr = False
                pending_modifiers.clear()
                i += 2
                continue
            if nxt_low == "interface":
                interface_depth = max(0, interface_depth - 1)
                has_test_attr = False
                pending_modifiers.clear()
                i += 2
                continue
            if nxt_low in _VB_BODY_KEYWORDS:
                method_depth = max(0, method_depth - 1)
                has_test_attr = False
                pending_modifiers.clear()
                i += 2
                continue
            # `End If`, `End Using`, `End Try`, `End Namespace`, etc.
            has_test_attr = False
            pending_modifiers.clear()
            i += 2
            continue

        # `Exit Sub` / `Exit Function` / `Exit Property` — never opens a body
        if (
            tk.kind == "IDENT"
            and tk.value.lower() == "exit"
            and i + 1 < total
            and tokens[i + 1].kind == "IDENT"
            and tokens[i + 1].value.lower() in _VB_BODY_KEYWORDS
        ):
            i += 2
            continue

        # Inside a method body: only track nested lambdas (`Sub(...)` / `Function(...)`) and `End Sub`/`End Function`
        if method_depth > 0:
            if (
                tk.kind == "IDENT"
                and tk.value.lower() in {"sub", "function"}
                and (i == 0 or not (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value == "."))
                and i + 1 < total
                and tokens[i + 1].kind == "PUNCT"
                and tokens[i + 1].value == "("
            ):
                if _is_vb_multiline_lambda(tokens, i + 1):
                    method_depth += 1
                i += 2
                continue
            i += 1
            continue

        # Attribute block `<...>` at member/top-level depth (only at statement start or stacked after `>`)
        if tk.kind == "PUNCT" and tk.value == "<" and interface_depth == 0:
            prev_allows_attr = (
                i == 0
                or tokens[i - 1].kind == "NEWLINE"
                or (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value in {":", ">"})
            )
            if prev_allows_attr:
                after_attr = _skip_vb_attr_block(tokens, i)
                if after_attr is not None:
                    if _vb_attr_block_has_test_attr(tokens, i, after_attr):
                        has_test_attr = True
                    i = after_attr
                    continue

        # `Interface <Name>`
        if (
            tk.kind == "IDENT"
            and tk.value.lower() == "interface"
            and (i == 0 or not (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value == "."))
            and i + 1 < total
            and tokens[i + 1].kind in {"IDENT", "BRACKET_IDENT"}
        ):
            interface_depth += 1
            has_test_attr = False
            pending_modifiers.clear()
            i += 2
            continue

        # `Class` / `Module` / `Structure <Name>` (skipping `Of T As Class` / `As Structure` constraints)
        if (
            tk.kind == "IDENT"
            and tk.value.lower() in _VB_TYPE_KEYWORDS
            and (i == 0 or not (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value == "."))
            and (i == 0 or not (tokens[i - 1].kind == "IDENT" and tokens[i - 1].value.lower() == "as"))
            and i + 1 < total
            and tokens[i + 1].kind in {"IDENT", "BRACKET_IDENT"}
        ):
            type_stack.append(tokens[i + 1].value)
            has_test_attr = False
            pending_modifiers.clear()
            i += 2
            continue

        # `Sub` / `Function` / `Property` / `Operator` declarations
        if (
            tk.kind == "IDENT"
            and tk.value.lower() in _VB_BODY_KEYWORDS
            and (i == 0 or not (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value == "."))
        ):
            low = tk.value.lower()
            # Anonymous lambda `Sub(...)` / `Function(...)` in a field initializer
            if i + 1 < total and tokens[i + 1].kind == "PUNCT" and tokens[i + 1].value == "(":
                if low in {"sub", "function"} and _is_vb_multiline_lambda(tokens, i + 1):
                    method_depth += 1
                has_test_attr = False
                pending_modifiers.clear()
                i += 2
                continue

            if i + 1 < total and (
                tokens[i + 1].kind in {"IDENT", "BRACKET_IDENT"}
                or (
                    low == "operator"
                    and tokens[i + 1].kind == "PUNCT"
                    and tokens[i + 1].value in {"+", "-", "*", "/", "\\", "^", "&", "=", "<", ">"}
                )
            ):
                member_name = tokens[i + 1].value
                no_body = bool(pending_modifiers & _VB_NO_BODY_MODIFIERS) or interface_depth > 0
                if low in {"sub", "function"} and has_test_attr and not no_body:
                    qual = ".".join((*type_stack, member_name)) if type_stack else member_name
                    found.append(qual)
                if not no_body and low in {"sub", "function", "operator"}:
                    method_depth += 1
                elif not no_body and low == "property":
                    # Auto-implemented property `Public Property X As Integer` has no `End Property`;
                    # only treat as block if `Get`/`Set` appears — harmless either way since member attrs reset
                    pass
                has_test_attr = False
                pending_modifiers.clear()
                i += 2
                continue

        # Modifiers between `<Fact>` and `Sub`/`Function`
        if tk.kind == "IDENT" and tk.value.lower() in _VB_METHOD_MODIFIERS:
            pending_modifiers.add(tk.value.lower())
            i += 1
            continue

        # Statement separator `:` resets modifiers (attributes before `:` do not span unrelated statements)
        if tk.kind == "PUNCT" and tk.value == ":":
            has_test_attr = False
            pending_modifiers.clear()
            i += 1
            continue

        # Any other token breaks pending attribute -> Sub/Function attachment
        has_test_attr = False
        pending_modifiers.clear()
        i += 1

    return DiscoveredFileTests(literal_tests=found)
