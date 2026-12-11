"""Static Perl (`*.t` `Test::More` / `Test2::V0` `subtest` and `Test::Class` `: Test`) test discovery."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from stewardkit.test_parsers._c_family import (
    DiscoveredFileTests,
    Token,
    decode_c_string,
    skip_balanced,
)

_PERL_POD_OPENERS = frozenset(
    {"pod", "head1", "head2", "head3", "head4", "over", "item", "back", "begin", "for", "encoding"}
)
_PERL_PAIRED_DELIMS = {"(": ")", "[": "]", "{": "}", "<": ">"}
_PERL_TWO_PART_OPS = frozenset({"s", "tr", "y"})
_PERL_INVALID_QUOTE_DELIMS = frozenset({")", "]", "}", ";", ",", ":", ".", "+", "-", "*", "="})
_PERL_VALUE_END_KINDS = frozenset(
    {"VAR", "NUMBER", "STRING", "RAW_STRING", "TEMPLATE_DYNAMIC", "REGEX"}
)
_PERL_PUNCT_VARS = frozenset(
    {'"', "'", "`", "/", "\\", "@", "!", "?", "&", "+", "*", "|", "~"}
)
_PERL_REGEX_PRECEDING_KEYWORDS = frozenset(
    {
        "if",
        "unless",
        "while",
        "until",
        "when",
        "and",
        "or",
        "not",
        "return",
        "split",
        "grep",
        "map",
        "like",
        "unlike",
        "cmp_ok",
        "ok",
        "is",
        "isnt",
    }
)
_PERL_LIFECYCLE_ATTRS = frozenset({"startup", "setup", "teardown", "shutdown"})


def is_perl_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` is a Perl test file (`*.t`)."""
    del rel_posix
    return path.name.endswith(".t")


def _has_perl_interpolation(raw: str) -> bool:
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == "\\":
            i += 2
            continue
        if raw[i] in {"$", "@"} and i + 1 < n and (raw[i + 1].isalpha() or raw[i + 1] in {"_", "{"}):
            return True
        i += 1
    return False


def _decode_perl_single(raw: str) -> str:
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == "\\" and i + 1 < n and raw[i + 1] in {"'", "\\"}:
            out.append(raw[i + 1])
            i += 2
            continue
        out.append(raw[i])
        i += 1
    return "".join(out)


def _scan_perl_single_quote(source: str, start: int) -> tuple[int, str, int]:
    n = len(source)
    j = start + 1
    newlines = 0
    while j < n:
        c = source[j]
        if c == "\\" and j + 1 < n and source[j + 1] in {"'", "\\"}:
            j += 2
            continue
        if c == "'":
            return j + 1, _decode_perl_single(source[start + 1 : j]), newlines
        if c == "\n":
            newlines += 1
        j += 1
    return n, _decode_perl_single(source[start + 1 : n]), newlines


def _scan_perl_double_quote(source: str, start: int) -> tuple[int, str, str, int]:
    n = len(source)
    j = start + 1
    newlines = 0
    while j < n:
        c = source[j]
        if c == "\\":
            if j + 1 < n and source[j + 1] == "\n":
                newlines += 1
            j += 2
            continue
        if c == '"':
            raw = source[start + 1 : j]
            if _has_perl_interpolation(raw):
                return j + 1, "TEMPLATE_DYNAMIC", raw, newlines
            return j + 1, "STRING", decode_c_string(raw), newlines
        if c == "\n":
            newlines += 1
        j += 1
    raw = source[start + 1 : n]
    if _has_perl_interpolation(raw):
        return n, "TEMPLATE_DYNAMIC", raw, newlines
    return n, "STRING", decode_c_string(raw), newlines


def _scan_perl_delimited_part(
    source: str,
    start: int,
    open_delim: str,
) -> tuple[int, str, int]:
    """Scan one delimited section starting at `source[start] == open_delim`; return `(end_pos, body, newlines)`."""
    n = len(source)
    is_paired = open_delim in _PERL_PAIRED_DELIMS
    close_delim = _PERL_PAIRED_DELIMS.get(open_delim, open_delim)
    body_start = start + 1
    j = body_start
    depth = 1
    newlines = 0

    while j < n:
        c = source[j]
        if c == "\\":
            if j + 1 < n and source[j + 1] == "\n":
                newlines += 1
            j += 2
            continue
        if is_paired and c == open_delim:
            depth += 1
            j += 1
            continue
        if c == close_delim:
            depth -= 1
            if depth == 0:
                return j + 1, source[body_start:j], newlines
            j += 1
            continue
        if c == "\n":
            newlines += 1
        j += 1

    return n, source[body_start:n], newlines


def _try_perl_quote_op(
    source: str,
    start: int,
    tokens: Sequence[Token],
) -> tuple[int, str, str, int] | None:
    """Match Perl `q`, `qq`, `qw`, `qr`, `qx`, `m`, `s`, `tr`, `y` quote-like operators."""
    if tokens:
        prev = tokens[-1]
        if prev.kind == "PUNCT" and prev.value in {":", "$", "@", "%", "&"}:
            return None
        if (
            prev.kind == "PUNCT"
            and prev.value == ">"
            and len(tokens) >= 2
            and tokens[-2].kind == "PUNCT"
            and tokens[-2].value == "-"
        ):
            return None
        if prev.kind == "IDENT" and prev.value == "sub":
            return None

    n = len(source)
    op = ""
    for cand in ("qq", "qw", "qr", "qx", "tr", "q", "m", "s", "y"):
        if source.startswith(cand, start):
            after = start + len(cand)
            if (
                after < n
                and not (source[after].isalnum() or source[after] == "_" or source[after].isspace())
                and source[after] not in _PERL_INVALID_QUOTE_DELIMS
                and not source.startswith("=>", after)
            ):
                op = cand
                break
    if not op:
        return None

    p = start + len(op)
    open_delim = source[p]
    end1, raw1, nl1 = _scan_perl_delimited_part(source, p, open_delim)
    newlines = nl1
    j = end1

    if op in _PERL_TWO_PART_OPS:
        if open_delim in _PERL_PAIRED_DELIMS:
            # Two-part paired delimiter: `s{foo}{bar}g`, `tr[a-z][A-Z]`
            while j < n and source[j].isspace():
                if source[j] == "\n":
                    newlines += 1
                j += 1
            if (
                j < n
                and not (source[j].isalnum() or source[j] == "_")
                and source[j] not in _PERL_INVALID_QUOTE_DELIMS
                and not source.startswith("=>", j)
            ):
                end2, _raw2, nl2 = _scan_perl_delimited_part(source, j, source[j])
                j = end2
                newlines += nl2
        else:
            # Same-char two-part delimiter: `s/foo/bar/g`, `tr|a|b|`
            if j > p + 1 and source[j - 1] == open_delim:
                end2, _raw2, nl2 = _scan_perl_delimited_part(source, j - 1, open_delim)
                j = end2
                newlines += nl2

    if op in {"qr", "m", "s", "tr", "y"}:
        while j < n and source[j].isalpha():
            j += 1
        return j, "REGEX", raw1, newlines

    if op == "q":
        return j, "STRING", raw1, newlines
    if op == "qq":
        if _has_perl_interpolation(raw1):
            return j, "TEMPLATE_DYNAMIC", raw1, newlines
        return j, "STRING", decode_c_string(raw1), newlines
    return j, "RAW_STRING", raw1, newlines


def _perl_can_start_regex(tokens: Sequence[Token]) -> bool:
    if not tokens:
        return True
    prev = tokens[-1]
    if prev.kind == "IDENT":
        return prev.value in _PERL_REGEX_PRECEDING_KEYWORDS
    if prev.kind == "PUNCT":
        return prev.value in {"~", "(", ",", ";", "{", "=", "?", ":", "&", "|", "!", "["}
    return False


def _try_perl_heredoc_opener(
    source: str,
    start: int,
    tokens: Sequence[Token],
) -> tuple[int, str, bool, bool] | None:
    """Match Perl `<<'EOF'`, `<<"EOF"`, `<<EOF`, `<<~'EOF'`, `<<~"EOF"`, `<<~EOF`."""
    n = len(source)
    if not source.startswith("<<", start):
        return None
    if start > 0 and (source[start - 1].isalnum() or source[start - 1] in {"_", ")", "]", "}"}):
        return None
    if tokens:
        prev = tokens[-1]
        if prev.kind in _PERL_VALUE_END_KINDS or (
            prev.kind == "PUNCT" and prev.value in {")", "]", "}"}
        ):
            return None
    p = start + 2
    allow_indent = False
    if p < n and source[p] == "~":
        allow_indent = True
        p += 1
    had_space = False
    while p < n and source[p] in {" ", "\t"}:
        had_space = True
        p += 1
    quote = ""
    if p < n and source[p] in {"'", '"', "`"}:
        quote = source[p]
        p += 1
    elif had_space:
        return None
    label_start = p
    if p >= n or not (source[p].isalpha() or source[p] == "_"):
        return None
    p += 1
    while p < n and (source[p].isalnum() or source[p] == "_"):
        p += 1
    label = source[label_start:p]
    if quote:
        if p >= n or source[p] != quote:
            return None
        p += 1
    return p, label, allow_indent, quote != "'"


def _consume_perl_heredocs(
    source: str,
    start: int,
    pending: list[tuple[int, str, bool, bool]],
    tokens: list[Token],
) -> tuple[int, int]:
    n = len(source)
    cur = start
    lines_added = 0
    for tok_idx, label, allow_indent, is_interp in pending:
        body_lines: list[str] = []
        while cur < n:
            nl = source.find("\n", cur)
            line_end = n if nl == -1 else nl
            raw_line = source[cur:line_end].rstrip("\r")
            lines_added += 1 if nl != -1 else 0
            cur = n if nl == -1 else nl + 1
            check = raw_line.lstrip(" \t") if allow_indent else raw_line
            if check == label:
                break
            body_lines.append(raw_line)
        body = "\n".join(body_lines)
        is_dyn = is_interp and _has_perl_interpolation(body)
        old = tokens[tok_idx]
        tokens[tok_idx] = Token(
            "TEMPLATE_DYNAMIC" if is_dyn else "RAW_STRING",
            body,
            old.line,
        )
    pending.clear()
    return cur, lines_added


def _tokenize_perl(source: str) -> list[Token]:
    """Pure-stdlib Perl lexer handling POD, `#` comments, strings, `q/qq/qw/qr`, and heredocs."""
    tokens: list[Token] = []
    pending_heredocs: list[tuple[int, str, bool, bool]] = []
    i = 0
    n = len(source)
    line = 1

    while i < n:
        ch = source[i]

        # Column-0 `__END__` / `__DATA__` data section terminator
        if ch == "_" and (i == 0 or source[i - 1] == "\n"):
            marker_len = 0
            if source.startswith("__END__", i):
                marker_len = 7
            elif source.startswith("__DATA__", i):
                marker_len = 8
            if marker_len:
                p = i + marker_len
                while p < n and source[p] in {" ", "\t"}:
                    p += 1
                if p == n or source[p] in {"\n", "\r"}:
                    break

        # Column-0 POD block (`=pod`, `=head1`, `=begin`, ...) through column-0 `=cut`
        if ch == "=" and (i == 0 or source[i - 1] == "\n"):
            p = i + 1
            while p < n and (source[p].isalnum() or source[p] == "_"):
                p += 1
            directive = source[i + 1 : p]
            if directive in _PERL_POD_OPENERS and (p == n or source[p].isspace()):
                nl = source.find("\n", p)
                if nl == -1:
                    break
                line += 1
                cur = nl + 1
                while cur < n:
                    nxt_nl = source.find("\n", cur)
                    line_end = n if nxt_nl == -1 else nxt_nl
                    raw_line = source[cur:line_end].rstrip("\r")
                    if raw_line == "=cut" or (
                        raw_line.startswith("=cut") and raw_line[4].isspace()
                    ):
                        if nxt_nl == -1:
                            cur = n
                        else:
                            line += 1
                            cur = nxt_nl + 1
                        break
                    if nxt_nl == -1:
                        cur = n
                        break
                    line += 1
                    cur = nxt_nl + 1
                i = cur
                continue

        if ch == "\n":
            line += 1
            i += 1
            if pending_heredocs:
                i, added = _consume_perl_heredocs(source, i, pending_heredocs, tokens)
                line += added
            continue

        if ch.isspace():
            i += 1
            continue

        # `#` line comment (leave `\n` for heredoc flush)
        if ch == "#":
            nl = source.find("\n", i + 1)
            if nl == -1:
                break
            i = nl
            continue

        # Heredoc opener
        if ch == "<" and source.startswith("<<", i):
            hdoc = _try_perl_heredoc_opener(source, i, tokens)
            if hdoc is not None:
                end_pos, label, allow_indent, is_interp = hdoc
                tok_idx = len(tokens)
                tokens.append(Token("RAW_STRING", "", line))
                pending_heredocs.append((tok_idx, label, allow_indent, is_interp))
                i = end_pos
                continue

        if ch == "'":
            end_pos, val, added = _scan_perl_single_quote(source, i)
            tokens.append(Token("STRING", val, line))
            line += added
            i = end_pos
            continue

        if ch == '"':
            end_pos, kind, val, added = _scan_perl_double_quote(source, i)
            tokens.append(Token(kind, val, line))
            line += added
            i = end_pos
            continue

        # Backtick command literal `` `...` ``
        if ch == "`":
            j = i + 1
            newlines = 0
            while j < n:
                if source[j] == "\\":
                    if j + 1 < n and source[j + 1] == "\n":
                        newlines += 1
                    j += 2
                    continue
                if source[j] == "`":
                    tokens.append(Token("RAW_STRING", source[i + 1 : j], line))
                    line += newlines
                    i = j + 1
                    break
                if source[j] == "\n":
                    newlines += 1
                j += 1
            else:
                tokens.append(Token("RAW_STRING", source[i + 1 :], line))
                line += newlines
                i = n
            continue

        # Single-line regex literal `/.../`
        if ch == "/" and _perl_can_start_regex(tokens):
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
                tokens.append(Token("REGEX", source[i:j], line))
                i = j
                continue

        # Quote-like operators `q`, `qq`, `qw`, `qr`, `qx`, `m`, `s`, `tr`, `y`
        if ch in {"q", "m", "s", "t", "y"}:
            qop = _try_perl_quote_op(source, i, tokens)
            if qop is not None:
                end_pos, kind, val, added = qop
                tokens.append(Token(kind, val, line))
                line += added
                i = end_pos
                continue

        # `$#` array last-index variable (`$#items`, `$#_`) and built-in punctuation vars (`$"`, `$'`, `$/`, etc.)
        if ch == "$" and i + 1 < n:
            if source[i + 1] == "#":
                j = i + 2
                while j < n and (source[j].isalnum() or source[j] == "_"):
                    j += 1
                tokens.append(Token("VAR", source[i:j], line))
                i = j
                continue
            if source[i + 1] == "$" and (
                i + 2 >= n or not (source[i + 2].isalpha() or source[i + 2] in {"_", "$", "{"})
            ):
                tokens.append(Token("VAR", "$$", line))
                i += 2
                continue
            if source[i + 1] in _PERL_PUNCT_VARS:
                tokens.append(Token("VAR", source[i : i + 2], line))
                i += 2
                continue

        # Sigiled variables `$var`, `@arr`, `%hash`
        if ch in {"$", "@", "%"} and i + 1 < n and (source[i + 1].isalpha() or source[i + 1] == "_"):
            j = i + 2
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(Token("VAR", source[i:j], line))
            i = j
            continue

        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(Token("IDENT", source[i:j], line))
            i = j
            continue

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


def _is_perl_stmt_start(tokens: Sequence[Token], idx: int) -> bool:
    if idx == 0:
        return True
    prev = tokens[idx - 1]
    if prev.line < tokens[idx].line:
        return True
    if prev.kind == "PUNCT" and prev.value in {";", "{", "}"}:
        return True
    return False


def _is_perl_member_or_sub_decl(tokens: Sequence[Token], idx: int) -> bool:
    if idx == 0:
        return False
    prev = tokens[idx - 1]
    if prev.kind == "PUNCT" and prev.value in {">", ":", "&"}:
        return True
    if prev.kind == "IDENT" and prev.value == "sub":
        return True
    return False


def _find_subtest_body_brace(tokens: Sequence[Token], start_idx: int, limit: int) -> int | None:
    """Locate opening `{` of `sub { ... }` callback inside a `subtest` call, stopping on `;`/`}` at depth 0."""
    pos = start_idx
    depth = 0
    while pos < limit:
        tk = tokens[pos]
        if tk.kind == "PUNCT":
            if tk.value in {"(", "[", "{"}:
                depth += 1
            elif tk.value in {")", "]", "}"}:
                if depth == 0 and tk.value == "}":
                    return None
                depth = max(0, depth - 1)
            elif tk.value == ";" and depth == 0:
                return None
        elif depth == 0 and tk.kind == "IDENT" and tk.value == "sub":
            scan = pos + 1
            while scan < limit:
                stk = tokens[scan]
                if stk.kind == "PUNCT" and stk.value == "{":
                    return scan
                if stk.kind == "PUNCT" and stk.value in {";", "}"}:
                    return None
                if stk.kind == "PUNCT" and stk.value == "(":
                    after = skip_balanced(tokens, scan, "(", ")")
                    if after is None:
                        return None
                    scan = after
                    continue
                scan += 1
        pos += 1
    return None


def discover_perl_tests(path: Path) -> DiscoveredFileTests:
    """Extract `Test::More`/`Test2::V0` `subtest` and `Test::Class` `: Test`/`: Tests` methods."""
    source = path.read_text(encoding="utf-8")
    tokens = _tokenize_perl(source)
    total = len(tokens)

    # Each brace entry stores `(subtest_title | None, saved_outer_package)`
    brace_stack: list[tuple[str | None, str]] = []
    subtest_open_braces: dict[int, str] = {}
    package_open_braces: dict[int, str] = {}
    current_package = ""
    raw_literals: list[tuple[tuple[str, ...], str]] = []
    dynamic_count = 0

    i = 0
    while i < total:
        tk = tokens[i]

        if tk.kind == "PUNCT" and tk.value == "{":
            brace_stack.append((subtest_open_braces.pop(i, None), current_package))
            if i in package_open_braces:
                current_package = package_open_braces.pop(i)
            i += 1
            continue

        if tk.kind == "PUNCT" and tk.value == "}":
            if brace_stack:
                _title, saved_pkg = brace_stack.pop()
                current_package = saved_pkg
            i += 1
            continue

        # `package Foo::Bar;` or Perl 5.14+ `package Foo::Bar [ver] { ... }`
        if (
            tk.kind == "IDENT"
            and tk.value == "package"
            and _is_perl_stmt_start(tokens, i)
            and i + 1 < total
            and tokens[i + 1].kind == "IDENT"
        ):
            parts = [tokens[i + 1].value]
            pos = i + 2
            while (
                pos + 2 < total
                and tokens[pos].kind == "PUNCT"
                and tokens[pos].value == ":"
                and tokens[pos + 1].kind == "PUNCT"
                and tokens[pos + 1].value == ":"
                and tokens[pos + 2].kind == "IDENT"
            ):
                parts.append(tokens[pos + 2].value)
                pos += 3
            pkg = ".".join(parts)
            normalized_pkg = "" if pkg == "main" else pkg
            # Optional version / v-string (`1.2`, `v1.2.3`) before `{` or `;`
            scan = pos
            if scan < total and (
                tokens[scan].kind == "NUMBER"
                or (
                    tokens[scan].kind == "IDENT"
                    and tokens[scan].value.startswith("v")
                    and tokens[scan].value[1:].isdigit()
                )
            ):
                scan += 1
                while (
                    scan + 1 < total
                    and tokens[scan].kind == "PUNCT"
                    and tokens[scan].value == "."
                    and tokens[scan + 1].kind == "NUMBER"
                ):
                    scan += 2
            if scan < total and tokens[scan].kind == "PUNCT" and tokens[scan].value == "{":
                package_open_braces[scan] = normalized_pkg
                i = scan
            else:
                current_package = normalized_pkg
                i = pos
            continue

        # `Test::Class` / `Test::Class::Moose`: `sub <name> : Test[(...)]` / `: Tests[(...)]`
        if (
            tk.kind == "IDENT"
            and tk.value == "sub"
            and _is_perl_stmt_start(tokens, i)
            and i + 2 < total
            and tokens[i + 1].kind == "IDENT"
        ):
            sub_name = tokens[i + 1].value
            scan = i + 2
            # Optional prototype `(...)` before `:`
            if scan < total and tokens[scan].kind == "PUNCT" and tokens[scan].value == "(":
                after_proto = skip_balanced(tokens, scan, "(", ")")
                if after_proto is not None:
                    scan = after_proto
            if scan < total and tokens[scan].kind == "PUNCT" and tokens[scan].value == ":":
                scan += 1
                is_test_sub = False
                is_lifecycle = False
                while scan < total:
                    stk = tokens[scan]
                    if stk.kind == "PUNCT" and stk.value in {"{", ";"}:
                        break
                    if stk.kind == "IDENT" and stk.value in {"Test", "Tests"}:
                        is_test_sub = True
                        if (
                            scan + 1 < total
                            and tokens[scan + 1].kind == "PUNCT"
                            and tokens[scan + 1].value == "("
                        ):
                            after_attr = skip_balanced(tokens, scan + 1, "(", ")")
                            end_attr = after_attr - 1 if after_attr is not None else total
                            for k in range(scan + 2, end_attr):
                                if tokens[k].kind == "IDENT" and tokens[k].value in _PERL_LIFECYCLE_ATTRS:
                                    is_lifecycle = True
                                    break
                            scan = after_attr if after_attr is not None else scan + 2
                            continue
                    scan += 1
                if is_test_sub and not is_lifecycle:
                    qual = f"{current_package}.{sub_name}" if current_package else sub_name
                    raw_literals.append(((), qual))
                i = scan
                continue

        # `Test::More` / `Test2::V0`: `subtest 'name' => sub { ... }` / `subtest("name", sub { ... })`
        if (
            tk.kind == "IDENT"
            and tk.value == "subtest"
            and _is_perl_stmt_start(tokens, i)
            and not _is_perl_member_or_sub_decl(tokens, i)
            and i + 1 < total
        ):
            scope = tuple(s for s, _pkg in brace_stack if s is not None)
            is_paren = tokens[i + 1].kind == "PUNCT" and tokens[i + 1].value == "("
            if is_paren:
                after_call = skip_balanced(tokens, i + 1, "(", ")")
                limit = after_call - 1 if after_call is not None else total
                arg_start = i + 2
            else:
                limit = total
                arg_start = i + 1

            # Read first arg tokens up to `,` or `=>`
            arg_tokens: list[Token] = []
            pos = arg_start
            depth = 0
            found_sep = False
            is_fat_comma = False
            while pos < limit:
                ptk = tokens[pos]
                if depth == 0 and ptk.kind == "PUNCT" and ptk.value == ",":
                    found_sep = True
                    pos += 1
                    break
                if (
                    depth == 0
                    and ptk.kind == "PUNCT"
                    and ptk.value == "="
                    and pos + 1 < limit
                    and tokens[pos + 1].kind == "PUNCT"
                    and tokens[pos + 1].value == ">"
                ):
                    found_sep = True
                    is_fat_comma = True
                    pos += 2
                    break
                if depth == 0 and ptk.kind == "PUNCT" and ptk.value in {";", "}"}:
                    break
                if ptk.kind == "PUNCT" and ptk.value in {"(", "[", "{"}:
                    depth += 1
                elif ptk.kind == "PUNCT" and ptk.value in {")", "]", "}"}:
                    depth = max(0, depth - 1)
                arg_tokens.append(ptk)
                pos += 1

            if found_sep and arg_tokens:
                body_brace = _find_subtest_body_brace(tokens, pos, limit)
                if len(arg_tokens) == 1 and (
                    arg_tokens[0].kind in {"STRING", "RAW_STRING"}
                    or (is_fat_comma and arg_tokens[0].kind == "IDENT")
                ):
                    title = arg_tokens[0].value
                    raw_literals.append((scope, title))
                    if body_brace is not None:
                        subtest_open_braces[body_brace] = title
                else:
                    dynamic_count += 1
                i = body_brace if body_brace is not None else pos
                continue

        i += 1

    title_counts = Counter(title for _suites, title in raw_literals)
    literals: list[str] = []
    for suites, title in raw_literals:
        if title_counts[title] > 1 and suites:
            literals.append(" > ".join((*suites, title)))
        else:
            literals.append(title)

    return DiscoveredFileTests(literal_tests=literals, dynamic_count=dynamic_count)
