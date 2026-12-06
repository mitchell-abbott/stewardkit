"""Static Bats / Bash (`*.bats` `@test`) test discovery."""

from __future__ import annotations

from pathlib import Path

from stewardkit.test_parsers._c_family import DiscoveredFileTests, Token


def is_bats_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` is a Bats test file (`*.bats`)."""
    del rel_posix
    return path.name.endswith(".bats")


def _scan_bats_single_quote(source: str, start: int) -> tuple[int, str, int]:
    """Scan Bash single-quoted `'...'` string (no escapes)."""
    end = source.find("'", start + 1)
    if end == -1:
        body = source[start + 1 :]
        return len(source), body, body.count("\n")
    body = source[start + 1 : end]
    return end + 1, body, body.count("\n")


_ANSI_C_ESCAPES = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}


def _scan_bats_ansi_c_quote(source: str, start: int) -> tuple[int, str, int]:
    """Scan Bash ANSI-C `$'...'` string handling `\\\\`, `\\'`, `\\n`, `\\t`, and standard escapes."""
    n = len(source)
    j = start + 2
    newlines = 0
    out: list[str] = []
    while j < n:
        c = source[j]
        if c == "\\" and j + 1 < n:
            nxt = source[j + 1]
            if nxt == "\n":
                newlines += 1
            out.append(_ANSI_C_ESCAPES.get(nxt, "\\" + nxt))
            j += 2
            continue
        if c == "'":
            return j + 1, "".join(out), newlines
        if c == "\n":
            newlines += 1
        out.append(c)
        j += 1
    return n, "".join(out), newlines


def _is_bats_comment_boundary(source: str, pos: int, floor: int = 0) -> bool:
    """Return True iff `#` at `pos` starts a Bash comment (word start)."""
    if pos <= floor:
        return True
    prev = source[pos - 1]
    return prev.isspace() or prev in {";", "&", "|", "("}


def _scan_bats_arith_group(source: str, start: int) -> tuple[int, int]:
    """Scan standalone Bash arithmetic `(( ... ))` group starting right after `((`."""
    n = len(source)
    j = start
    depth = 2
    newlines = 0
    while j < n and depth > 0:
        c = source[j]
        if c == "\n":
            newlines += 1
            j += 1
            continue
        if c == "\\":
            if j + 1 < n and source[j + 1] == "\n":
                newlines += 1
            j += 2
            continue
        if c == "$" and j + 1 < n and source[j + 1] == "'":
            j, _val, added = _scan_bats_ansi_c_quote(source, j)
            newlines += added
            continue
        if c == "'":
            j, _val, added = _scan_bats_single_quote(source, j)
            newlines += added
            continue
        if c == '"':
            j, _kind, _val, added = _scan_bats_double_quote(source, j)
            newlines += added
            continue
        if c == "(":
            depth += 1
            j += 1
            continue
        if c == ")":
            depth -= 1
            j += 1
            continue
        j += 1
    return j, newlines


def _scan_bats_dollar_group(source: str, start: int, open_ch: str, close_ch: str) -> tuple[int, int]:
    """Scan Bash `$(...)` or `${...}` respecting nested quotes, `$'...'`, nested expansions, and comments."""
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
        if c == "\\":
            if j + 1 < n and source[j + 1] == "\n":
                newlines += 1
            j += 2
            continue
        if open_ch == "(" and c == "#" and _is_bats_comment_boundary(source, j, start):
            nl = source.find("\n", j + 1)
            if nl == -1:
                return n, newlines
            newlines += 1
            j = nl + 1
            continue
        if c == "$" and j + 1 < n and source[j + 1] == "'":
            j, _val, added = _scan_bats_ansi_c_quote(source, j)
            newlines += added
            continue
        if c == "$" and j + 1 < n and source[j + 1] in {"(", "{"}:
            nested_open = source[j + 1]
            nested_close = ")" if nested_open == "(" else "}"
            j, added = _scan_bats_dollar_group(source, j + 2, nested_open, nested_close)
            newlines += added
            continue
        if c == "'":
            j, _val, added = _scan_bats_single_quote(source, j)
            newlines += added
            continue
        if c == '"':
            j, _kind, _val, added = _scan_bats_double_quote(source, j)
            newlines += added
            continue
        if c == open_ch:
            depth += 1
            j += 1
            continue
        if c == close_ch:
            depth -= 1
            j += 1
            continue
        j += 1

    return j, newlines


def _decode_bats_double_string(raw: str) -> str:
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == "\\" and i + 1 < n and raw[i + 1] in {'"', "\\", "$", "`"}:
            out.append(raw[i + 1])
            i += 2
            continue
        out.append(raw[i])
        i += 1
    return "".join(out)


def _scan_bats_double_quote(source: str, start: int) -> tuple[int, str, str, int]:
    """Scan Bash double-quoted `"..."` string, detecting `$var`/`${...}`/`$(...)`/backtick interpolation."""
    n = len(source)
    j = start + 1
    newlines = 0
    is_dynamic = False

    while j < n:
        c = source[j]
        if c == "\\":
            if j + 1 < n and source[j + 1] == "\n":
                newlines += 1
            j += 2
            continue
        if c == '"':
            raw = source[start + 1 : j]
            if is_dynamic:
                return j + 1, "TEMPLATE_DYNAMIC", raw, newlines
            return j + 1, "STRING", _decode_bats_double_string(raw), newlines
        if c == "`":
            is_dynamic = True
            j += 1
            continue
        if c == "$" and j + 1 < n:
            nxt = source[j + 1]
            if nxt == "(":
                is_dynamic = True
                j, added = _scan_bats_dollar_group(source, j + 2, "(", ")")
                newlines += added
                continue
            if nxt == "{":
                is_dynamic = True
                j, added = _scan_bats_dollar_group(source, j + 2, "{", "}")
                newlines += added
                continue
            if nxt.isalnum() or nxt in {"_", "*", "@", "#", "?", "!", "$", "-"}:
                is_dynamic = True
                j += 2
                continue
        if c == "\n":
            newlines += 1
        j += 1

    raw = source[start + 1 : n]
    if is_dynamic:
        return n, "TEMPLATE_DYNAMIC", raw, newlines
    return n, "STRING", _decode_bats_double_string(raw), newlines


def _try_bats_heredoc_opener(source: str, start: int) -> tuple[int, str, bool] | None:
    """Match Bash `<<EOF`, `<<-EOF`, `<<'EOF'`, `<<"EOF"`, `<<-'EOF'`, `<<-"EOF"` (not `<<<`)."""
    n = len(source)
    if not source.startswith("<<", start) or source.startswith("<<<", start):
        return None
    p = start + 2
    strip_tabs = False
    if p < n and source[p] == "-":
        strip_tabs = True
        p += 1
    while p < n and source[p] in {" ", "\t"}:
        p += 1
    if p >= n:
        return None

    quote = ""
    if source[p] in {"'", '"'}:
        quote = source[p]
        p += 1
    elif source[p] == "\\":
        p += 1

    label_start = p
    if p >= n or not (source[p].isalpha() or source[p] == "_"):
        return None
    p += 1
    while p < n and (source[p].isalnum() or source[p] in {"_", "-"}):
        p += 1
    label = source[label_start:p]
    if quote:
        if p >= n or source[p] != quote:
            return None
        p += 1
    return p, label, strip_tabs


def _consume_bats_heredocs(
    source: str,
    start: int,
    pending: list[tuple[str, bool]],
) -> tuple[int, int]:
    n = len(source)
    cur = start
    lines_added = 0
    for label, strip_tabs in pending:
        while cur < n:
            nl = source.find("\n", cur)
            line_end = n if nl == -1 else nl
            raw_line = source[cur:line_end].rstrip("\r")
            lines_added += 1 if nl != -1 else 0
            cur = n if nl == -1 else nl + 1
            check = raw_line.lstrip("\t") if strip_tabs else raw_line
            if check == label:
                break
    pending.clear()
    return cur, lines_added


def _tokenize_bats(source: str) -> list[Token]:
    """Pure-stdlib Bats/Bash tokenizer handling `#` comments, quotes, `$()`/`${}`, and heredocs."""
    tokens: list[Token] = []
    pending_heredocs: list[tuple[str, bool]] = []
    i = 0
    n = len(source)
    line = 1

    while i < n:
        ch = source[i]

        if ch == "\n":
            line += 1
            i += 1
            if pending_heredocs:
                i, added = _consume_bats_heredocs(source, i, pending_heredocs)
                line += added
            continue

        if ch.isspace():
            i += 1
            continue

        # `#` line comment only at word start (leave `\n` for heredoc flush)
        if ch == "#" and _is_bats_comment_boundary(source, i):
            nl = source.find("\n", i + 1)
            if nl == -1:
                break
            i = nl
            continue

        # Backslash escape outside quotes
        if ch == "\\" and i + 1 < n:
            if source[i + 1] == "\n":
                line += 1
            i += 2
            continue

        # Standalone Bash arithmetic `(( ... ))` (keeps `<<` shifts out of heredoc detection)
        if ch == "(" and i + 1 < n and source[i + 1] == "(":
            end_pos, added = _scan_bats_arith_group(source, i + 2)
            tokens.append(Token("WORD", source[i:end_pos], line))
            line += added
            i = end_pos
            continue

        # Here-string `<<<` consumed explicitly before `<<` heredoc check
        if ch == "<" and source.startswith("<<<", i):
            tokens.append(Token("WORD", "<<<", line))
            i += 3
            continue

        # Heredoc opener `<<EOF` / `<<-'EOF'`
        if ch == "<" and source.startswith("<<", i):
            hdoc = _try_bats_heredoc_opener(source, i)
            if hdoc is not None:
                end_pos, label, strip_tabs = hdoc
                pending_heredocs.append((label, strip_tabs))
                tokens.append(Token("HEREDOC", label, line))
                i = end_pos
                continue

        # ANSI-C `$'...'` string
        if ch == "$" and i + 1 < n and source[i + 1] == "'":
            end_pos, val, added = _scan_bats_ansi_c_quote(source, i)
            tokens.append(Token("STRING", val, line))
            line += added
            i = end_pos
            continue

        # `$(...)` / `$((...))` / `${...}` outside quotes (keeps `{}` and `<<` out of brace_depth/heredocs)
        if ch == "$" and i + 1 < n and source[i + 1] in {"(", "{"}:
            open_ch = source[i + 1]
            close_ch = ")" if open_ch == "(" else "}"
            end_pos, added = _scan_bats_dollar_group(source, i + 2, open_ch, close_ch)
            tokens.append(Token("VAR", source[i:end_pos], line))
            line += added
            i = end_pos
            continue

        # Single-quoted string `'...'`
        if ch == "'":
            end_pos, val, added = _scan_bats_single_quote(source, i)
            tokens.append(Token("STRING", val, line))
            line += added
            i = end_pos
            continue

        # Double-quoted string `"..."`
        if ch == '"':
            end_pos, kind, val, added = _scan_bats_double_quote(source, i)
            tokens.append(Token(kind, val, line))
            line += added
            i = end_pos
            continue

        # `@test` directive
        if (
            ch == "@"
            and source.startswith("@test", i)
            and (i + 5 == n or source[i + 5].isspace())
        ):
            tokens.append(Token("AT_TEST", "@test", line))
            i += 5
            continue

        # Bats option flag `--tags=slow,fast` (stop before quotes/`$`/`\` so `--msg="a b"` stays intact)
        if ch == "-" and i + 1 < n and source[i + 1] == "-":
            j = i + 2
            while (
                j < n
                and not source[j].isspace()
                and source[j] not in {"{", "}", ";", "'", '"', "$", "\\"}
            ):
                j += 1
            tokens.append(Token("FLAG", source[i:j], line))
            i = j
            continue

        if ch in {"{", "}", ";"}:
            tokens.append(Token("PUNCT", ch, line))
            i += 1
            continue

        # Bare word token
        j = i + 1
        while (
            j < n
            and not source[j].isspace()
            and source[j] not in {"{", "}", ";", "'", '"', "$", "\\"}
        ):
            if source[j] == "<" and source.startswith("<<", j):
                break
            if source[j] == "(" and j + 1 < n and source[j + 1] == "(":
                break
            j += 1
        tokens.append(Token("WORD", source[i:j], line))
        i = j

    return tokens


def discover_bats_tests(path: Path) -> DiscoveredFileTests:
    """Extract top-level `@test` blocks (including `--tags=...` options) from a `.bats` file."""
    source = path.read_text(encoding="utf-8")
    tokens = _tokenize_bats(source)
    total = len(tokens)

    brace_depth = 0
    literal_tests: list[str] = []
    dynamic_count = 0

    i = 0
    while i < total:
        tk = tokens[i]
        if tk.kind == "PUNCT":
            if tk.value == "{":
                brace_depth += 1
            elif tk.value == "}":
                brace_depth = max(0, brace_depth - 1)
            i += 1
            continue

        if tk.kind == "AT_TEST" and brace_depth == 0:
            at_stmt_start = (
                i == 0
                or tokens[i - 1].line < tk.line
                or (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value in {";", "}"})
            )
            if at_stmt_start:
                pos = i + 1
                # Skip optional bats-core 1.8+ flags like `--tags=slow`, `--tags="slow,fast"`, `--tags=${TAGS}`
                while pos < total and tokens[pos].line == tk.line and tokens[pos].kind == "FLAG":
                    flag_val = tokens[pos].value
                    pos += 1
                    if (
                        flag_val.endswith("=")
                        and pos < total
                        and tokens[pos].line == tk.line
                        and tokens[pos].kind in {"STRING", "TEMPLATE_DYNAMIC", "WORD", "VAR"}
                    ):
                        pos += 1
                desc_tokens: list[Token] = []
                found_brace = False
                while pos < total:
                    ptk = tokens[pos]
                    if ptk.kind == "PUNCT" and ptk.value == "{":
                        found_brace = True
                        break
                    if ptk.kind == "PUNCT" and ptk.value in {";", "}"}:
                        break
                    if ptk.line > tk.line and not desc_tokens:
                        break
                    desc_tokens.append(ptk)
                    pos += 1
                if found_brace and desc_tokens:
                    if len(desc_tokens) == 1 and desc_tokens[0].kind == "STRING":
                        literal_tests.append(desc_tokens[0].value)
                    else:
                        dynamic_count += 1
                i = pos
                continue

        i += 1

    return DiscoveredFileTests(literal_tests=literal_tests, dynamic_count=dynamic_count)
