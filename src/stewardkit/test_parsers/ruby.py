"""Static Ruby (RSpec, Minitest, Rails ActiveSupport, InSpec) test discovery."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
import re

from stewardkit.test_parsers._c_family import (
    DiscoveredFileTests,
    Token,
    decode_c_string,
    skip_balanced,
)

_RUBY_TEST_FILE_RE = re.compile(r"(?:^test_.*|_spec|_test)\.rb$")
_RUBY_PAIRED_DELIMS = {"(": ")", "[": "]", "{": "}", "<": ">"}
_RUBY_INTERP_PERCENT = frozenset({"Q", "W", "r", "x", "I"})
_RUBY_RAW_PERCENT = frozenset({"q", "w", "i", "s"})
_RUBY_VALUE_END_KINDS = frozenset(
    {"VAR", "NUMBER", "STRING", "RAW_STRING", "TEMPLATE_DYNAMIC", "REGEX", "SYMBOL"}
)
_RUBY_NON_ARG_START_PUNCTS = frozenset(
    {".", "&", "=", "+", "-", "*", "/", "%", "|", "<", ">", "!", "^", "[", "?"}
)
_RUBY_LOOP_HEADER_KEYWORDS = frozenset({"for", "while", "until"})
_RUBY_REGEX_PRECEDING_KEYWORDS = frozenset(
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
        "yield",
        "then",
        "else",
        "elsif",
        "do",
        "case",
        "begin",
    }
)
_RUBY_ALWAYS_BLOCK_OPENERS = frozenset({"class", "module", "def", "do", "begin", "case"})
_RUBY_COND_BLOCK_OPENERS = frozenset({"if", "unless", "while", "until", "for"})
_RUBY_COND_START_PREV_IDENTS = frozenset(
    {"do", "then", "else", "elsif", "when", "rescue", "ensure", "and", "or", "not", "begin"}
)
_RUBY_RSPEC_SUITES = frozenset({"describe", "context", "feature"})
_RUBY_RSPEC_EXAMPLES = frozenset({"it", "specify", "example", "scenario", "xit", "fit"})


def is_ruby_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches Ruby test file conventions (`*_spec.rb`, `*_test.rb`, `test_*.rb`)."""
    del rel_posix
    return bool(_RUBY_TEST_FILE_RE.search(path.name))


def _decode_ruby_single_string(raw: str) -> str:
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


def _scan_ruby_single_quote(source: str, start: int) -> tuple[int, str, int]:
    n = len(source)
    j = start + 1
    newlines = 0
    while j < n:
        c = source[j]
        if c == "\\" and j + 1 < n and source[j + 1] in {"'", "\\"}:
            j += 2
            continue
        if c == "'":
            return j + 1, _decode_ruby_single_string(source[start + 1 : j]), newlines
        if c == "\n":
            newlines += 1
        j += 1
    return n, _decode_ruby_single_string(source[start + 1 : n]), newlines


@dataclass(slots=True)
class _RubyScanFrame:
    """Explicit stack frame for iterative Ruby nested string/interpolation scanning."""

    kind: str  # "interp" | "dquote" | "backtick" | "percent"
    depth: int = 1
    is_dynamic: bool = False
    spec: str = ""
    open_delim: str = ""
    close_delim: str = ""
    is_interp: bool = False
    is_paired: bool = False


def _parse_ruby_percent_header(
    source: str,
    start: int,
    tokens: Sequence[Token] = (),
    line: int | None = None,
) -> tuple[str, str, str, bool, bool, int] | None:
    """Parse Ruby percent-literal opener (`%q(`, `%Q[`, `%r/`, `%(`, etc.).

    Returns `(spec, open_delim, close_delim, is_interp, is_paired, body_start)` or `None`.
    """
    n = len(source)
    if start + 1 >= n or source[start] != "%":
        return None
    if start > 0 and (source[start - 1].isalnum() or source[start - 1] in {"_", ")", "]"}):
        return None
    if tokens:
        prev = tokens[-1]
        if (line is None or prev.line == line) and (
            prev.kind in _RUBY_VALUE_END_KINDS
            or (prev.kind == "PUNCT" and prev.value in {")", "]", "}"})
        ):
            return None

    p = start + 1
    spec = ""
    if source[p] in _RUBY_INTERP_PERCENT or source[p] in _RUBY_RAW_PERCENT:
        spec = source[p]
        p += 1
        if p >= n:
            return None
        open_delim = source[p]
        if open_delim.isalnum() or open_delim.isspace():
            return None
    elif source[p] in _RUBY_PAIRED_DELIMS:
        open_delim = source[p]
    else:
        return None

    is_interp = spec in _RUBY_INTERP_PERCENT or spec == ""
    is_paired = open_delim in _RUBY_PAIRED_DELIMS
    close_delim = _RUBY_PAIRED_DELIMS.get(open_delim, open_delim)
    return spec, open_delim, close_delim, is_interp, is_paired, p + 1


def _scan_ruby_single_quote_bounded(
    source: str, start: int, limit: int
) -> tuple[int, int, bool]:
    """Scan a single-quoted Ruby string up to `limit` without allocating; return `(end_pos, newlines, closed)`."""
    j = start + 1
    newlines = 0
    while j < limit:
        c = source[j]
        if c == "\\" and j + 1 < limit and source[j + 1] in {"'", "\\"}:
            j += 2
            continue
        if c == "'":
            return j + 1, newlines, True
        if c == "\n":
            newlines += 1
        j += 1
    return limit, newlines, False


def _scan_ruby_nested(
    source: str,
    start: int,
    initial_frame: _RubyScanFrame,
    *,
    max_steps: int | None = None,
) -> tuple[int, int, int, bool, int]:
    """Iteratively scan nested Ruby `#{...}`, `"..."`, `` `...` ``, and `%` literals in O(N) time.

    When `max_steps` is set, aborts with `closed=False` once the step budget is exhausted.
    Returns `(end_pos, close_body_end, newlines, closed, steps_used)`.
    """
    n = len(source)
    j = start
    newlines = 0
    close_body_end = n
    closed = False
    steps_left = max_steps
    stack: list[_RubyScanFrame] = [initial_frame]

    while j < n and stack:
        if steps_left is not None:
            if steps_left <= 0:
                return j, close_body_end, newlines, False, max_steps if max_steps is not None else 0
            steps_left -= 1

        frame = stack[-1]
        c = source[j]

        if frame.kind == "interp":
            if c == "\n":
                newlines += 1
                j += 1
                continue
            if c == "#":
                if steps_left is None:
                    nl = source.find("\n", j + 1)
                    if nl == -1:
                        return n, n, newlines, False, 0
                    newlines += 1
                    j = nl + 1
                    continue
                search_end = min(n, j + 1 + steps_left)
                nl = source.find("\n", j + 1, search_end)
                if nl == -1:
                    steps_left = max(0, steps_left - (search_end - (j + 1)))
                    return (
                        search_end,
                        n,
                        newlines,
                        False,
                        (max_steps - steps_left) if max_steps is not None else 0,
                    )
                steps_left = max(0, steps_left - (nl - j))
                newlines += 1
                j = nl + 1
                continue
            if c == "'":
                if steps_left is None:
                    j, added, _sq_closed = _scan_ruby_single_quote_bounded(source, j, n)
                    newlines += added
                    continue
                limit = min(n, j + 1 + steps_left)
                old_j = j
                j, added, sq_closed = _scan_ruby_single_quote_bounded(source, old_j, limit)
                newlines += added
                steps_left = max(0, steps_left - (j - (old_j + 1)))
                if not sq_closed:
                    return (
                        j,
                        n,
                        newlines,
                        False,
                        (max_steps - steps_left) if max_steps is not None else 0,
                    )
                continue
            if c == '"':
                stack.append(_RubyScanFrame(kind="dquote"))
                j += 1
                continue
            if c == "`":
                stack.append(_RubyScanFrame(kind="backtick"))
                j += 1
                continue
            if c == "%":
                hdr = _parse_ruby_percent_header(source, j)
                if hdr is not None:
                    spec, open_delim, close_delim, is_interp, is_paired, body_start = hdr
                    stack.append(
                        _RubyScanFrame(
                            kind="percent",
                            depth=1,
                            spec=spec,
                            open_delim=open_delim,
                            close_delim=close_delim,
                            is_interp=is_interp,
                            is_paired=is_paired,
                        )
                    )
                    j = body_start
                    continue
            if c == "{":
                frame.depth += 1
                j += 1
                continue
            if c == "}":
                frame.depth -= 1
                j += 1
                if frame.depth == 0:
                    stack.pop()
                    if not stack:
                        closed = True
                continue
            j += 1
            continue

        if frame.kind == "dquote":
            if c == "\\":
                if j + 1 < n and source[j + 1] == "\n":
                    newlines += 1
                j = min(j + 2, n)
                continue
            if c == '"':
                body_end = j
                j += 1
                stack.pop()
                if not stack:
                    close_body_end = body_end
                    closed = True
                continue
            if c == "#" and j + 1 < n and source[j + 1] == "{":
                frame.is_dynamic = True
                stack.append(_RubyScanFrame(kind="interp", depth=1))
                j += 2
                continue
            if c == "\n":
                newlines += 1
            j += 1
            continue

        if frame.kind == "backtick":
            if c == "\\":
                if j + 1 < n and source[j + 1] == "\n":
                    newlines += 1
                j = min(j + 2, n)
                continue
            if c == "`":
                body_end = j
                j += 1
                stack.pop()
                if not stack:
                    close_body_end = body_end
                    closed = True
                continue
            if c == "#" and j + 1 < n and source[j + 1] == "{":
                stack.append(_RubyScanFrame(kind="interp", depth=1))
                j += 2
                continue
            if c == "\n":
                newlines += 1
            j += 1
            continue

        # frame.kind == "percent"
        if c == "\\":
            if frame.is_interp:
                if j + 1 < n and source[j + 1] == "\n":
                    newlines += 1
                j = min(j + 2, n)
                continue
            if j + 1 < n and (
                source[j + 1] in {"\\", frame.close_delim}
                or (frame.is_paired and source[j + 1] == frame.open_delim)
            ):
                j += 2
                continue
        if frame.is_interp and c == "#" and j + 1 < n and source[j + 1] == "{":
            frame.is_dynamic = True
            stack.append(_RubyScanFrame(kind="interp", depth=1))
            j += 2
            continue
        if frame.is_paired and c == frame.open_delim:
            frame.depth += 1
            j += 1
            continue
        if c == frame.close_delim:
            frame.depth -= 1
            if frame.depth == 0:
                body_end = j
                j += 1
                if frame.spec == "r":
                    if steps_left is None:
                        while j < n and source[j].isalpha():
                            j += 1
                    else:
                        while j < n and source[j].isalpha():
                            if steps_left <= 0:
                                return (
                                    j,
                                    close_body_end,
                                    newlines,
                                    False,
                                    max_steps if max_steps is not None else 0,
                                )
                            steps_left -= 1
                            j += 1
                stack.pop()
                if not stack:
                    close_body_end = body_end
                    closed = True
                continue
            j += 1
            continue
        if c == "\n":
            newlines += 1
        j += 1

    steps_used = 0 if (max_steps is None or steps_left is None) else (max_steps - steps_left)
    return j, close_body_end, newlines, closed, steps_used


def _scan_ruby_interp_expr(source: str, start: int) -> tuple[int, int]:
    """Scan inside Ruby `#{...}` interpolation until matching `}`."""
    end_pos, _body_end, newlines, _closed, _steps = _scan_ruby_nested(
        source, start, _RubyScanFrame(kind="interp", depth=1)
    )
    return end_pos, newlines


def _scan_ruby_backtick(source: str, start: int) -> tuple[int, str, int]:
    """Scan a Ruby backtick command literal `` `...` `` with escapes and `#{...}` interpolation."""
    end_pos, body_end, newlines, _closed, _steps = _scan_ruby_nested(
        source, start + 1, _RubyScanFrame(kind="backtick")
    )
    return end_pos, source[start + 1 : body_end], newlines


def _scan_ruby_double_quote(source: str, start: int) -> tuple[int, str, str, int]:
    frame = _RubyScanFrame(kind="dquote")
    end_pos, body_end, newlines, _closed, _steps = _scan_ruby_nested(source, start + 1, frame)
    raw = source[start + 1 : body_end]
    if frame.is_dynamic:
        return end_pos, "TEMPLATE_DYNAMIC", raw, newlines
    return end_pos, "STRING", decode_c_string(raw), newlines


def _try_ruby_percent_literal(
    source: str,
    start: int,
    tokens: Sequence[Token] = (),
    line: int | None = None,
) -> tuple[int, str, str, int] | None:
    """Match Ruby `%q(...)`, `%Q(...)`, `%w[...]`, `%W[...]`, `%r/.../`, `%x(...)`, `%i(...)`, `%I(...)`, `%s(...)`, `%(...)`."""
    hdr = _parse_ruby_percent_header(source, start, tokens, line)
    if hdr is None:
        return None
    spec, open_delim, close_delim, is_interp, is_paired, body_start = hdr
    frame = _RubyScanFrame(
        kind="percent",
        depth=1,
        spec=spec,
        open_delim=open_delim,
        close_delim=close_delim,
        is_interp=is_interp,
        is_paired=is_paired,
    )
    end_pos, body_end, newlines, closed, _steps = _scan_ruby_nested(source, body_start, frame)
    body = source[body_start:body_end]
    if frame.is_dynamic:
        return end_pos, "TEMPLATE_DYNAMIC", body, newlines
    if not closed:
        return end_pos, "RAW_STRING", body, newlines
    kind = "STRING" if spec in {"q", "Q", ""} else "RAW_STRING"
    val = decode_c_string(body) if spec in {"Q", ""} else body
    return end_pos, kind, val, newlines


def _try_ruby_heredoc_opener(
    source: str,
    start: int,
    tokens: Sequence[Token],
    line: int,
) -> tuple[int, str, bool, bool] | None:
    """Match `<<EOF`, `<<-EOF`, `<<~EOF`, `<<'EOF'`, `<<~'EOF'`, `<<"EOF"`, etc.

    Returns `(end_pos, label, allow_indent, is_interpolated)` or `None`.
    """
    n = len(source)
    if not source.startswith("<<", start):
        return None
    if start > 0 and (
        source[start - 1].isalnum()
        or source[start - 1] in {"_", "?", "!", ")", "]", "}", '"', "'"}
    ):
        return None
    if tokens:
        prev = tokens[-1]
        if prev.line == line:
            if prev.kind == "IDENT" and prev.value == "class":
                return None
            if prev.kind in _RUBY_VALUE_END_KINDS or (
                prev.kind == "PUNCT" and prev.value in {")", "]", "}"}
            ):
                return None
    p = start + 2
    allow_indent = False
    if p < n and source[p] in {"-", "~"}:
        allow_indent = True
        p += 1
    quote = ""
    if p < n and source[p] in {"'", '"', "`"}:
        quote = source[p]
        p += 1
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


def _consume_pending_heredocs(
    source: str,
    start: int,
    pending: list[tuple[int, str, bool, bool]],
    tokens: list[Token],
) -> tuple[int, int]:
    """Consume queued heredoc bodies starting at `start` (immediately after a newline)."""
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
        is_dyn = is_interp and ("#{" in body)
        old_tok = tokens[tok_idx]
        tokens[tok_idx] = Token(
            "TEMPLATE_DYNAMIC" if is_dyn else "RAW_STRING",
            body,
            old_tok.line,
        )

    pending.clear()
    return cur, lines_added


def _ruby_can_start_regex(tokens: Sequence[Token], source: str, idx: int) -> bool:
    if not tokens:
        return True
    prev = tokens[-1]
    if prev.kind == "IDENT":
        if prev.value in _RUBY_REGEX_PRECEDING_KEYWORDS:
            return True
        # Unparenthesized method call with regex arg: `match /don't/`
        # (whitespace before `/`, non-whitespace and non-`=` immediately after `/`)
        if (
            idx > 0
            and source[idx - 1] in {" ", "\t", "\n", "\r"}
            and idx + 1 < len(source)
            and source[idx + 1] not in {" ", "\t", "\n", "\r", "="}
        ):
            return True
        return False
    if prev.kind == "KW_KEY":
        return True
    if prev.kind == "PUNCT":
        return prev.value not in {")", "]", "}"}
    return False


def _tokenize_ruby(source: str) -> list[Token]:
    """Pure-stdlib Ruby tokenizer handling comments, `=begin/=end`, strings, `%` literals, heredocs, symbols."""
    tokens: list[Token] = []
    pending_heredocs: list[tuple[int, str, bool, bool]] = []
    i = 0
    n = len(source)
    line = 1
    # Lazy 2-state memoization for failed speculative regex scans:
    # bit 1 = failed with in_class=False, bit 2 = failed with in_class=True
    failed_regex_states: bytearray | None = None
    # Cumulative O(N) step budget across failed speculative `#{...}` scans inside `/.../`
    failed_interp_budget = max(4096, 2 * n)

    while i < n:
        ch = source[i]

        # Column-0 `__END__` data section terminator
        if (
            ch == "_"
            and (i == 0 or source[i - 1] == "\n")
            and source.startswith("__END__", i)
            and (i + 7 == n or source[i + 7] in {"\n", "\r"})
        ):
            break

        # Column-0 `=begin` ... `=end` block comment
        if (
            ch == "="
            and (i == 0 or source[i - 1] == "\n")
            and source.startswith("=begin", i)
            and (i + 6 == n or source[i + 6].isspace())
        ):
            nl = source.find("\n", i + 6)
            if nl == -1:
                break
            line += 1
            cur = nl + 1
            while cur < n:
                nxt_nl = source.find("\n", cur)
                line_end = n if nxt_nl == -1 else nxt_nl
                raw_line = source[cur:line_end].rstrip("\r")
                if raw_line == "=end" or (
                    raw_line.startswith("=end") and raw_line[4].isspace()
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

        # Newline (flush pending heredocs)
        if ch == "\n":
            line += 1
            i += 1
            if pending_heredocs:
                i, added = _consume_pending_heredocs(source, i, pending_heredocs, tokens)
                line += added
            continue

        if ch.isspace():
            i += 1
            continue

        # `#` line comment (leave newline for heredoc flush!)
        if ch == "#":
            nl = source.find("\n", i + 1)
            if nl == -1:
                break
            i = nl
            continue

        # Heredoc opener `<<EOF`, `<<-EOF`, `<<~'EOF'`, etc.
        if ch == "<" and source.startswith("<<", i):
            hdoc = _try_ruby_heredoc_opener(source, i, tokens, line)
            if hdoc is not None:
                end_pos, label, allow_indent, is_interp = hdoc
                tok_idx = len(tokens)
                tokens.append(Token("RAW_STRING", "", line))
                pending_heredocs.append((tok_idx, label, allow_indent, is_interp))
                i = end_pos
                continue

        # Single-quoted string `'...'`
        if ch == "'":
            end_pos, val, added = _scan_ruby_single_quote(source, i)
            tokens.append(Token("STRING", val, line))
            line += added
            i = end_pos
            continue

        # Double-quoted string `"..."` with `#{...}`
        if ch == '"':
            end_pos, kind, val, added = _scan_ruby_double_quote(source, i)
            tokens.append(Token(kind, val, line))
            line += added
            i = end_pos
            continue

        # Backtick command literal `` `...` `` (preserving `def \`(...)` and `obj.\`(...)`)
        if ch == "`" and not (
            tokens
            and (
                (tokens[-1].kind == "IDENT" and tokens[-1].value == "def")
                or (tokens[-1].kind == "PUNCT" and tokens[-1].value == ".")
            )
        ):
            end_pos, raw, added = _scan_ruby_backtick(source, i)
            tokens.append(Token("TEMPLATE_DYNAMIC", raw, line))
            line += added
            i = end_pos
            continue

        # Percent literals `%q`, `%Q`, `%w`, `%W`, `%r`, `%x`, `%i`, `%I`, `%s`, `%(...)`
        if ch == "%":
            pct = _try_ruby_percent_literal(source, i, tokens, line)
            if pct is not None:
                end_pos, kind, val, added = pct
                tokens.append(Token(kind, val, line))
                line += added
                i = end_pos
                continue

        # Single-line regex literal `/.../`
        if ch == "/" and _ruby_can_start_regex(tokens, source, i):
            j = i + 1
            in_class = False
            closed = False
            regex_newlines = 0
            scan_interp_steps = 0
            visited: list[tuple[int, int]] = []
            while j < n:
                bit = 2 if in_class else 1
                if failed_regex_states is not None and (failed_regex_states[j] & bit):
                    break
                visited.append((j, bit))
                c = source[j]
                if c == "\\":
                    if j + 1 < n and source[j + 1] == "\n":
                        regex_newlines += 1
                    j += 2
                    continue
                if c == "#" and j + 1 < n and source[j + 1] == "{":
                    remaining = failed_interp_budget - scan_interp_steps
                    if remaining <= 0:
                        break
                    interp_end, _body_end, added, interp_closed, used = _scan_ruby_nested(
                        source,
                        j + 2,
                        _RubyScanFrame(kind="interp", depth=1),
                        max_steps=remaining,
                    )
                    scan_interp_steps += used
                    if not interp_closed:
                        j = interp_end
                        break
                    j = interp_end
                    regex_newlines += added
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
                line += regex_newlines
                i = j
                continue
            if scan_interp_steps:
                failed_interp_budget = max(0, failed_interp_budget - scan_interp_steps)
            if visited:
                if failed_regex_states is None:
                    failed_regex_states = bytearray(n)
                for pos, state_bit in visited:
                    failed_regex_states[pos] |= state_bit

        # Symbols `:foo`, `:"foo"`, `:'foo'` (preserving `::`)
        if ch == ":" and not source.startswith("::", i):
            if i == 0 or not (source[i - 1].isalnum() or source[i - 1] in {"_", ")", "]", ":"}):
                if i + 1 < n and source[i + 1] == '"':
                    end_pos, _kind, val, added = _scan_ruby_double_quote(source, i + 1)
                    tokens.append(Token("SYMBOL", val, line))
                    line += added
                    i = end_pos
                    continue
                if i + 1 < n and source[i + 1] == "'":
                    end_pos, val, added = _scan_ruby_single_quote(source, i + 1)
                    tokens.append(Token("SYMBOL", val, line))
                    line += added
                    i = end_pos
                    continue
                if i + 1 < n and (source[i + 1].isalpha() or source[i + 1] == "_"):
                    j = i + 2
                    while j < n and (source[j].isalnum() or source[j] == "_"):
                        j += 1
                    if j < n and source[j] in {"?", "!", "="}:
                        j += 1
                    tokens.append(Token("SYMBOL", source[i + 1 : j], line))
                    i = j
                    continue

        # Instance / class / global variables `@foo`, `@@foo`, `$foo`
        if ch in {"@", "$"}:
            p = i + 1
            if ch == "@" and p < n and source[p] == "@":
                p += 1
            if p < n and (source[p].isalpha() or source[p] == "_"):
                j = p + 1
                while j < n and (source[j].isalnum() or source[j] == "_"):
                    j += 1
                tokens.append(Token("VAR", source[i:j], line))
                i = j
                continue

        # Identifiers and keyword hash keys (`end:`, `do:`, `test:`)
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            if j < n and source[j] in {"?", "!"}:
                j += 1
            ident = source[i:j]
            if j < n and source[j] == ":" and not source.startswith("::", j):
                tokens.append(Token("KW_KEY", ident, line))
                i = j + 1
                continue
            tokens.append(Token("IDENT", ident, line))
            i = j
            continue

        # Numbers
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


def _is_ruby_member_access(tokens: Sequence[Token], idx: int) -> bool:
    if idx == 0:
        return False
    prev = tokens[idx - 1]
    if prev.kind == "PUNCT" and prev.value == ".":
        return True
    if (
        prev.kind == "PUNCT"
        and prev.value == ":"
        and idx >= 2
        and tokens[idx - 2].kind == "PUNCT"
        and tokens[idx - 2].value == ":"
    ):
        return True
    return False


def _is_ruby_stmt_start(tokens: Sequence[Token], idx: int) -> bool:
    if idx == 0:
        return True
    prev = tokens[idx - 1]
    if prev.line < tokens[idx].line:
        return True
    if prev.kind == "PUNCT" and prev.value in {";", "{", "}"}:
        return True
    if prev.kind == "IDENT" and prev.value in {"do", "then", "else"}:
        return True
    if prev.kind == "PUNCT" and prev.value == "|":
        # Block param list `|x| it "foo" do`
        return True
    return False


def _is_ruby_cond_opener(tokens: Sequence[Token], idx: int) -> bool:
    """Return True if `if`/`unless`/`while`/`until`/`for` opens a block (not postfix modifier)."""
    if idx == 0:
        return True
    prev = tokens[idx - 1]
    if prev.line < tokens[idx].line:
        return True
    if prev.kind == "PUNCT" and prev.value in {";", "(", "[", "{", ",", "=", "?", ":", "|"}:
        return True
    if prev.kind == "KW_KEY":
        return True
    if prev.kind == "IDENT" and prev.value in _RUBY_COND_START_PREV_IDENTS:
        return True
    if (
        prev.kind == "PUNCT"
        and prev.value == ">"
        and idx >= 2
        and tokens[idx - 2].kind == "PUNCT"
        and tokens[idx - 2].value in {"=", "-"}
    ):
        return True
    return False


def _is_ruby_endless_def(tokens: Sequence[Token], def_idx: int) -> bool:
    """Return True if `def name[(args)] = expr` is a Ruby 3.0+ endless method without `end`."""
    total = len(tokens)
    line_no = tokens[def_idx].line
    pos = def_idx + 1
    # Skip optional receiver `self.` / `Const.` / `var.`
    if (
        pos + 2 < total
        and tokens[pos].kind in {"IDENT", "VAR"}
        and tokens[pos + 1].kind == "PUNCT"
        and tokens[pos + 1].value == "."
    ):
        pos += 2
    if pos >= total or tokens[pos].line != line_no:
        return False

    # Consume method name (identifier, setter `name=`, or operator `==`, `!=`, `<=`, `>=`, `<=>`, `===`, `=~`, `[]=`, etc.)
    if tokens[pos].kind == "IDENT":
        pos += 1
        # Setter `def name=(val)` — `=` immediately followed by `(` is part of method name
        if (
            pos + 1 < total
            and tokens[pos].line == line_no
            and tokens[pos].kind == "PUNCT"
            and tokens[pos].value == "="
            and tokens[pos + 1].kind == "PUNCT"
            and tokens[pos + 1].value == "("
        ):
            pos += 1
    elif tokens[pos].kind == "PUNCT":
        # Operator method names: `[]`, `[]=`, `<=>`, `===`, `==`, `!=`, `<=`, `>=`, `=~`, `!~`, `<<`, `>>`, `**`, etc.
        if (
            tokens[pos].value == "["
            and pos + 1 < total
            and tokens[pos + 1].kind == "PUNCT"
            and tokens[pos + 1].value == "]"
        ):
            pos += 2
            if pos < total and tokens[pos].kind == "PUNCT" and tokens[pos].value == "=":
                pos += 1
        else:
            op_start = pos
            while (
                pos < total
                and pos - op_start < 3
                and tokens[pos].line == line_no
                and tokens[pos].kind == "PUNCT"
                and tokens[pos].value in {"=", "!", "<", ">", "~", "+", "-", "*", "/", "%", "&", "|", "^", "@", "`"}
            ):
                pos += 1
    else:
        return False

    if pos < total and tokens[pos].line == line_no and tokens[pos].kind == "PUNCT" and tokens[pos].value == "(":
        after = skip_balanced(tokens, pos, "(", ")")
        if after is None:
            return False
        pos = after

    return (
        pos < total
        and tokens[pos].line == line_no
        and tokens[pos].kind == "PUNCT"
        and tokens[pos].value == "="
        and not (
            pos + 1 < total
            and tokens[pos + 1].kind == "PUNCT"
            and tokens[pos + 1].value in {"=", ">", "~"}
        )
    )


def _is_ruby_hash_brace(tokens: Sequence[Token], brace_idx: int) -> bool:
    """Return True if `{` at `brace_idx` is a hash-literal argument rather than a block opener."""
    if brace_idx == 0:
        return False
    prev = tokens[brace_idx - 1]
    if prev.kind == "KW_KEY":
        return True
    if prev.kind == "PUNCT":
        if prev.value in {",", "(", "[", "="}:
            return True
        if (
            prev.value == ">"
            and brace_idx >= 2
            and tokens[brace_idx - 2].kind == "PUNCT"
            and tokens[brace_idx - 2].value == "="
        ):
            return True
    return False


def _extract_ruby_call_first_arg(
    tokens: Sequence[Token],
    start_idx: int,
    stmt_line: int,
) -> tuple[list[Token], bool, int, int | None]:
    """Parse first argument of a Ruby call (`foo("a", ...)` or `foo "a", ...`) and resolve block `do`/`{`.

    Returns `(first_arg_tokens, is_valid_call, resume_idx, block_idx)`.
    """
    total = len(tokens)
    if start_idx >= total:
        return [], False, start_idx, None

    arg_tokens: list[Token] = []
    scan = start_idx

    # Parenthesized call `it("name", ...) do` / `it("name") { ... }`
    if tokens[scan].kind == "PUNCT" and tokens[scan].value == "(":
        depth = 0
        pos = scan + 1
        while pos < total:
            tk = tokens[pos]
            if tk.kind == "PUNCT" and tk.value in {"(", "[", "{"}:
                depth += 1
                arg_tokens.append(tk)
            elif tk.kind == "PUNCT" and tk.value in {")", "]", "}"}:
                if depth == 0 and tk.value == ")":
                    break
                depth = max(0, depth - 1)
                arg_tokens.append(tk)
            elif tk.kind == "PUNCT" and tk.value == "," and depth == 0:
                break
            else:
                arg_tokens.append(tk)
            pos += 1
        after_call = skip_balanced(tokens, scan, "(", ")")
        if after_call is None:
            return arg_tokens, False, scan + 1, None
        has_block = after_call < total and (
            (tokens[after_call].kind == "IDENT" and tokens[after_call].value == "do")
            or (tokens[after_call].kind == "PUNCT" and tokens[after_call].value == "{")
        )
        if has_block:
            return arg_tokens, True, after_call, after_call
        is_pending = (
            after_call >= total
            or tokens[after_call].line > tokens[after_call - 1].line
            or (tokens[after_call].kind == "PUNCT" and tokens[after_call].value in {";", "}"})
            or (tokens[after_call].kind == "IDENT" and tokens[after_call].value == "end")
        )
        return arg_tokens, is_pending, after_call, None

    # Unparenthesized call: reject member access, assignment, or infix operator right after keyword
    if tokens[scan].line > stmt_line:
        return [], False, scan, None
    if tokens[scan].kind == "PUNCT" and tokens[scan].value in _RUBY_NON_ARG_START_PUNCTS:
        return [], False, scan, None

    depth = 0
    pos = scan
    cur_line = stmt_line
    collecting_first = True

    while pos < total:
        tk = tokens[pos]
        if depth == 0 and tk.line > cur_line:
            break
        if depth == 0 and tk.kind == "IDENT" and tk.value == "do":
            return arg_tokens, True, pos, pos
        if depth == 0 and tk.kind == "PUNCT" and tk.value == "{":
            if _is_ruby_hash_brace(tokens, pos):
                after_hash = skip_balanced(tokens, pos, "{", "}")
                if after_hash is None:
                    return arg_tokens, False, pos + 1, None
                if collecting_first:
                    arg_tokens.extend(tokens[pos:after_hash])
                pos = after_hash
                cur_line = tokens[pos - 1].line
                continue
            return arg_tokens, True, pos, pos
        if depth == 0 and tk.kind == "PUNCT" and tk.value in {";", "}"}:
            break
        if depth == 0 and tk.kind == "IDENT" and tk.value == "end":
            break
        if depth == 0 and tk.kind == "PUNCT" and tk.value == ",":
            collecting_first = False
            pos += 1
            # Trailing comma continues onto the next line in Ruby
            if pos < total and tokens[pos].line > cur_line:
                cur_line = tokens[pos].line
            continue
        if tk.kind == "PUNCT" and tk.value in {"(", "["}:
            depth += 1
        elif tk.kind == "PUNCT" and tk.value in {")", "]"}:
            depth = max(0, depth - 1)
        if collecting_first:
            arg_tokens.append(tk)
        cur_line = tk.line
        pos += 1

    # No block found; valid only as a clean statement-ending pending call
    if pos < total and tokens[pos].line == cur_line:
        if not (
            (tokens[pos].kind == "PUNCT" and tokens[pos].value in {";", "}"})
            or (tokens[pos].kind == "IDENT" and tokens[pos].value == "end")
        ):
            return arg_tokens, False, pos, None
    return arg_tokens, True, pos, None


def discover_ruby_tests(path: Path) -> DiscoveredFileTests:
    """Extract RSpec, Minitest, Rails ActiveSupport, and InSpec tests from a Ruby test file."""
    source = path.read_text(encoding="utf-8")
    tokens = _tokenize_ruby(source)
    total = len(tokens)

    # Unified scope stack entries: (close_kind: "end" | "}", role: "class" | "describe" | "other", name)
    scope_stack: list[tuple[str, str, str | None]] = []
    describe_block_indices: dict[int, str] = {}
    in_loop_header = False
    loop_header_line = -1

    raw_literals: list[tuple[tuple[str, ...], str]] = []
    dynamic_count = 0

    def _current_describe_scope() -> tuple[str, ...]:
        return tuple(name for _ck, role, name in scope_stack if role == "describe" and name is not None)

    def _current_class_scope() -> tuple[str, ...]:
        return tuple(name for _ck, role, name in scope_stack if role == "class" and name is not None)

    i = 0
    while i < total:
        tk = tokens[i]

        if in_loop_header and (
            tk.line > loop_header_line or (tk.kind == "PUNCT" and tk.value == ";")
        ):
            in_loop_header = False

        # Brace blocks `{ ... }`
        if tk.kind == "PUNCT" and tk.value == "{":
            suite_name = describe_block_indices.pop(i, None)
            if suite_name is not None:
                scope_stack.append(("}", "describe", suite_name))
            else:
                scope_stack.append(("}", "other", None))
            i += 1
            continue

        if tk.kind == "PUNCT" and tk.value == "}":
            for k in range(len(scope_stack) - 1, -1, -1):
                if scope_stack[k][0] == "}":
                    scope_stack.pop(k)
                    break
            i += 1
            continue

        # `end` closes the innermost `"end"` scope
        if tk.kind == "IDENT" and tk.value == "end" and not _is_ruby_member_access(tokens, i):
            for k in range(len(scope_stack) - 1, -1, -1):
                if scope_stack[k][0] == "end":
                    scope_stack.pop(k)
                    break
            in_loop_header = False
            i += 1
            continue

        # `do` opens an `"end"` scope (unless consuming optional `for`/`while`/`until` header `do`)
        if tk.kind == "IDENT" and tk.value == "do" and not _is_ruby_member_access(tokens, i):
            if in_loop_header:
                in_loop_header = False
                i += 1
                continue
            suite_name = describe_block_indices.pop(i, None)
            if suite_name is not None:
                scope_stack.append(("end", "describe", suite_name))
            else:
                scope_stack.append(("end", "other", None))
            i += 1
            continue

        # `class <Name>` / `class << self`
        if tk.kind == "IDENT" and tk.value == "class" and not _is_ruby_member_access(tokens, i):
            if (
                i + 2 < total
                and tokens[i + 1].kind == "PUNCT"
                and tokens[i + 1].value == "<"
                and tokens[i + 2].kind == "PUNCT"
                and tokens[i + 2].value == "<"
            ):
                scope_stack.append(("end", "other", None))
                i += 3
                continue
            if i + 1 < total and tokens[i + 1].kind == "IDENT":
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
                scope_stack.append(("end", "class", ".".join(parts)))
                i = pos
                continue
            scope_stack.append(("end", "other", None))
            i += 1
            continue

        # `def <name>` (Minitest `def test_*`)
        if tk.kind == "IDENT" and tk.value == "def" and not _is_ruby_member_access(tokens, i):
            endless = _is_ruby_endless_def(tokens, i)
            if not endless:
                scope_stack.append(("end", "other", None))
            if i + 1 < total and tokens[i + 1].kind == "IDENT":
                is_singleton = (
                    i + 2 < total
                    and tokens[i + 2].kind == "PUNCT"
                    and tokens[i + 2].value == "."
                )
                if not is_singleton and tokens[i + 1].value.startswith("test_"):
                    cls_scope = _current_class_scope()
                    qual = ".".join((*cls_scope, tokens[i + 1].value)) if cls_scope else tokens[i + 1].value
                    raw_literals.append(((), qual))
                i += 2
                continue
            i += 1
            continue

        # Other always-block openers: `module`, `begin`, `case`
        if (
            tk.kind == "IDENT"
            and tk.value in {"module", "begin", "case"}
            and not _is_ruby_member_access(tokens, i)
        ):
            scope_stack.append(("end", "other", None))
            i += 1
            continue

        # Conditional block openers (`if`, `unless`, `while`, `until`, `for`) — skip postfix modifiers
        if (
            tk.kind == "IDENT"
            and tk.value in _RUBY_COND_BLOCK_OPENERS
            and not _is_ruby_member_access(tokens, i)
            and _is_ruby_cond_opener(tokens, i)
        ):
            scope_stack.append(("end", "other", None))
            if tk.value in _RUBY_LOOP_HEADER_KEYWORDS:
                in_loop_header = True
                loop_header_line = tk.line
            i += 1
            continue

        # `RSpec.describe ...`
        is_rspec_describe = (
            tk.kind == "IDENT"
            and tk.value == "RSpec"
            and _is_ruby_stmt_start(tokens, i)
            and i + 2 < total
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].value == "."
            and tokens[i + 2].kind == "IDENT"
            and tokens[i + 2].value in _RUBY_RSPEC_SUITES
        )
        if is_rspec_describe or (
            tk.kind == "IDENT"
            and tk.value in _RUBY_RSPEC_SUITES
            and not _is_ruby_member_access(tokens, i)
            and _is_ruby_stmt_start(tokens, i)
        ):
            arg_start = i + 3 if is_rspec_describe else i + 1
            arg_tokens, ok, resume_idx, block_idx = _extract_ruby_call_first_arg(
                tokens, arg_start, tk.line
            )
            if ok and block_idx is not None and arg_tokens:
                if len(arg_tokens) == 1 and arg_tokens[0].kind in {"STRING", "RAW_STRING", "IDENT"}:
                    describe_block_indices[block_idx] = arg_tokens[0].value
                elif all(
                    t.kind == "IDENT" or (t.kind == "PUNCT" and t.value == ":") for t in arg_tokens
                ):
                    describe_block_indices[block_idx] = "".join(t.value for t in arg_tokens).replace(
                        "::", "."
                    )
            i = resume_idx if resume_idx > i else i + 1
            continue

        # RSpec examples: `it`, `specify`, `example`, `scenario`, `xit`, `fit`
        if (
            tk.kind == "IDENT"
            and tk.value in _RUBY_RSPEC_EXAMPLES
            and not _is_ruby_member_access(tokens, i)
            and _is_ruby_stmt_start(tokens, i)
        ):
            arg_tokens, ok, resume_idx, block_idx = _extract_ruby_call_first_arg(
                tokens, i + 1, tk.line
            )
            if ok and arg_tokens:
                scope = _current_describe_scope()
                if len(arg_tokens) == 1 and arg_tokens[0].kind in {"STRING", "RAW_STRING"}:
                    raw_literals.append((scope, arg_tokens[0].value))
                elif block_idx is not None:
                    dynamic_count += 1
            i = resume_idx if resume_idx > i else i + 1
            continue

        # Rails ActiveSupport `test "description" do ... end`
        if (
            tk.kind == "IDENT"
            and tk.value == "test"
            and not _is_ruby_member_access(tokens, i)
            and _is_ruby_stmt_start(tokens, i)
            and i + 1 < total
        ):
            arg_tokens, ok, resume_idx, block_idx = _extract_ruby_call_first_arg(
                tokens, i + 1, tk.line
            )
            if ok and block_idx is not None and arg_tokens:
                scope = _current_describe_scope() or _current_class_scope()
                if len(arg_tokens) == 1 and arg_tokens[0].kind in {"STRING", "RAW_STRING"}:
                    raw_literals.append((scope, arg_tokens[0].value))
                else:
                    dynamic_count += 1
            i = resume_idx if resume_idx > i else i + 1
            continue

        # InSpec `control 'id' do ... end`
        if (
            tk.kind == "IDENT"
            and tk.value == "control"
            and not _is_ruby_member_access(tokens, i)
            and _is_ruby_stmt_start(tokens, i)
        ):
            arg_tokens, ok, resume_idx, block_idx = _extract_ruby_call_first_arg(
                tokens, i + 1, tk.line
            )
            has_do = (
                block_idx is not None
                and tokens[block_idx].kind == "IDENT"
                and tokens[block_idx].value == "do"
            )
            if ok and has_do and len(arg_tokens) == 1 and arg_tokens[0].kind in {"STRING", "RAW_STRING"}:
                raw_literals.append((_current_describe_scope(), arg_tokens[0].value))
            i = resume_idx if resume_idx > i else i + 1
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
