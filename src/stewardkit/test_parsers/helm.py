"""Static Helm `helm-unittest` (`*_test.yaml`, `*_test.yml`) test discovery."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from pathlib import Path
import re

from stewardkit.test_parsers._c_family import DiscoveredFileTests

_HELM_TEST_FILE_RE = re.compile(r"_test\.ya?ml$", re.IGNORECASE)
_BLOCK_HEADER_RE = re.compile(r"^([|>])(?:([+-])([1-9])?|([1-9])([+-])?)?(?:[ \t]+(?:#.*)?)?$")
_YAML_PREFIX_RE = re.compile(r"^(?:![^\s,[\]{}]*|&[^\s,[\]{}]+)(?:[ \t]+|$)")

_YAML_SIMPLE_ESCAPES = {
    "0": "\0",
    "a": "\a",
    "b": "\b",
    "t": "\t",
    "\t": "\t",
    "n": "\n",
    "v": "\v",
    "f": "\f",
    "r": "\r",
    "e": "\x1b",
    " ": " ",
    '"': '"',
    "/": "/",
    "\\": "\\",
}


def is_helm_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches Helm unittest naming (`*_test.yaml`, `*_test.yml`, case-insensitive)."""
    del rel_posix
    return bool(_HELM_TEST_FILE_RE.search(path.name))


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _is_blank_or_comment(line: str) -> bool:
    stripped = line.lstrip(" \t")
    return not stripped or stripped.startswith("#")


def _is_doc_marker(line: str) -> bool:
    """Return True if `line` is a top-level YAML `---` or `...` document marker."""
    if len(line) >= 3 and line[:3] in {"---", "..."}:
        return len(line) == 3 or line[3] in {" ", "\t"}
    return False


def _strip_yaml_comment(text: str) -> str:
    """Strip an unquoted YAML `# comment` (only at start or preceded by space/tab)."""
    for idx, ch in enumerate(text):
        if ch == "#" and (idx == 0 or text[idx - 1] in {" ", "\t"}):
            return text[:idx].rstrip(" \t")
    return text.rstrip(" \t")


def _strip_yaml_prefixes(text: str) -> str:
    """Strip optional leading YAML tags (`!!str`, `!tag`) and anchors (`&name`)."""
    s = text.lstrip(" \t")
    while s:
        m = _YAML_PREFIX_RE.match(s)
        if m is None:
            break
        s = s[m.end() :].lstrip(" \t")
    return s


def _parse_block_scalar_header(text: str) -> tuple[str, int | None] | None:
    """If `text` is a YAML block scalar indicator (`|`, `>`, `|-`, `>-2`, etc.), return `(style, indent)`."""
    s = _strip_yaml_prefixes(text)
    if not s or s[0] not in {"|", ">"}:
        return None
    m = _BLOCK_HEADER_RE.match(s)
    if m is None:
        return None
    style = m.group(1)
    indent_str = m.group(3) or m.group(4)
    return style, int(indent_str) if indent_str else None


def _consume_block_scalar(
    lines: Sequence[str],
    start_idx: int,
    parent_indent: int,
    explicit_indent: int | None,
) -> tuple[int, list[str]]:
    """Consume all lines belonging to a YAML block scalar; return `(next_idx, body_lines)`."""
    total = len(lines)
    min_indent = parent_indent + explicit_indent if explicit_indent is not None else None
    body_lines: list[str] = []
    j = start_idx

    while j < total:
        raw = lines[j]
        if _is_doc_marker(raw):
            break
        if raw.strip(" \t") == "":
            body_lines.append("")
            j += 1
            continue
        ind = _indent_of(raw)
        if min_indent is None:
            if ind <= parent_indent:
                break
            min_indent = ind
        elif ind < min_indent:
            break
        body_lines.append(raw[min_indent:])
        j += 1

    return j, body_lines


def _decode_yaml_hex(text: str, start: int, width: int) -> tuple[str, int] | None:
    end = start + width
    if end > len(text):
        return None
    try:
        cp = int(text[start:end], 16)
    except ValueError:
        return None
    if cp > 0x10FFFF or (0xD800 <= cp <= 0xDFFF):
        return None
    return chr(cp), end


def _consume_double_quoted_scalar(
    lines: Sequence[str],
    line_idx: int,
    text: str,
) -> tuple[str, int]:
    """Scan a single- or multi-line YAML double-quoted scalar starting at `text[0] == '\"'`."""
    total = len(lines)
    cur_idx = line_idx
    cur = text
    j = 1
    out: list[str] = []

    while True:
        n = len(cur)
        while j < n:
            c = cur[j]
            if c == '"':
                return "".join(out), cur_idx + 1
            if c == "\\":
                if j + 1 >= n:
                    # Escaped line break: join directly with next line's stripped leading whitespace
                    if cur_idx + 1 < total:
                        if _is_doc_marker(lines[cur_idx + 1]):
                            return "".join(out), cur_idx + 1
                        cur_idx += 1
                        cur = lines[cur_idx].lstrip(" \t")
                        j = 0
                        n = len(cur)
                        continue
                    return "".join(out), cur_idx + 1
                nxt = cur[j + 1]
                if nxt in _YAML_SIMPLE_ESCAPES:
                    out.append(_YAML_SIMPLE_ESCAPES[nxt])
                    j += 2
                    continue
                if nxt == "x":
                    dec = _decode_yaml_hex(cur, j + 2, 2)
                    if dec is not None:
                        ch, j = dec
                        out.append(ch)
                        continue
                if nxt == "u":
                    dec = _decode_yaml_hex(cur, j + 2, 4)
                    if dec is not None:
                        ch, j = dec
                        out.append(ch)
                        continue
                if nxt == "U":
                    dec = _decode_yaml_hex(cur, j + 2, 8)
                    if dec is not None:
                        ch, j = dec
                        out.append(ch)
                        continue
                out.append(nxt)
                j += 2
                continue
            out.append(c)
            j += 1

        # Reached end of physical line without closing `"` -> fold newline into space
        if cur_idx + 1 >= total:
            return "".join(out), cur_idx + 1
        cur_idx += 1
        if _is_doc_marker(lines[cur_idx]):
            return "".join(out), cur_idx
        nxt_line = lines[cur_idx].lstrip(" \t")
        if out and not out[-1].isspace():
            out.append(" ")
        cur = nxt_line
        j = 0


def _consume_single_quoted_scalar(
    lines: Sequence[str],
    line_idx: int,
    text: str,
) -> tuple[str, int]:
    """Scan a single- or multi-line YAML single-quoted scalar starting at `text[0] == \"'\"`."""
    total = len(lines)
    cur_idx = line_idx
    cur = text
    j = 1
    out: list[str] = []

    while True:
        n = len(cur)
        while j < n:
            c = cur[j]
            if c == "'":
                if j + 1 < n and cur[j + 1] == "'":
                    out.append("'")
                    j += 2
                    continue
                return "".join(out), cur_idx + 1
            out.append(c)
            j += 1

        if cur_idx + 1 >= total:
            return "".join(out), cur_idx + 1
        cur_idx += 1
        if _is_doc_marker(lines[cur_idx]):
            return "".join(out), cur_idx
        nxt_line = lines[cur_idx].lstrip(" \t")
        if out and not out[-1].isspace():
            out.append(" ")
        cur = nxt_line
        j = 0


def _collect_flow_collection(
    lines: Sequence[str],
    line_idx: int,
    text: str,
) -> tuple[str, int]:
    """Collect a single- or multi-line YAML flow collection (`{...}` or `[...]`); return `(raw_text, next_idx)`."""
    total = len(lines)
    cur_idx = line_idx
    cur = text
    depth = 0
    in_quote: str | None = None
    chunks: list[str] = []

    while cur_idx < total:
        n = len(cur)
        j = 0
        while j < n:
            c = cur[j]
            if in_quote == '"':
                if c == "\\" and j + 1 < n:
                    j += 2
                    continue
                if c == '"':
                    in_quote = None
                j += 1
                continue
            if in_quote == "'":
                if c == "'":
                    if j + 1 < n and cur[j + 1] == "'":
                        j += 2
                        continue
                    in_quote = None
                j += 1
                continue
            if c == "#" and (j == 0 or cur[j - 1] in {" ", "\t"}):
                break
            if c in {'"', "'"} and (j == 0 or cur[j - 1] in {" ", "\t", "{", "[", ",", ":"}):
                in_quote = c
                j += 1
                continue
            if c in {"{", "["}:
                depth += 1
            elif c in {"}", "]"}:
                depth -= 1
                if depth <= 0:
                    chunks.append(cur[: j + 1])
                    return "\n".join(chunks), cur_idx + 1
            j += 1
        chunks.append(cur[:j])
        cur_idx += 1
        if cur_idx >= total or _is_doc_marker(lines[cur_idx]):
            return "\n".join(chunks), cur_idx
        cur = lines[cur_idx]
    return "\n".join(chunks), cur_idx


def _consume_flow_collection(
    lines: Sequence[str],
    line_idx: int,
    text: str,
) -> int:
    """Advance past a single- or multi-line YAML flow collection (`{...}` or `[...]`)."""
    _raw, next_idx = _collect_flow_collection(lines, line_idx, text)
    return next_idx


def _skip_flow_ws_and_comments(text: str, pos: int) -> int:
    """Advance past whitespace and YAML `#` comments inside flow text."""
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch in {" ", "\t", "\n", "\r"}:
            pos += 1
            continue
        if ch == "#" and (pos == 0 or text[pos - 1] in {" ", "\t", "\n", "\r"}):
            nl = text.find("\n", pos + 1)
            if nl == -1:
                return n
            pos = nl + 1
            continue
        break
    return pos


def _skip_flow_prefixes(text: str, pos: int) -> int:
    """Skip whitespace, comments, and optional YAML `!tag`/`&anchor` prefixes in flow text."""
    n = len(text)
    while True:
        pos = _skip_flow_ws_and_comments(text, pos)
        if pos >= n or text[pos] not in {"!", "&"}:
            return pos
        j = pos + 1
        while j < n and text[j] not in {" ", "\t", "\n", "\r", ",", "[", "]", "{", "}"}:
            j += 1
        if text[pos] == "&" and j == pos + 1:
            return pos
        pos = j


def _scan_flow_double_quoted(text: str, start: int) -> tuple[str, int]:
    """Scan a YAML double-quoted scalar inside flow text starting at `text[start] == '\"'`."""
    n = len(text)
    j = start + 1
    out: list[str] = []
    while j < n:
        c = text[j]
        if c == '"':
            return "".join(out), j + 1
        if c == "\\":
            if j + 1 >= n:
                return "".join(out), n
            nxt = text[j + 1]
            if nxt == "\n":
                j += 2
                while j < n and text[j] in {" ", "\t"}:
                    j += 1
                continue
            if nxt in _YAML_SIMPLE_ESCAPES:
                out.append(_YAML_SIMPLE_ESCAPES[nxt])
                j += 2
                continue
            if nxt == "x":
                dec = _decode_yaml_hex(text, j + 2, 2)
                if dec is not None:
                    ch, j = dec
                    out.append(ch)
                    continue
            if nxt == "u":
                dec = _decode_yaml_hex(text, j + 2, 4)
                if dec is not None:
                    ch, j = dec
                    out.append(ch)
                    continue
            if nxt == "U":
                dec = _decode_yaml_hex(text, j + 2, 8)
                if dec is not None:
                    ch, j = dec
                    out.append(ch)
                    continue
            out.append(nxt)
            j += 2
            continue
        if c == "\n":
            j += 1
            while j < n and text[j] in {" ", "\t"}:
                j += 1
            if out and not out[-1].isspace():
                out.append(" ")
            continue
        out.append(c)
        j += 1
    return "".join(out), n


def _scan_flow_single_quoted(text: str, start: int) -> tuple[str, int]:
    """Scan a YAML single-quoted scalar inside flow text starting at `text[start] == \"'\"`."""
    n = len(text)
    j = start + 1
    out: list[str] = []
    while j < n:
        c = text[j]
        if c == "'":
            if j + 1 < n and text[j + 1] == "'":
                out.append("'")
                j += 2
                continue
            return "".join(out), j + 1
        if c == "\n":
            j += 1
            while j < n and text[j] in {" ", "\t"}:
                j += 1
            if out and not out[-1].isspace():
                out.append(" ")
            continue
        out.append(c)
        j += 1
    return "".join(out), n


def _skip_nested_flow_collection(text: str, start: int) -> int:
    """Skip a nested `{...}` or `[...]` inside flow text, respecting quotes and comments."""
    n = len(text)
    j = start
    depth = 0
    in_quote: str | None = None
    while j < n:
        c = text[j]
        if in_quote == '"':
            if c == "\\" and j + 1 < n:
                j += 2
                continue
            if c == '"':
                in_quote = None
            j += 1
            continue
        if in_quote == "'":
            if c == "'":
                if j + 1 < n and text[j + 1] == "'":
                    j += 2
                    continue
                in_quote = None
            j += 1
            continue
        if c == "#" and (j == 0 or text[j - 1] in {" ", "\t", "\n", "\r"}):
            nl = text.find("\n", j + 1)
            if nl == -1:
                return n
            j = nl + 1
            continue
        if c in {'"', "'"} and (j == 0 or text[j - 1] in {" ", "\t", "\n", "\r", "{", "[", ",", ":"}):
            in_quote = c
            j += 1
            continue
        if c in {"{", "["}:
            depth += 1
        elif c in {"}", "]"}:
            depth -= 1
            if depth <= 0:
                return j + 1
        j += 1
    return n


_YAML_FLOW_INDICATORS: frozenset[str] = frozenset({",", "{", "}", "[", "]"})
_YAML_FLOW_COLON_FOLLOWERS: frozenset[str] = (
    frozenset({" ", "\t", "\n", "\r"}) | _YAML_FLOW_INDICATORS
)


def _scan_flow_plain(
    text: str,
    start: int,
    stop_chars: frozenset[str],
    *,
    stop_on_colon: bool = False,
) -> tuple[str, int]:
    """Scan an unquoted YAML plain scalar in flow context until a structural separator."""
    n = len(text)
    j = start
    while j < n:
        c = text[j]
        if c in stop_chars:
            break
        if (
            stop_on_colon
            and c == ":"
            and (j + 1 == n or text[j + 1] in _YAML_FLOW_COLON_FOLLOWERS)
        ):
            break
        if c == "#" and j > start and text[j - 1] in {" ", "\t", "\n", "\r"}:
            break
        j += 1
    raw = text[start:j].strip(" \t\r\n")
    if "\n" in raw:
        raw = " ".join(part.strip(" \t\r") for part in raw.splitlines() if part.strip(" \t\r"))
    return raw, j


def _extract_it_from_flow_mapping(text: str, start: int) -> tuple[str | None, int]:
    """Extract the top-level `it` scalar from a YAML flow mapping `{...}` starting at `start`."""
    n = len(text)
    if start >= n or text[start] != "{":
        return None, start
    pos = start + 1
    found_it: str | None = None

    while pos < n:
        pos = _skip_flow_ws_and_comments(text, pos)
        if pos >= n:
            break
        if text[pos] == "}":
            return found_it, pos + 1
        if text[pos] == ",":
            pos += 1
            continue

        prev_pos = pos
        pos = _skip_flow_prefixes(text, pos)
        if pos >= n or text[pos] in {",", "}"}:
            continue

        # Parse mapping key
        key: str | None = None
        if text[pos] == '"':
            key, pos = _scan_flow_double_quoted(text, pos)
        elif text[pos] == "'":
            key, pos = _scan_flow_single_quoted(text, pos)
        elif text[pos] in {"{", "["}:
            pos = _skip_nested_flow_collection(text, pos)
        else:
            key, pos = _scan_flow_plain(text, pos, _YAML_FLOW_INDICATORS, stop_on_colon=True)

        pos = _skip_flow_ws_and_comments(text, pos)
        if pos < n and text[pos] == ":":
            pos += 1
            pos = _skip_flow_prefixes(text, pos)
            if pos >= n or text[pos] in {",", "}"}:
                continue
            if key == "it":
                if text[pos] == '"':
                    val, pos = _scan_flow_double_quoted(text, pos)
                elif text[pos] == "'":
                    val, pos = _scan_flow_single_quoted(text, pos)
                elif text[pos] in {"{", "["}:
                    pos = _skip_nested_flow_collection(text, pos)
                    val = ""
                else:
                    val, pos = _scan_flow_plain(text, pos, _YAML_FLOW_INDICATORS)
                if val:
                    found_it = val
            else:
                if text[pos] == '"':
                    _v, pos = _scan_flow_double_quoted(text, pos)
                elif text[pos] == "'":
                    _v, pos = _scan_flow_single_quoted(text, pos)
                elif text[pos] in {"{", "["}:
                    pos = _skip_nested_flow_collection(text, pos)
                else:
                    _v, pos = _scan_flow_plain(text, pos, _YAML_FLOW_INDICATORS)
            continue

        if pos == prev_pos:
            pos += 1

    return found_it, n


def _extract_flow_tests_sequence(text: str) -> list[str]:
    """Extract top-level `it` titles from a flow-style `tests: [{it: "..."}]` sequence."""
    n = len(text)
    if not text or text[0] != "[":
        return []
    pos = 1
    titles: list[str] = []

    while pos < n:
        pos = _skip_flow_ws_and_comments(text, pos)
        if pos >= n or text[pos] == "]":
            break
        if text[pos] == ",":
            pos += 1
            continue

        prev_pos = pos
        pos = _skip_flow_prefixes(text, pos)
        if pos >= n or text[pos] in {",", "]"}:
            continue

        if text[pos] == "{":
            it_val, pos = _extract_it_from_flow_mapping(text, pos)
            if it_val:
                titles.append(it_val)
            continue
        if text[pos] == "[":
            pos = _skip_nested_flow_collection(text, pos)
            continue
        if text[pos] == '"':
            _v, pos = _scan_flow_double_quoted(text, pos)
            continue
        if text[pos] == "'":
            _v, pos = _scan_flow_single_quoted(text, pos)
            continue
        _v, pos = _scan_flow_plain(text, pos, _YAML_FLOW_INDICATORS)
        if pos == prev_pos:
            pos += 1

    return titles


def _skip_value_multiline_or_block(
    lines: Sequence[str],
    line_idx: int,
    raw_value: str,
    parent_indent: int,
) -> int:
    """Advance past any block scalar, multiline quoted scalar, or flow collection on a non-target line."""
    header = _parse_block_scalar_header(raw_value)
    if header is not None:
        _style, explicit_indent = header
        next_idx, _body = _consume_block_scalar(lines, line_idx + 1, parent_indent, explicit_indent)
        return next_idx
    s = _strip_yaml_prefixes(raw_value)
    if s.startswith('"'):
        _val, next_idx = _consume_double_quoted_scalar(lines, line_idx, s)
        return next_idx
    if s.startswith("'"):
        _val, next_idx = _consume_single_quoted_scalar(lines, line_idx, s)
        return next_idx
    if s.startswith(("{", "[")):
        return _consume_flow_collection(lines, line_idx, s)
    return line_idx + 1


def _parse_yaml_scalar(
    lines: Sequence[str],
    line_idx: int,
    raw_value: str,
    parent_indent: int,
) -> tuple[str | None, int]:
    """Parse a YAML scalar value (plain, single/double-quoted, or block scalar) for `suite:`/`it:`."""
    cur_idx = line_idx
    cur_raw = raw_value

    while True:
        header = _parse_block_scalar_header(cur_raw)
        if header is not None:
            _style, explicit_indent = header
            next_idx, body_lines = _consume_block_scalar(lines, cur_idx + 1, parent_indent, explicit_indent)
            folded = " ".join(ln.strip() for ln in body_lines if ln.strip())
            return (folded or None), next_idx

        s = _strip_yaml_prefixes(cur_raw)
        if s.startswith('"'):
            val, next_idx = _consume_double_quoted_scalar(lines, cur_idx, s)
            return (val or None), next_idx
        if s.startswith("'"):
            val, next_idx = _consume_single_quoted_scalar(lines, cur_idx, s)
            return (val or None), next_idx

        plain = _strip_yaml_comment(s)
        if plain:
            parts = [plain]
            j = cur_idx + 1
            while j < len(lines):
                nxt = lines[j]
                if _is_doc_marker(nxt) or _is_blank_or_comment(nxt):
                    break
                if _indent_of(nxt) <= parent_indent:
                    break
                cont = _strip_yaml_comment(nxt.lstrip(" \t"))
                if not cont:
                    break
                parts.append(cont)
                j += 1
            return " ".join(parts), j

        # Empty value on the same line: scalar may start on the next more-indented line (`it:\n  "value"`)
        j = cur_idx + 1
        while j < len(lines) and _is_blank_or_comment(lines[j]) and not _is_doc_marker(lines[j]):
            j += 1
        if j < len(lines) and not _is_doc_marker(lines[j]) and _indent_of(lines[j]) > parent_indent:
            nxt_content = lines[j].lstrip(" \t")
            if not _is_seq_item(nxt_content) and _split_yaml_mapping(nxt_content) is None:
                cur_idx = j
                cur_raw = nxt_content
                continue

        return None, cur_idx + 1


def _split_yaml_mapping(content: str) -> tuple[str, str] | None:
    """Split a YAML mapping entry `key: value` into `(key, raw_value)` or return `None`."""
    if not content:
        return None
    if content[0] in {"{", "[", "#", "?", "*", "!", "&"}:
        return None
    if content[0] == "-" and (len(content) == 1 or content[1] in {" ", "\t"}):
        return None

    # Double-quoted key `"it": value`
    if content[0] == '"':
        j = 1
        out: list[str] = []
        n = len(content)
        while j < n:
            c = content[j]
            if c == "\\" and j + 1 < n:
                out.append(content[j + 1])
                j += 2
                continue
            if c == '"':
                rest = content[j + 1 :].lstrip(" \t")
                if rest.startswith(":") and (len(rest) == 1 or rest[1] in {" ", "\t"}):
                    return "".join(out), rest[1:]
                return None
            out.append(c)
            j += 1
        return None

    # Single-quoted key `'it': value`
    if content[0] == "'":
        j = 1
        out = []
        n = len(content)
        while j < n:
            c = content[j]
            if c == "'":
                if j + 1 < n and content[j + 1] == "'":
                    out.append("'")
                    j += 2
                    continue
                rest = content[j + 1 :].lstrip(" \t")
                if rest.startswith(":") and (len(rest) == 1 or rest[1] in {" ", "\t"}):
                    return "".join(out), rest[1:]
                return None
            out.append(c)
            j += 1
        return None

    # Plain unquoted key `key: value`
    n = len(content)
    for idx, ch in enumerate(content):
        if ch == "#" and idx > 0 and content[idx - 1] in {" ", "\t"}:
            return None
        if ch == ":" and (idx + 1 == n or content[idx + 1] in {" ", "\t"}):
            key = content[:idx].strip(" \t")
            if not key:
                return None
            return key, content[idx + 1 :]
    return None


def _is_seq_item(content: str) -> bool:
    return content == "-" or (content.startswith("-") and len(content) >= 2 and content[1] in {" ", "\t"})


def _skip_yaml_line(lines: Sequence[str], idx: int, content: str, indent: int) -> int:
    """Skip a non-target YAML line along with any block scalar, multiline quote, or flow collection."""
    if _is_seq_item(content):
        after_dash = content[1:]
        trimmed_after = after_dash.lstrip(" \t")
        mapping = _split_yaml_mapping(trimmed_after)
        if mapping is not None:
            _k, raw_val = mapping
            nested_col = indent + 1 + (len(after_dash) - len(trimmed_after))
            return _skip_value_multiline_or_block(lines, idx, raw_val, parent_indent=nested_col)
        return _skip_value_multiline_or_block(lines, idx, trimmed_after, parent_indent=indent)

    mapping = _split_yaml_mapping(content)
    if mapping is not None:
        _k, raw_val = mapping
        return _skip_value_multiline_or_block(lines, idx, raw_val, parent_indent=indent)

    return _skip_value_multiline_or_block(lines, idx, content, parent_indent=indent)


def discover_helm_tests(path: Path) -> DiscoveredFileTests:
    """Extract `helm-unittest` `tests[].it` names (with multi-doc `suite` duplicate disambiguation)."""
    source = path.read_text(encoding="utf-8-sig")
    lines = [ln.rstrip("\r") for ln in source.splitlines()]
    total = len(lines)

    doc_idx = 0
    doc_suites: dict[int, str] = {}
    raw_entries: list[tuple[int, str]] = []

    in_tests = False
    tests_seq_indent: int | None = None
    item_key_indent: int | None = None

    idx = 0
    while idx < total:
        raw_line = lines[idx]

        # Top-level YAML document separator `---` or `...`
        if _is_doc_marker(raw_line):
            doc_idx += 1
            in_tests = False
            tests_seq_indent = None
            item_key_indent = None
            idx += 1
            continue

        if _is_blank_or_comment(raw_line):
            idx += 1
            continue

        indent = _indent_of(raw_line)
        content = raw_line[indent:]

        # Top-level (indent == 0) handling
        if indent == 0:
            if in_tests and _is_seq_item(content) and (tests_seq_indent is None or tests_seq_indent == 0):
                # Zero-indented sequence item under `tests:`
                pass
            else:
                in_tests = False
                tests_seq_indent = None
                item_key_indent = None

                mapping = _split_yaml_mapping(content)
                if mapping is not None:
                    key, raw_val = mapping
                    if key == "suite":
                        suite_val, idx = _parse_yaml_scalar(lines, idx, raw_val, parent_indent=0)
                        if suite_val:
                            doc_suites[doc_idx] = suite_val
                        continue
                    if key == "tests":
                        prefixed = _strip_yaml_prefixes(raw_val)
                        cleaned = _strip_yaml_comment(prefixed)
                        if cleaned == "":
                            in_tests = True
                            tests_seq_indent = None
                            item_key_indent = None
                            idx += 1
                            continue
                        if prefixed.startswith("["):
                            flow_text, idx = _collect_flow_collection(lines, idx, prefixed)
                            for title in _extract_flow_tests_sequence(flow_text):
                                raw_entries.append((doc_idx, title))
                            continue
                        # Inline scalar/block value
                        idx = _skip_value_multiline_or_block(lines, idx, raw_val, parent_indent=0)
                        continue
                    idx = _skip_value_multiline_or_block(lines, idx, raw_val, parent_indent=0)
                    continue

                idx = _skip_yaml_line(lines, idx, content, indent=0)
                continue

        # Inside a `tests:` block sequence
        if in_tests:
            # Next-line flow sequence: `tests:\n  [{it: "..."}]`
            if tests_seq_indent is None and not _is_seq_item(content):
                prefixed_seq = _strip_yaml_prefixes(content)
                if prefixed_seq.startswith("["):
                    flow_text, idx = _collect_flow_collection(lines, idx, prefixed_seq)
                    for title in _extract_flow_tests_sequence(flow_text):
                        raw_entries.append((doc_idx, title))
                    in_tests = False
                    continue

            # New sequence item at `tests_seq_indent` (or establishing `tests_seq_indent` on first item)
            if _is_seq_item(content) and (tests_seq_indent is None or indent == tests_seq_indent):
                tests_seq_indent = indent
                after_dash = content[1:]
                trimmed_after = after_dash.lstrip(" \t")
                if not trimmed_after or trimmed_after.startswith("#"):
                    # Bare `-` on its own line; first key on a subsequent line sets `item_key_indent`
                    item_key_indent = None
                    idx += 1
                    continue

                key_col = indent + 1 + (len(after_dash) - len(trimmed_after))
                item_key_indent = key_col
                mapping = _split_yaml_mapping(trimmed_after)
                if mapping is not None:
                    key, raw_val = mapping
                    if key == "it":
                        it_val, idx = _parse_yaml_scalar(lines, idx, raw_val, parent_indent=key_col)
                        if it_val:
                            raw_entries.append((doc_idx, it_val))
                        continue
                    idx = _skip_value_multiline_or_block(lines, idx, raw_val, parent_indent=key_col)
                    continue

                prefixed_item = _strip_yaml_prefixes(trimmed_after)
                if prefixed_item.startswith("{"):
                    flow_text, idx = _collect_flow_collection(lines, idx, prefixed_item)
                    it_val, _end = _extract_it_from_flow_mapping(flow_text, 0)
                    if it_val:
                        raw_entries.append((doc_idx, it_val))
                    continue

                idx = _skip_value_multiline_or_block(lines, idx, trimmed_after, parent_indent=indent)
                continue

            # If we exited `tests_seq_indent` to a shallower indent
            if tests_seq_indent is not None and indent < tests_seq_indent:
                in_tests = False
                tests_seq_indent = None
                item_key_indent = None
                idx = _skip_yaml_line(lines, idx, content, indent=indent)
                continue

            # Mapping key directly belonging to the current test item
            if tests_seq_indent is not None and indent > tests_seq_indent:
                if item_key_indent is None and not _is_seq_item(content):
                    prefixed_item = _strip_yaml_prefixes(content)
                    if prefixed_item.startswith("{"):
                        flow_text, idx = _collect_flow_collection(lines, idx, prefixed_item)
                        it_val, _end = _extract_it_from_flow_mapping(flow_text, 0)
                        if it_val:
                            raw_entries.append((doc_idx, it_val))
                        continue
                    item_key_indent = indent

                if item_key_indent is not None and indent == item_key_indent:
                    mapping = _split_yaml_mapping(content)
                    if mapping is not None:
                        key, raw_val = mapping
                        if key == "it":
                            it_val, idx = _parse_yaml_scalar(lines, idx, raw_val, parent_indent=indent)
                            if it_val:
                                raw_entries.append((doc_idx, it_val))
                            continue
                        idx = _skip_value_multiline_or_block(lines, idx, raw_val, parent_indent=indent)
                        continue

                # Deeper nested lines inside `set:`, `values:`, `asserts:`, etc.: still skip block/quoted values!
                idx = _skip_yaml_line(lines, idx, content, indent=indent)
                continue

        # Outside `tests:` (indented lines under top-level `values:`, `templates:`, etc.): still skip block/quoted values
        idx = _skip_yaml_line(lines, idx, content, indent=indent)

    title_counts = Counter(title for _d, title in raw_entries)
    literals: list[str] = []
    for entry_doc, title in raw_entries:
        suite = doc_suites.get(entry_doc)
        if title_counts[title] > 1 and suite:
            literals.append(f"{suite} > {title}")
        else:
            literals.append(title)

    return DiscoveredFileTests(literal_tests=literals)
