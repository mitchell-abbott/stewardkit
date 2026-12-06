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
        return len(line) == 3 or line[3] in {" ", "\t", "#"}
    return False


def _strip_yaml_comment(text: str) -> str:
    """Strip an unquoted YAML `# comment` (only at start or preceded by space/tab)."""
    n = len(text)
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


def _consume_flow_collection(
    lines: Sequence[str],
    line_idx: int,
    text: str,
) -> int:
    """Advance past a single- or multi-line YAML flow collection (`{...}` or `[...]`)."""
    total = len(lines)
    cur_idx = line_idx
    cur = text
    depth = 0
    in_quote: str | None = None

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
                    return cur_idx + 1
            j += 1
        cur_idx += 1
        if cur_idx >= total or _is_doc_marker(lines[cur_idx]):
            return cur_idx
        cur = lines[cur_idx]
    return cur_idx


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
    header = _parse_block_scalar_header(raw_value)
    if header is not None:
        _style, explicit_indent = header
        next_idx, body_lines = _consume_block_scalar(lines, line_idx + 1, parent_indent, explicit_indent)
        folded = " ".join(ln.strip() for ln in body_lines if ln.strip())
        return (folded or None), next_idx

    s = _strip_yaml_prefixes(raw_value)
    if s.startswith('"'):
        val, next_idx = _consume_double_quoted_scalar(lines, line_idx, s)
        return (val or None), next_idx
    if s.startswith("'"):
        val, next_idx = _consume_single_quoted_scalar(lines, line_idx, s)
        return (val or None), next_idx

    plain = _strip_yaml_comment(s)
    if plain:
        parts = [plain]
        j = line_idx + 1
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
    j = line_idx + 1
    while j < len(lines) and _is_blank_or_comment(lines[j]) and not _is_doc_marker(lines[j]):
        j += 1
    if j < len(lines) and not _is_doc_marker(lines[j]) and _indent_of(lines[j]) > parent_indent:
        nxt_content = lines[j].lstrip(" \t")
        if not nxt_content.startswith("- ") and nxt_content != "-" and _split_yaml_mapping(nxt_content) is None:
            return _parse_yaml_scalar(lines, j, nxt_content, parent_indent)

    return None, line_idx + 1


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
                        cleaned = _strip_yaml_comment(_strip_yaml_prefixes(raw_val))
                        if cleaned == "":
                            in_tests = True
                            tests_seq_indent = None
                            item_key_indent = None
                            idx += 1
                            continue
                        # `tests: []` or inline flow/block value
                        idx = _skip_value_multiline_or_block(lines, idx, raw_val, parent_indent=0)
                        continue
                    idx = _skip_value_multiline_or_block(lines, idx, raw_val, parent_indent=0)
                    continue

                if _is_seq_item(content):
                    after_dash = content[1:]
                    trimmed_after = after_dash.lstrip(" \t")
                    mapping = _split_yaml_mapping(trimmed_after)
                    if mapping is not None:
                        _k, raw_val = mapping
                        nested_col = 1 + (len(after_dash) - len(trimmed_after))
                        idx = _skip_value_multiline_or_block(lines, idx, raw_val, parent_indent=nested_col)
                        continue
                    idx = _skip_value_multiline_or_block(lines, idx, trimmed_after, parent_indent=0)
                    continue

                idx = _skip_value_multiline_or_block(lines, idx, content, parent_indent=0)
                continue

        # Inside a `tests:` block sequence
        if in_tests:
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

                idx = _skip_value_multiline_or_block(lines, idx, trimmed_after, parent_indent=indent)
                continue

            # If we exited `tests_seq_indent` to a shallower indent
            if tests_seq_indent is not None and indent < tests_seq_indent:
                in_tests = False
                tests_seq_indent = None
                item_key_indent = None
                mapping = _split_yaml_mapping(content)
                if mapping is not None:
                    _k, raw_val = mapping
                    idx = _skip_value_multiline_or_block(lines, idx, raw_val, parent_indent=indent)
                    continue
                idx = _skip_value_multiline_or_block(lines, idx, content, parent_indent=indent)
                continue

            # Mapping key directly belonging to the current test item
            if tests_seq_indent is not None and indent > tests_seq_indent:
                if item_key_indent is None and not _is_seq_item(content):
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
                if _is_seq_item(content):
                    after_dash = content[1:]
                    trimmed_after = after_dash.lstrip(" \t")
                    mapping = _split_yaml_mapping(trimmed_after)
                    if mapping is not None:
                        _k, raw_val = mapping
                        nested_col = indent + 1 + (len(after_dash) - len(trimmed_after))
                        idx = _skip_value_multiline_or_block(lines, idx, raw_val, parent_indent=nested_col)
                        continue
                    idx = _skip_value_multiline_or_block(lines, idx, trimmed_after, parent_indent=indent)
                    continue

                mapping = _split_yaml_mapping(content)
                if mapping is not None:
                    _k, raw_val = mapping
                    idx = _skip_value_multiline_or_block(lines, idx, raw_val, parent_indent=indent)
                    continue

                idx = _skip_value_multiline_or_block(lines, idx, content, parent_indent=indent)
                continue

        # Outside `tests:` (indented lines under top-level `values:`, `templates:`, etc.): still skip block/quoted values
        if _is_seq_item(content):
            after_dash = content[1:]
            trimmed_after = after_dash.lstrip(" \t")
            mapping = _split_yaml_mapping(trimmed_after)
            if mapping is not None:
                _k, raw_val = mapping
                nested_col = indent + 1 + (len(after_dash) - len(trimmed_after))
                idx = _skip_value_multiline_or_block(lines, idx, raw_val, parent_indent=nested_col)
                continue
            idx = _skip_value_multiline_or_block(lines, idx, trimmed_after, parent_indent=indent)
            continue

        mapping = _split_yaml_mapping(content)
        if mapping is not None:
            _k, raw_val = mapping
            idx = _skip_value_multiline_or_block(lines, idx, raw_val, parent_indent=indent)
            continue

        idx = _skip_value_multiline_or_block(lines, idx, content, parent_indent=indent)

    title_counts = Counter(title for _d, title in raw_entries)
    literals: list[str] = []
    for entry_doc, title in raw_entries:
        suite = doc_suites.get(entry_doc)
        if title_counts[title] > 1 and suite:
            literals.append(f"{suite} > {title}")
        else:
            literals.append(title)

    return DiscoveredFileTests(literal_tests=literals)
