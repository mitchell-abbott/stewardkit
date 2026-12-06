"""Static COBOL / cobolcheck (`TESTSUITE` / `TESTCASE`) test discovery."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
import re

from stewardkit.test_parsers._c_family import DiscoveredFileTests, Token

_COBOL_TEST_FILE_RE = re.compile(r"(?:(?:^test_.*|_test)\.(?:cbl|cob)|\.cut)$", re.IGNORECASE)


def is_cobol_test_file(path: Path, rel_posix: str) -> bool:
    """Return True iff `path` matches COBOL/cobolcheck test naming (`*_test.cbl`, `*_test.cob`, `test_*.cbl`, `test_*.cob`, `*.cut`)."""
    del rel_posix
    return bool(_COBOL_TEST_FILE_RE.search(path.name))


def _scan_cobol_quoted(line_text: str, start: int, quote: str) -> tuple[int, str]:
    """Scan a COBOL single- or double-quoted string literal (doubled-quote escapes)."""
    n = len(line_text)
    j = start + 1
    out: list[str] = []
    while j < n:
        c = line_text[j]
        if c == quote:
            if j + 1 < n and line_text[j + 1] == quote:
                out.append(quote)
                j += 2
                continue
            return j + 1, "".join(out)
        out.append(c)
        j += 1
    return n, "".join(out)


def _tokenize_cobol(source: str) -> list[Token]:
    """Pure-stdlib COBOL/cobolcheck lexer handling fixed-format col-7 comments, `*>` comments, and literals."""
    tokens: list[Token] = []

    for line_no, raw_line in enumerate(source.splitlines(), start=1):
        line_text = raw_line.rstrip("\r")
        if not line_text.strip():
            continue

        # Fixed-format comment/debug line: cols 1-6 are digits/spaces and col 7 is `*`/`/`,
        # or col 7 is `D`/`d` with a numeric sequence area or whitespace/EOL in col 8
        # (preserving 6-space-indented free-format lines like `      DISPLAY ...` or `      data-init.`)
        if (
            len(line_text) >= 7
            and all(c == " " or ("0" <= c <= "9") for c in line_text[:6])
            and (
                line_text[6] in {"*", "/"}
                or (
                    line_text[6] in {"D", "d"}
                    and (
                        any("0" <= c <= "9" for c in line_text[:6])
                        or len(line_text) == 7
                        or line_text[7] in {" ", "\t"}
                    )
                )
            )
        ):
            continue

        stripped = line_text.lstrip(" \t")
        # Free-format `*>` or leading `*` comment line
        if stripped.startswith("*"):
            continue

        # Skip fixed-format 6-column numeric/space-padded sequence area (`000100 `, `  0100 `, `0100   `)
        i = 0
        if (
            len(line_text) >= 7
            and line_text[6] == " "
            and any("0" <= c <= "9" for c in line_text[:6])
            and all(c == " " or ("0" <= c <= "9") for c in line_text[:6])
        ):
            i = 7

        n = len(line_text)
        while i < n:
            ch = line_text[i]
            if ch in {" ", "\t"}:
                i += 1
                continue

            # Free-format inline comment `*>`
            if ch == "*" and i + 1 < n and line_text[i + 1] == ">":
                break

            # Quoted string literal `'...'` or `"..."`
            if ch in {"'", '"'}:
                end_pos, val = _scan_cobol_quoted(line_text, i, ch)
                tokens.append(Token("STRING", val, line_no))
                i = end_pos
                continue

            # COBOL identifier (letters, digits, hyphens, underscores)
            if ch.isalpha() or ch == "_":
                j = i + 1
                while j < n and (line_text[j].isalnum() or line_text[j] in {"-", "_"}):
                    j += 1
                tokens.append(Token("IDENT", line_text[i:j], line_no))
                i = j
                continue

            # Number (only include `.` when followed by a digit so sentence-ending `.` stays `PUNCT`)
            if ch.isdigit():
                j = i + 1
                while j < n:
                    if line_text[j].isalnum() or line_text[j] == "-":
                        j += 1
                    elif line_text[j] == "." and j + 1 < n and line_text[j + 1].isdigit():
                        j += 1
                    else:
                        break
                tokens.append(Token("NUMBER", line_text[i:j], line_no))
                i = j
                continue

            tokens.append(Token("PUNCT", ch, line_no))
            i += 1

    return tokens


def discover_cobol_tests(path: Path) -> DiscoveredFileTests:
    """Extract cobolcheck `TESTSUITE` / `TESTCASE` tests with duplicate disambiguation."""
    source = path.read_text(encoding="utf-8")
    tokens = _tokenize_cobol(source)
    total = len(tokens)

    current_suite: str | None = None
    raw_literals: list[tuple[str | None, str]] = []
    dynamic_count = 0

    i = 0
    while i < total:
        tk = tokens[i]
        at_stmt_start = (
            i == 0
            or tokens[i - 1].line < tk.line
            or (tokens[i - 1].kind == "PUNCT" and tokens[i - 1].value == ".")
        )
        if at_stmt_start and tk.kind == "IDENT":
            upper = tk.value.upper()
            if upper == "TESTSUITE":
                if i + 1 < total and tokens[i + 1].kind == "STRING":
                    current_suite = tokens[i + 1].value
                    i += 2
                    continue
                current_suite = None
                i += 1
                continue

            if upper == "TESTCASE":
                if i + 1 < total:
                    nxt = tokens[i + 1]
                    if nxt.kind == "STRING":
                        raw_literals.append((current_suite, nxt.value))
                        i += 2
                        continue
                    if nxt.line == tk.line and nxt.kind != "PUNCT":
                        dynamic_count += 1
                        i += 2
                        continue

        i += 1

    title_counts = Counter(title for _suite, title in raw_literals)
    literals: list[str] = []
    for suite, title in raw_literals:
        if title_counts[title] > 1 and suite:
            literals.append(f"{suite} > {title}")
        else:
            literals.append(title)

    return DiscoveredFileTests(literal_tests=literals, dynamic_count=dynamic_count)
