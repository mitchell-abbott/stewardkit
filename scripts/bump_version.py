#!/usr/bin/env python3
"""Strict SemVer bump, consistency check, and changelog extraction for stewardkit.

Pure Python >=3.11 stdlib-only script managing version metadata across:
1. pyproject.toml
2. src/stewardkit/__init__.py
3. plugin.json
4. .claude-plugin/plugin.json
5. .claude-plugin/marketplace.json
6. README.md
7. SECURITY.md
8. CHANGELOG.md
9. uv.lock (via `uv lock`)
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date, datetime, timezone
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat
import subprocess
import sys
import tempfile
import tomllib
from typing import Any

SEMVER_RE = re.compile(r"\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
ISO_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")

TOML_HEADER_RE = re.compile(r"^[ \t]*(\[{1,2})[ \t]*([^\[\]\r\n]+?)[ \t]*(\]{1,2})[ \t]*(?:#.*)?$")
TOML_VERSION_RE = re.compile(
    r"""^([ \t]*version[ \t]*=[ \t]*)(["'])([^"'\r\n]+)\2([ \t]*(?:#.*)?)$"""
)
INIT_VERSION_RE = re.compile(
    r"""^([ \t]*__version__[ \t]*=[ \t]*)(["'])([^"'\r\n]+)\2([ \t]*(?:#.*)?)$""",
    re.MULTILINE,
)
README_REV_ANY_RE = re.compile(r"^([ \t]*rev:[ \t]*)v([^\s]+)([ \t]*)$", re.MULTILINE)
SECURITY_SUPPORTED_RE = re.compile(
    r"^(\|[ \t]*`)(\d+\.\d+)(\.x`[ \t]*\|[ \t]*Yes[ \t]*\|[ \t]*)$",
    re.MULTILINE,
)
SECURITY_UNSUPPORTED_RE = re.compile(
    r"^(\|[ \t]*`<[ \t]*)(\d+\.\d+)(\.0`[ \t]*\|[ \t]*No[ \t]*\|[ \t]*)$",
    re.MULTILINE,
)
CHANGELOG_UNRELEASED_RE = re.compile(r"^## \[Unreleased\][ \t]*$", re.MULTILINE)
CHANGELOG_ANY_SECTION_RE = re.compile(r"^## \[([^\]]+)\]", re.MULTILINE)

PYPROJECT_REL = "pyproject.toml"
INIT_REL = "src/stewardkit/__init__.py"
PLUGIN_REL = "plugin.json"
CLAUDE_PLUGIN_REL = ".claude-plugin/plugin.json"
CLAUDE_MARKETPLACE_REL = ".claude-plugin/marketplace.json"
README_REL = "README.md"
SECURITY_REL = "SECURITY.md"
CHANGELOG_REL = "CHANGELOG.md"
UV_LOCK_REL = "uv.lock"

CHECKED_NON_LOCK_FILES: tuple[str, ...] = (
    PYPROJECT_REL,
    INIT_REL,
    PLUGIN_REL,
    CLAUDE_PLUGIN_REL,
    CLAUDE_MARKETPLACE_REL,
    README_REL,
    SECURITY_REL,
)


class BumpError(Exception):
    """Raised on any version validation, parsing, consistency, or I/O error."""


@dataclass(frozen=True, order=True)
class SemVer:
    """Strict MAJOR.MINOR.PATCH semantic version."""

    major: int
    minor: int
    patch: int

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"

    @property
    def major_minor(self) -> str:
        return f"{self.major}.{self.minor}"

    def bump(self, part: str) -> SemVer:
        if part == "patch":
            return SemVer(self.major, self.minor, self.patch + 1)
        if part == "minor":
            return SemVer(self.major, self.minor + 1, 0)
        if part == "major":
            return SemVer(self.major + 1, 0, 0)
        raise BumpError(f"Unsupported bump part: {part!r}")


def parse_semver(raw: str) -> SemVer:
    """Parse a strict SemVer MAJOR.MINOR.PATCH string (non-negative ints, no leading zeros)."""
    if not isinstance(raw, str):
        raise BumpError(f"Invalid SemVer {raw!r}: expected string")
    match = SEMVER_RE.match(raw)
    if not match:
        raise BumpError(
            f"Invalid SemVer {raw!r}: expected strict MAJOR.MINOR.PATCH without leading zeros"
        )
    return SemVer(int(match.group(1)), int(match.group(2)), int(match.group(3)))


def parse_iso_date(raw: str) -> str:
    """Strictly validate a YYYY-MM-DD real calendar date."""
    if not ISO_DATE_RE.match(raw):
        raise BumpError(f"Invalid date {raw!r}: expected YYYY-MM-DD")
    try:
        parsed = date.fromisoformat(raw)
    except ValueError as exc:
        raise BumpError(f"Invalid calendar date {raw!r}: {exc}") from exc
    return parsed.isoformat()


def _assert_contained_repo_file(repo_root: Path, rel_path: str) -> Path:
    """Resolve `rel_path` strictly inside `repo_root`, rejecting any symlink or escape.

    Walks every path component from `repo_root.resolve()` downward and rejects:
    - absolute paths, Windows drive/UNC/rooted paths, NUL bytes, or `..` traversal;
    - live, dangling, cyclic, or intermediate-directory symlinks (and Windows junctions);
    - any canonical path resolving outside `repo_root`.
    """
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path:
        raise BumpError(f"Invalid repository-relative path: {rel_path!r}")
    if (
        PurePosixPath(rel_path).is_absolute()
        or PureWindowsPath(rel_path).is_absolute()
        or bool(PureWindowsPath(rel_path).drive)
        or bool(PureWindowsPath(rel_path).root)
    ):
        raise BumpError(f"Path must be repository-relative (got absolute/rooted path): {rel_path!r}")

    raw_parts = rel_path.replace("\\", "/").split("/")
    parts: list[str] = []
    for seg in raw_parts:
        if not seg or seg == ".":
            continue
        if seg == "..":
            raise BumpError(f"Path escapes repository root: {rel_path!r}")
        win_seg = PureWindowsPath(seg)
        if win_seg.drive or win_seg.root or win_seg.is_absolute() or ":" in seg:
            raise BumpError(
                f"Path segment contains forbidden drive/root/colon specifier: {rel_path!r}"
            )
        parts.append(seg)
    if not parts:
        raise BumpError(f"Invalid empty repository-relative path: {rel_path!r}")

    try:
        root = repo_root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise BumpError(f"Invalid repository root {repo_root}: {exc}") from exc
    if not root.is_dir():
        raise BumpError(f"Repository root is not a directory: {root}")

    is_junction_fn = getattr(os.path, "isjunction", None) if os.name == "nt" else None
    cur = root
    for seg in parts:
        cur = cur / seg
        is_link = os.path.islink(cur)
        if not is_link and is_junction_fn is not None:
            try:
                is_link = bool(is_junction_fn(cur))
            except OSError:
                is_link = False
        if is_link:
            raise BumpError(f"Refusing symlinked path inside repository: {rel_path} (at {cur})")

    try:
        resolved = cur.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise BumpError(f"Failed to resolve repository path {rel_path}: {exc}") from exc

    if resolved == root or not resolved.is_relative_to(root):
        raise BumpError(f"Path escapes repository root: {rel_path}")
    return cur


def read_utf8_exact(path: Path) -> tuple[str, str]:
    """Read a UTF-8 file preserving exact bytes, returning (lf_normalized_text, eol)."""
    if os.path.islink(path):
        raise BumpError(f"Refusing to read symlinked file: {path}")
    if not path.is_file():
        raise BumpError(f"Missing required file: {path}")
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise BumpError(f"Failed to read {path}: {exc}") from exc
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BumpError(f"File {path} is not valid UTF-8: {exc}") from exc
    eol = "\r\n" if "\r\n" in text else "\n"
    return text.replace("\r\n", "\n"), eol


def restore_eol(lf_text: str, eol: str) -> str:
    """Restore the target EOL sequence from LF-normalized text."""
    if eol == "\r\n":
        return lf_text.replace("\n", "\r\n")
    return lf_text


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write raw bytes atomically via a sibling temp file + os.replace."""
    if os.path.islink(path):
        raise BumpError(f"Refusing to write to symlinked file: {path}")
    if os.path.islink(path.parent):
        raise BumpError(f"Refusing to write inside symlinked directory: {path.parent}")

    existing_mode: int | None = None
    try:
        if path.exists():
            existing_mode = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        existing_mode = None

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if existing_mode is not None and os.name != "nt":
            os.chmod(tmp_path, existing_mode)
        os.replace(tmp_path, path)
    except BaseException as exc:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        if isinstance(exc, OSError):
            raise BumpError(f"Failed to atomically write {path}: {exc}") from exc
        raise


def atomic_write_text(path: Path, content: str) -> None:
    """Write UTF-8 text atomically via a sibling temp file + os.replace."""
    atomic_write_bytes(path, content.encode("utf-8"))


def _read_pyproject_info(repo_root: Path) -> tuple[str, SemVer, str, str]:
    """Return (project_name, current_semver, lf_text, eol) from pyproject.toml."""
    path = _assert_contained_repo_file(repo_root, PYPROJECT_REL)
    lf_text, eol = read_utf8_exact(path)
    try:
        parsed = tomllib.loads(lf_text)
    except tomllib.TOMLDecodeError as exc:
        raise BumpError(f"Invalid TOML in {PYPROJECT_REL}: {exc}") from exc
    project = parsed.get("project")
    if not isinstance(project, dict):
        raise BumpError(f"{PYPROJECT_REL} is missing a [project] table")
    raw_version = project.get("version")
    if not isinstance(raw_version, str):
        raise BumpError(f"{PYPROJECT_REL} [project].version must be a string")
    project_name = project.get("name")
    if not isinstance(project_name, str) or not project_name.strip():
        project_name = "stewardkit"
    return project_name, parse_semver(raw_version), lf_text, eol


def _split_lf_lines(lf_text: str) -> list[str]:
    """Split LF-normalized text strictly on '\\n', preserving '\\n' suffixes.

    Unlike ``str.splitlines(keepends=True)``, Unicode line breaks (such as
    ``\\x85``, ``\\u2028``, ``\\u2029``) and bare ``\\r`` do not split lines,
    and ``"".join(_split_lf_lines(s)) == s`` always holds.
    """
    if not lf_text:
        return []
    parts = lf_text.split("\n")
    lines = [f"{part}\n" for part in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def _update_multiline_quote_state(line: str, quote_state: str | None) -> str | None:
    """Track TOML triple-quoted string delimiters across lines."""
    idx = 0
    length = len(line)
    in_single: str | None = None
    while idx < length:
        if quote_state is not None:
            if quote_state == '"""' and line[idx] == "\\":
                idx += 2
                continue
            q = quote_state[0]
            if line[idx] == q:
                run_end = idx
                while run_end < length and line[run_end] == q:
                    run_end += 1
                run_len = run_end - idx
                if 3 <= run_len <= 5:
                    quote_state = None
                idx = run_end
                continue
            idx += 1
            continue

        ch = line[idx]
        if in_single is not None:
            if in_single == '"' and ch == "\\":
                idx += 2
                continue
            if ch == in_single:
                in_single = None
            idx += 1
            continue

        if ch == "#":
            break
        if line.startswith('"""', idx):
            quote_state = '"""'
            idx += 3
            continue
        if line.startswith("'''", idx):
            quote_state = "'''"
            idx += 3
            continue
        if ch in {'"', "'"}:
            in_single = ch
            idx += 1
            continue
        idx += 1
    return quote_state


def _plan_pyproject_edit(lf_text: str, old_ver: SemVer, new_ver: SemVer) -> str:
    """Surgically update `version = "<old>"` strictly inside the `[project]` section."""
    lines = _split_lf_lines(lf_text)
    current_section: str | None = None
    multiline_quote: str | None = None
    matches = 0
    out_lines: list[str] = []

    for line in lines:
        line_no_nl = line[:-1] if line.endswith("\n") else line
        nl = "\n" if line.endswith("\n") else ""

        if multiline_quote is None:
            header_match = TOML_HEADER_RE.match(line_no_nl)
            if header_match:
                open_b, name, close_b = header_match.groups()
                if open_b == "[" and close_b == "]":
                    current_section = name.strip()
                else:
                    current_section = f"[{name.strip()}]"
                out_lines.append(line)
                continue

            if current_section == "project":
                ver_match = TOML_VERSION_RE.match(line_no_nl)
                if ver_match:
                    prefix, quote, found_ver, suffix = ver_match.groups()
                    if found_ver != str(old_ver):
                        raise BumpError(
                            f"{PYPROJECT_REL} [project].version is {found_ver!r}, expected {str(old_ver)!r}"
                        )
                    matches += 1
                    out_lines.append(f"{prefix}{quote}{new_ver}{quote}{suffix}{nl}")
                    continue

        multiline_quote = _update_multiline_quote_state(line_no_nl, multiline_quote)
        out_lines.append(line)

    if matches != 1:
        raise BumpError(
            f"Expected exactly 1 version assignment in [project] of {PYPROJECT_REL}, found {matches}"
        )

    updated = "".join(out_lines)
    try:
        reparsed = tomllib.loads(updated)
    except tomllib.TOMLDecodeError as exc:
        raise BumpError(f"Planned edit produced invalid TOML for {PYPROJECT_REL}: {exc}") from exc
    if reparsed.get("project", {}).get("version") != str(new_ver):
        raise BumpError(
            f"Planned edit did not set [project].version to {new_ver} in {PYPROJECT_REL}"
        )
    return updated


def _plan_init_edit(lf_text: str, old_ver: SemVer, new_ver: SemVer) -> str:
    matches = list(INIT_VERSION_RE.finditer(lf_text))
    if len(matches) != 1:
        raise BumpError(
            f"Expected exactly 1 __version__ assignment in {INIT_REL}, found {len(matches)}"
        )
    match = matches[0]
    prefix, quote, found_ver, suffix = match.groups()
    if found_ver != str(old_ver):
        raise BumpError(
            f"{INIT_REL} __version__ is {found_ver!r}, expected {str(old_ver)!r}"
        )
    return (
        lf_text[: match.start()]
        + f"{prefix}{quote}{new_ver}{quote}{suffix}"
        + lf_text[match.end() :]
    )


def _load_json_dict(lf_text: str, rel_path: str) -> dict[str, Any]:
    try:
        parsed = json.loads(lf_text)
    except json.JSONDecodeError as exc:
        raise BumpError(f"Invalid JSON in {rel_path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise BumpError(f"Expected top-level JSON object in {rel_path}")
    return parsed


def _dump_validated_json(data: dict[str, Any], rel_path: str) -> str:
    serialized = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    try:
        json.loads(serialized)
    except json.JSONDecodeError as exc:
        raise BumpError(f"Serialized invalid JSON for {rel_path}: {exc}") from exc
    return serialized


def _plan_plugin_json_edit(
    lf_text: str, rel_path: str, old_ver: SemVer, new_ver: SemVer
) -> str:
    data = _load_json_dict(lf_text, rel_path)
    found = data.get("version")
    if not isinstance(found, str):
        raise BumpError(f"{rel_path} is missing string field 'version'")
    if found != str(old_ver):
        raise BumpError(f"{rel_path} version is {found!r}, expected {str(old_ver)!r}")
    data["version"] = str(new_ver)
    return _dump_validated_json(data, rel_path)


def _plan_marketplace_json_edit(lf_text: str, old_ver: SemVer, new_ver: SemVer) -> str:
    data = _load_json_dict(lf_text, CLAUDE_MARKETPLACE_REL)
    metadata = data.get("metadata")
    if not isinstance(metadata, dict) or not isinstance(metadata.get("version"), str):
        raise BumpError(f"{CLAUDE_MARKETPLACE_REL} is missing string field 'metadata.version'")
    if metadata["version"] != str(old_ver):
        raise BumpError(
            f"{CLAUDE_MARKETPLACE_REL} metadata.version is {metadata['version']!r}, "
            f"expected {str(old_ver)!r}"
        )
    plugins = data.get("plugins")
    if not isinstance(plugins, list) or not plugins:
        raise BumpError(f"{CLAUDE_MARKETPLACE_REL} must contain a non-empty 'plugins' array")

    for idx, plugin in enumerate(plugins):
        if not isinstance(plugin, dict) or not isinstance(plugin.get("version"), str):
            raise BumpError(
                f"{CLAUDE_MARKETPLACE_REL} plugins[{idx}] is missing string field 'version'"
            )
        if plugin["version"] != str(old_ver):
            raise BumpError(
                f"{CLAUDE_MARKETPLACE_REL} plugins[{idx}].version is {plugin['version']!r}, "
                f"expected {str(old_ver)!r}"
            )

    metadata["version"] = str(new_ver)
    for plugin in plugins:
        plugin["version"] = str(new_ver)
    return _dump_validated_json(data, CLAUDE_MARKETPLACE_REL)


def _plan_readme_edit(lf_text: str, old_ver: SemVer, new_ver: SemVer) -> str:
    all_matches = list(README_REV_ANY_RE.finditer(lf_text))
    if not all_matches:
        raise BumpError(f"No `rev: v<version>` line found in {README_REL}")
    mismatched = [m.group(2) for m in all_matches if m.group(2) != str(old_ver)]
    if mismatched:
        raise BumpError(
            f"{README_REL} has `rev:` version(s) {mismatched!r} != expected {str(old_ver)!r}"
        )
    exact_re = re.compile(
        rf"^([ \t]*rev:[ \t]*)v{re.escape(str(old_ver))}([ \t]*)$",
        re.MULTILINE,
    )
    updated, count = exact_re.subn(rf"\g<1>v{new_ver}\g<2>", lf_text)
    if count < 1:
        raise BumpError(f"Expected at least 1 `rev: v{old_ver}` match in {README_REL}")
    return updated


def _plan_security_edit(lf_text: str, old_ver: SemVer, new_ver: SemVer) -> str:
    sup_matches = list(SECURITY_SUPPORTED_RE.finditer(lf_text))
    if len(sup_matches) != 1:
        raise BumpError(
            f"Expected exactly 1 supported version row in {SECURITY_REL}, found {len(sup_matches)}"
        )
    if sup_matches[0].group(2) != old_ver.major_minor:
        raise BumpError(
            f"{SECURITY_REL} supported row is `{sup_matches[0].group(2)}.x`, "
            f"expected `{old_ver.major_minor}.x`"
        )

    unsup_matches = list(SECURITY_UNSUPPORTED_RE.finditer(lf_text))
    if len(unsup_matches) != 1:
        raise BumpError(
            f"Expected exactly 1 unsupported version row in {SECURITY_REL}, "
            f"found {len(unsup_matches)}"
        )
    if unsup_matches[0].group(2) != old_ver.major_minor:
        raise BumpError(
            f"{SECURITY_REL} unsupported row is `< {unsup_matches[0].group(2)}.0`, "
            f"expected `< {old_ver.major_minor}.0`"
        )

    new_mm = new_ver.major_minor
    updated = SECURITY_SUPPORTED_RE.sub(rf"\g<1>{new_mm}\g<3>", lf_text, count=1)
    updated = SECURITY_UNSUPPORTED_RE.sub(rf"\g<1>{new_mm}\g<3>", updated, count=1)
    return updated


def _trim_changelog_body(raw_body: str) -> str:
    """Strip leading and trailing blank lines while preserving leading indentation."""
    lines = _split_lf_lines(raw_body)
    start = 0
    while start < len(lines) and not lines[start].strip():
        start += 1
    end = len(lines)
    while end > start and not lines[end - 1].strip():
        end -= 1
    if start == end:
        return ""
    return "".join(lines[start:end]).rstrip("\n")


def _plan_changelog_edit(
    lf_text: str,
    new_ver: SemVer,
    release_date: str,
    *,
    allow_empty: bool = False,
) -> str:
    unreleased_matches = list(CHANGELOG_UNRELEASED_RE.finditer(lf_text))
    if len(unreleased_matches) != 1:
        raise BumpError(
            f"Expected exactly 1 `## [Unreleased]` heading in {CHANGELOG_REL}, "
            f"found {len(unreleased_matches)}"
        )

    for sec_match in CHANGELOG_ANY_SECTION_RE.finditer(lf_text):
        if sec_match.group(1) == str(new_ver):
            raise BumpError(f"{CHANGELOG_REL} already contains a section for [{new_ver}]")

    unreleased = unreleased_matches[0]
    if unreleased.end() < len(lf_text) and lf_text[unreleased.end()] == "\n":
        body_start = unreleased.end() + 1
    else:
        body_start = unreleased.end()

    next_sec = CHANGELOG_ANY_SECTION_RE.search(lf_text, pos=body_start)
    body_end = next_sec.start() if next_sec is not None else len(lf_text)
    raw_body = lf_text[body_start:body_end]
    trimmed_body = _trim_changelog_body(raw_body)

    if not trimmed_body and not allow_empty:
        raise BumpError(
            f"{CHANGELOG_REL} has no release notes under `## [Unreleased]` "
            "(pass --allow-empty-changelog to override)"
        )

    prefix = lf_text[: unreleased.start()]
    suffix = lf_text[body_end:]
    new_heading = f"## [{new_ver}] - {release_date}"

    if trimmed_body:
        if suffix:
            inserted = f"## [Unreleased]\n\n{new_heading}\n\n{trimmed_body}\n\n"
        else:
            inserted = f"## [Unreleased]\n\n{new_heading}\n\n{trimmed_body}\n"
    else:
        if suffix:
            inserted = f"## [Unreleased]\n\n{new_heading}\n\n"
        else:
            inserted = f"## [Unreleased]\n\n{new_heading}\n"

    return prefix + inserted + suffix


def extract_release_notes(repo_root: Path, version_str: str) -> str:
    """Return the trimmed Markdown body of `## [<X.Y.Z>] - ...` from CHANGELOG.md."""
    target_ver = parse_semver(version_str)
    changelog_path = _assert_contained_repo_file(repo_root, CHANGELOG_REL)
    lf_text, _eol = read_utf8_exact(changelog_path)

    heading_re = re.compile(
        rf"^## \[{re.escape(str(target_ver))}\][ \t]+-[ \t]+[^\n]*$",
        re.MULTILINE,
    )
    matches = list(heading_re.finditer(lf_text))
    if not matches:
        raise BumpError(f"Release section `## [{target_ver}] - ...` not found in {CHANGELOG_REL}")
    if len(matches) > 1:
        raise BumpError(
            f"Duplicate release section `## [{target_ver}] - ...` found in {CHANGELOG_REL}"
        )

    match = matches[0]
    if match.end() < len(lf_text) and lf_text[match.end()] == "\n":
        body_start = match.end() + 1
    else:
        body_start = match.end()

    next_sec = CHANGELOG_ANY_SECTION_RE.search(lf_text, pos=body_start)
    body_end = next_sec.start() if next_sec is not None else len(lf_text)
    notes = _trim_changelog_body(lf_text[body_start:body_end])
    if not notes:
        raise BumpError(f"Release section `## [{target_ver}]` in {CHANGELOG_REL} is empty")
    return notes


def check_versions(repo_root: Path) -> tuple[SemVer, list[str]]:
    """Verify all 7 non-lock managed files agree with pyproject.toml.

    Returns (expected_semver, mismatches). Raises BumpError if pyproject.toml is unreadable/invalid.
    """
    _project_name, expected, _lf_text, _eol = _read_pyproject_info(repo_root)
    expected_str = str(expected)
    mismatches: list[str] = []

    # 2. src/stewardkit/__init__.py
    init_path = _assert_contained_repo_file(repo_root, INIT_REL)
    try:
        init_text, _ = read_utf8_exact(init_path)
        init_matches = list(INIT_VERSION_RE.finditer(init_text))
        if len(init_matches) != 1:
            mismatches.append(
                f"{INIT_REL}: expected 1 __version__ assignment, found {len(init_matches)}"
            )
        elif init_matches[0].group(3) != expected_str:
            mismatches.append(
                f"{INIT_REL}: __version__ is {init_matches[0].group(3)!r}, expected {expected_str!r}"
            )
    except BumpError as exc:
        mismatches.append(str(exc))

    # 3 & 4. plugin.json and .claude-plugin/plugin.json
    for rel in (PLUGIN_REL, CLAUDE_PLUGIN_REL):
        plugin_path = _assert_contained_repo_file(repo_root, rel)
        try:
            text, _ = read_utf8_exact(plugin_path)
            data = _load_json_dict(text, rel)
            found = data.get("version")
            if found != expected_str:
                mismatches.append(f"{rel}: version is {found!r}, expected {expected_str!r}")
        except BumpError as exc:
            mismatches.append(str(exc))

    # 5. .claude-plugin/marketplace.json
    mkt_path = _assert_contained_repo_file(repo_root, CLAUDE_MARKETPLACE_REL)
    try:
        mkt_text, _ = read_utf8_exact(mkt_path)
        mkt = _load_json_dict(mkt_text, CLAUDE_MARKETPLACE_REL)
        meta = mkt.get("metadata")
        if not isinstance(meta, dict) or meta.get("version") != expected_str:
            found_meta = meta.get("version") if isinstance(meta, dict) else None
            mismatches.append(
                f"{CLAUDE_MARKETPLACE_REL}: metadata.version is {found_meta!r}, "
                f"expected {expected_str!r}"
            )
        plugins = mkt.get("plugins")
        if not isinstance(plugins, list) or not plugins:
            mismatches.append(
                f"{CLAUDE_MARKETPLACE_REL}: expected non-empty 'plugins' array"
            )
        else:
            for idx, plugin in enumerate(plugins):
                found_plug = plugin.get("version") if isinstance(plugin, dict) else None
                if found_plug != expected_str:
                    mismatches.append(
                        f"{CLAUDE_MARKETPLACE_REL}: plugins[{idx}].version is {found_plug!r}, "
                        f"expected {expected_str!r}"
                    )
    except BumpError as exc:
        mismatches.append(str(exc))

    # 6. README.md
    readme_path = _assert_contained_repo_file(repo_root, README_REL)
    try:
        readme_text, _ = read_utf8_exact(readme_path)
        rev_matches = list(README_REV_ANY_RE.finditer(readme_text))
        if not rev_matches:
            mismatches.append(f"{README_REL}: no `rev: v<version>` line found")
        else:
            bad = [m.group(2) for m in rev_matches if m.group(2) != expected_str]
            if bad:
                mismatches.append(
                    f"{README_REL}: found `rev:` version(s) {bad!r}, expected {expected_str!r}"
                )
    except BumpError as exc:
        mismatches.append(str(exc))

    # 7. SECURITY.md
    sec_path = _assert_contained_repo_file(repo_root, SECURITY_REL)
    try:
        sec_text, _ = read_utf8_exact(sec_path)
        sup_matches = list(SECURITY_SUPPORTED_RE.finditer(sec_text))
        unsup_matches = list(SECURITY_UNSUPPORTED_RE.finditer(sec_text))
        if len(sup_matches) != 1:
            mismatches.append(
                f"{SECURITY_REL}: expected 1 supported row (`<maj>.<min>.x`), "
                f"found {len(sup_matches)}"
            )
        elif sup_matches[0].group(2) != expected.major_minor:
            mismatches.append(
                f"{SECURITY_REL}: supported row is `{sup_matches[0].group(2)}.x`, "
                f"expected `{expected.major_minor}.x`"
            )
        if len(unsup_matches) != 1:
            mismatches.append(
                f"{SECURITY_REL}: expected 1 unsupported row (`< <maj>.<min>.0`), "
                f"found {len(unsup_matches)}"
            )
        elif unsup_matches[0].group(2) != expected.major_minor:
            mismatches.append(
                f"{SECURITY_REL}: unsupported row is `< {unsup_matches[0].group(2)}.0`, "
                f"expected `< {expected.major_minor}.0`"
            )
    except BumpError as exc:
        mismatches.append(str(exc))

    return expected, mismatches


def verify_uv_lock_version(repo_root: Path, project_name: str, expected_ver: SemVer) -> None:
    """Verify uv.lock contains `project_name` at `expected_ver`."""
    lock_path = _assert_contained_repo_file(repo_root, UV_LOCK_REL)
    lf_text, _ = read_utf8_exact(lock_path)
    try:
        parsed = tomllib.loads(lf_text)
    except tomllib.TOMLDecodeError as exc:
        raise BumpError(f"Invalid TOML in {UV_LOCK_REL}: {exc}") from exc

    packages = parsed.get("package")
    if not isinstance(packages, list):
        raise BumpError(f"{UV_LOCK_REL} is missing [[package]] entries")

    matched = [
        pkg
        for pkg in packages
        if isinstance(pkg, dict) and pkg.get("name") == project_name
    ]
    if not matched:
        raise BumpError(f"{UV_LOCK_REL} does not contain package {project_name!r}")

    versions = [pkg.get("version") for pkg in matched]
    if any(v != str(expected_ver) for v in versions):
        raise BumpError(
            f"{UV_LOCK_REL} has {project_name!r} version(s) {versions!r}, "
            f"expected {str(expected_ver)!r}"
        )


def _group_third_party_packages(
    packages: list[Any], package_name: str
) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """Partition `[[package]]` entries into target entries and canonical third-party entries."""
    target_entries: list[dict[str, Any]] = []
    third_party: dict[str, list[str]] = {}
    for idx, pkg in enumerate(packages):
        if not isinstance(pkg, dict):
            raise BumpError(f"{UV_LOCK_REL} [[package]][{idx}] must be a table")
        name = pkg.get("name")
        if not isinstance(name, str) or not name:
            raise BumpError(f"{UV_LOCK_REL} [[package]][{idx}] is missing a string 'name'")
        if name == package_name:
            target_entries.append(pkg)
        else:
            canonical = json.dumps(pkg, sort_keys=True, ensure_ascii=False, default=repr)
            third_party.setdefault(name, []).append(canonical)
    for entries in third_party.values():
        entries.sort()
    return target_entries, third_party


def verify_uv_lock_only_bumped_stewardkit(
    before_lock_text: str,
    after_lock_text: str,
    old_version: str,
    new_version: str,
    *,
    package_name: str = "stewardkit",
) -> None:
    """Verify `uv lock` changed ONLY `stewardkit`'s version and zero third-party packages."""
    try:
        before = tomllib.loads(before_lock_text)
    except tomllib.TOMLDecodeError as exc:
        raise BumpError(f"Invalid pre-bump TOML in {UV_LOCK_REL}: {exc}") from exc
    try:
        after = tomllib.loads(after_lock_text)
    except tomllib.TOMLDecodeError as exc:
        raise BumpError(f"Invalid post-bump TOML in {UV_LOCK_REL}: {exc}") from exc

    for meta_key in ("version", "revision", "requires-python"):
        if before.get(meta_key) != after.get(meta_key):
            raise BumpError(
                f"{UV_LOCK_REL} top-level metadata {meta_key!r} drifted: "
                f"{before.get(meta_key)!r} -> {after.get(meta_key)!r}"
            )

    before_meta = {k: v for k, v in before.items() if k != "package"}
    after_meta = {k: v for k, v in after.items() if k != "package"}
    if before_meta != after_meta:
        changed_meta = sorted(
            k
            for k in (set(before_meta) | set(after_meta))
            if before_meta.get(k) != after_meta.get(k)
        )
        raise BumpError(
            f"{UV_LOCK_REL} unexpected top-level metadata change(s): {changed_meta!r}"
        )

    before_pkgs = before.get("package")
    after_pkgs = after.get("package")
    if not isinstance(before_pkgs, list) or not isinstance(after_pkgs, list):
        raise BumpError(f"{UV_LOCK_REL} is missing [[package]] entries")

    before_targets, before_third = _group_third_party_packages(before_pkgs, package_name)
    after_targets, after_third = _group_third_party_packages(after_pkgs, package_name)

    if len(before_targets) != 1 or len(after_targets) != 1:
        raise BumpError(
            f"{UV_LOCK_REL} expected exactly 1 {package_name!r} entry before and after bump "
            f"(before={len(before_targets)}, after={len(after_targets)})"
        )

    before_target = before_targets[0]
    after_target = after_targets[0]
    if before_target.get("version") != old_version:
        raise BumpError(
            f"{UV_LOCK_REL} pre-bump {package_name!r} version is {before_target.get('version')!r}, "
            f"expected {old_version!r}"
        )
    if after_target.get("version") != new_version:
        raise BumpError(
            f"{UV_LOCK_REL} post-bump {package_name!r} version is {after_target.get('version')!r}, "
            f"expected {new_version!r}"
        )

    expected_after_target = dict(before_target)
    expected_after_target["version"] = new_version
    if after_target != expected_after_target:
        diff_keys = sorted(
            k
            for k in (set(expected_after_target) | set(after_target))
            if expected_after_target.get(k) != after_target.get(k)
        )
        raise BumpError(
            f"{UV_LOCK_REL}: package {package_name!r} changed unexpected field(s) {diff_keys!r}; "
            "only 'version' may change"
        )

    before_names = set(before_third)
    after_names = set(after_third)
    added = sorted(after_names - before_names)
    removed = sorted(before_names - after_names)
    modified = sorted(
        name for name in (before_names & after_names) if before_third[name] != after_third[name]
    )
    if added or removed or modified:
        parts: list[str] = []
        if added:
            parts.append(f"added={added}")
        if removed:
            parts.append(f"removed={removed}")
        if modified:
            parts.append(f"modified={modified}")
        raise BumpError(
            f"{UV_LOCK_REL}: unexpected third-party package drift detected ({', '.join(parts)})"
        )


def _run_uv_lock(repo_root: Path) -> None:
    try:
        proc = subprocess.run(
            ["uv", "lock"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise BumpError("Failed to run `uv lock`: `uv` executable not found on PATH") from exc
    except OSError as exc:
        raise BumpError(f"Failed to run `uv lock`: {exc}") from exc

    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit code {proc.returncode}"
        raise BumpError(f"`uv lock` failed ({proc.returncode}): {detail}")


@dataclass(frozen=True)
class BumpResult:
    old_version: str
    new_version: str
    date: str
    dry_run: bool
    lock_updated: bool
    updated_files: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": True,
            "old_version": self.old_version,
            "new_version": self.new_version,
            "date": self.date,
            "dry_run": self.dry_run,
            "lock_updated": self.lock_updated,
            "updated_files": self.updated_files,
        }


def bump_version(
    repo_root: Path,
    *,
    bump_part: str | None = None,
    explicit_version: str | None = None,
    release_date: str | None = None,
    no_lock: bool = False,
    allow_empty_changelog: bool = False,
    dry_run: bool = False,
) -> BumpResult:
    """Validate and apply a version bump across all managed files atomically."""
    if (bump_part is None) == (explicit_version is None):
        raise BumpError("Exactly one of bump_part or explicit_version must be specified")

    validated_date = (
        parse_iso_date(release_date)
        if release_date is not None
        else datetime.now(timezone.utc).date().isoformat()
    )

    project_name, old_ver, pyproject_lf, pyproject_eol = _read_pyproject_info(repo_root)
    if bump_part is not None:
        new_ver = old_ver.bump(bump_part)
    else:
        assert explicit_version is not None
        new_ver = parse_semver(explicit_version)
        if new_ver <= old_ver:
            raise BumpError(
                f"Target version {new_ver} must be strictly greater than current version {old_ver}"
            )

    # Read and pre-validate ALL 8 text files in memory before touching disk,
    # enforcing strict repository containment and symlink blocking on every path.
    init_lf, init_eol = read_utf8_exact(_assert_contained_repo_file(repo_root, INIT_REL))
    plugin_lf, plugin_eol = read_utf8_exact(_assert_contained_repo_file(repo_root, PLUGIN_REL))
    claude_plugin_lf, claude_plugin_eol = read_utf8_exact(
        _assert_contained_repo_file(repo_root, CLAUDE_PLUGIN_REL)
    )
    marketplace_lf, marketplace_eol = read_utf8_exact(
        _assert_contained_repo_file(repo_root, CLAUDE_MARKETPLACE_REL)
    )
    readme_lf, readme_eol = read_utf8_exact(_assert_contained_repo_file(repo_root, README_REL))
    security_lf, security_eol = read_utf8_exact(
        _assert_contained_repo_file(repo_root, SECURITY_REL)
    )
    changelog_lf, changelog_eol = read_utf8_exact(
        _assert_contained_repo_file(repo_root, CHANGELOG_REL)
    )

    if not no_lock:
        _assert_contained_repo_file(repo_root, UV_LOCK_REL)

    planned: list[tuple[str, str, str, str]] = [
        (
            PYPROJECT_REL,
            pyproject_lf,
            _plan_pyproject_edit(pyproject_lf, old_ver, new_ver),
            pyproject_eol,
        ),
        (
            INIT_REL,
            init_lf,
            _plan_init_edit(init_lf, old_ver, new_ver),
            init_eol,
        ),
        (
            PLUGIN_REL,
            plugin_lf,
            _plan_plugin_json_edit(plugin_lf, PLUGIN_REL, old_ver, new_ver),
            plugin_eol,
        ),
        (
            CLAUDE_PLUGIN_REL,
            claude_plugin_lf,
            _plan_plugin_json_edit(claude_plugin_lf, CLAUDE_PLUGIN_REL, old_ver, new_ver),
            claude_plugin_eol,
        ),
        (
            CLAUDE_MARKETPLACE_REL,
            marketplace_lf,
            _plan_marketplace_json_edit(marketplace_lf, old_ver, new_ver),
            marketplace_eol,
        ),
        (
            README_REL,
            readme_lf,
            _plan_readme_edit(readme_lf, old_ver, new_ver),
            readme_eol,
        ),
        (
            SECURITY_REL,
            security_lf,
            _plan_security_edit(security_lf, old_ver, new_ver),
            security_eol,
        ),
        (
            CHANGELOG_REL,
            changelog_lf,
            _plan_changelog_edit(
                changelog_lf,
                new_ver,
                validated_date,
                allow_empty=allow_empty_changelog,
            ),
            changelog_eol,
        ),
    ]

    updated_files = [rel for rel, old_lf, new_lf, _eol in planned if new_lf != old_lf]

    if dry_run:
        return BumpResult(
            old_version=str(old_ver),
            new_version=str(new_ver),
            date=validated_date,
            dry_run=True,
            lock_updated=False,
            updated_files=updated_files,
        )

    # Snapshot exact pre-bump bytes for full transactional rollback on any write/check/lock failure.
    file_snapshots: list[tuple[str, Path, bytes]] = []
    for rel, old_lf, new_lf, _eol in planned:
        if new_lf != old_lf:
            target_path = _assert_contained_repo_file(repo_root, rel)
            try:
                file_snapshots.append((rel, target_path, target_path.read_bytes()))
            except OSError as exc:
                raise BumpError(f"Failed to snapshot {target_path} before write: {exc}") from exc

    lock_path: Path | None = None
    lock_existed = False
    lock_snapshot: bytes | None = None
    if not no_lock:
        lock_path = _assert_contained_repo_file(repo_root, UV_LOCK_REL)
        lock_existed = lock_path.is_file()
        if lock_existed:
            try:
                lock_snapshot = lock_path.read_bytes()
            except OSError as exc:
                raise BumpError(f"Failed to snapshot {lock_path} before write: {exc}") from exc

    lock_updated = False
    try:
        for rel, old_lf, new_lf, eol in planned:
            if new_lf != old_lf:
                target_path = _assert_contained_repo_file(repo_root, rel)
                atomic_write_text(target_path, restore_eol(new_lf, eol))

        post_ver, post_mismatches = check_versions(repo_root)
        if post_ver != new_ver or post_mismatches:
            detail = "; ".join(post_mismatches) if post_mismatches else f"got {post_ver}"
            raise BumpError(f"Post-write version verification failed: {detail}")

        if not no_lock:
            _run_uv_lock(repo_root)
            post_lock_path = _assert_contained_repo_file(repo_root, UV_LOCK_REL)
            verify_uv_lock_version(repo_root, project_name, new_ver)
            if lock_existed and lock_snapshot is not None:
                try:
                    before_lock_text = lock_snapshot.decode("utf-8").replace("\r\n", "\n")
                except UnicodeDecodeError as exc:
                    raise BumpError(
                        f"Pre-bump {UV_LOCK_REL} is not valid UTF-8: {exc}"
                    ) from exc
                after_lock_text, _ = read_utf8_exact(post_lock_path)
                verify_uv_lock_only_bumped_stewardkit(
                    before_lock_text,
                    after_lock_text,
                    str(old_ver),
                    str(new_ver),
                    package_name=project_name,
                )
            lock_updated = True
            updated_files.append(UV_LOCK_REL)
    except BaseException:
        for rel, _snap_path, raw_bytes in file_snapshots:
            try:
                safe_path = _assert_contained_repo_file(repo_root, rel)
                atomic_write_bytes(safe_path, raw_bytes)
            except (OSError, BumpError):
                pass
        if not no_lock:
            try:
                safe_lock_path = _assert_contained_repo_file(repo_root, UV_LOCK_REL)
                if lock_existed and lock_snapshot is not None:
                    atomic_write_bytes(safe_lock_path, lock_snapshot)
                elif not lock_existed:
                    safe_lock_path.unlink(missing_ok=True)
            except (OSError, BumpError):
                pass
        raise

    return BumpResult(
        old_version=str(old_ver),
        new_version=str(new_ver),
        date=validated_date,
        dry_run=False,
        lock_updated=lock_updated,
        updated_files=updated_files,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Bump, verify, or extract release notes for stewardkit versions."
    )
    parser.add_argument(
        "--repo",
        default=".",
        help="Path to the repository root (default: .).",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--bump",
        choices=("patch", "minor", "major"),
        help="Increment the patch, minor, or major SemVer component.",
    )
    mode.add_argument(
        "--version",
        metavar="X.Y.Z",
        help="Explicit target SemVer (must be strictly greater than current version).",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Verify all 7 non-lock managed files agree with pyproject.toml.",
    )
    mode.add_argument(
        "--extract-notes",
        metavar="X.Y.Z",
        help="Print the trimmed Markdown release notes for X.Y.Z from CHANGELOG.md.",
    )
    parser.add_argument(
        "--date",
        metavar="YYYY-MM-DD",
        default=None,
        help="Release date for CHANGELOG.md (default: UTC today).",
    )
    parser.add_argument(
        "--no-lock",
        action="store_true",
        help="Skip running `uv lock` and verifying uv.lock.",
    )
    parser.add_argument(
        "--allow-empty-changelog",
        action="store_true",
        help="Allow bumping even when `## [Unreleased]` has no notes.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Plan and validate all edits without modifying files or running `uv lock`.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output on stdout.",
    )
    return parser


def _validate_cli_flags(args: argparse.Namespace) -> None:
    """Reject bump-only flags when paired with --check or --extract-notes."""
    active_mode: str | None = None
    if args.check:
        active_mode = "--check"
    elif args.extract_notes is not None:
        active_mode = "--extract-notes"

    if active_mode is None:
        return

    disallowed: list[str] = []
    if args.date is not None:
        disallowed.append("--date")
    if args.no_lock:
        disallowed.append("--no-lock")
    if args.allow_empty_changelog:
        disallowed.append("--allow-empty-changelog")
    if args.dry_run:
        disallowed.append("--dry-run")

    if disallowed:
        flags_str = ", ".join(disallowed)
        verb = "are" if len(disallowed) > 1 else "is"
        raise BumpError(
            f"Bump-only flag(s) {flags_str} {verb} not allowed with {active_mode}"
        )


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        _validate_cli_flags(args)
        try:
            repo_root = Path(args.repo).resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise BumpError(f"Invalid repository root {args.repo!r}: {exc}") from exc

        if args.check:
            ver, mismatches = check_versions(repo_root)
            if mismatches:
                if args.as_json:
                    print(
                        json.dumps(
                            {
                                "ok": False,
                                "version": str(ver),
                                "checked_files": list(CHECKED_NON_LOCK_FILES),
                                "mismatches": mismatches,
                            },
                            indent=2,
                        )
                    )
                else:
                    print(
                        f"Version drift detected (pyproject.toml = {ver}):",
                        file=sys.stderr,
                    )
                    for item in mismatches:
                        print(f"  - {item}", file=sys.stderr)
                return 1

            if args.as_json:
                print(
                    json.dumps(
                        {
                            "ok": True,
                            "version": str(ver),
                            "checked_files": list(CHECKED_NON_LOCK_FILES),
                        },
                        indent=2,
                    )
                )
            else:
                print(f"OK: all {len(CHECKED_NON_LOCK_FILES)} managed files match version {ver}")
            return 0

        if args.extract_notes is not None:
            notes = extract_release_notes(repo_root, args.extract_notes)
            if args.as_json:
                print(
                    json.dumps(
                        {
                            "ok": True,
                            "version": args.extract_notes,
                            "notes": notes,
                        },
                        indent=2,
                    )
                )
            else:
                print(notes)
            return 0

        result = bump_version(
            repo_root,
            bump_part=args.bump,
            explicit_version=args.version,
            release_date=args.date,
            no_lock=args.no_lock,
            allow_empty_changelog=args.allow_empty_changelog,
            dry_run=args.dry_run,
        )
        if args.as_json:
            print(json.dumps(result.to_dict(), indent=2))
        else:
            mode_label = " (dry-run)" if result.dry_run else ""
            print(f"Bumped version {result.old_version} -> {result.new_version}{mode_label}")
            for rel in result.updated_files:
                print(f"  - {rel}")
        return 0

    except BumpError as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
