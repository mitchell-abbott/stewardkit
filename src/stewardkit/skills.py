"""Local specialist skill discovery and deterministic task-to-skill matching."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat

from stewardkit.config import (
    DEFAULT_SPECIALIST_CATALOG,
    _is_symlink_or_junction,
    resolve_config_with_sources,
    resolve_path_strict_cycles,
)
from stewardkit.harnesses import HARNESS_SPECS, resolve_harness_paths
from stewardkit.installer import MANAGED_SKILL_NAMES

_MAX_SKILL_READ_BYTES: int = 65_536

_BLOCK_SCALAR_FOLDED = frozenset({">", ">-", ">+"})
_BLOCK_SCALAR_LITERAL = frozenset({"|", "|-", "|+"})

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9+#._-]*")
_COMPOUND_SPLIT_RE = re.compile(r"[-_.]+")
_NORM_SEP_RE = re.compile(r"[^a-z0-9+#]+")

_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "a",
        "an",
        "and",
        "or",
        "for",
        "of",
        "to",
        "in",
        "on",
        "with",
        "is",
        "are",
        "be",
        "by",
        "as",
        "at",
        "from",
        "that",
        "this",
        "who",
        "into",
        "using",
    }
)


class SkillsError(RuntimeError):
    """Raised when skill discovery or matching receives invalid inputs."""


@dataclass(frozen=True)
class DiscoveredSkill:
    """Single specialist (or managed) skill discovered on disk."""

    name: str
    description: str
    dir_name: str
    category: str | None
    path: Path
    harnesses: tuple[str, ...]
    managed: bool


@dataclass(frozen=True)
class SkillMatch:
    """Ranked match produced by `match_skills`."""

    skill: DiscoveredSkill
    score: float
    matched_tokens: tuple[str, ...]


@dataclass
class SkillsInventory:
    """Aggregated inventory returned by `discover_skills`."""

    skills: list[DiscoveredSkill]
    harnesses_scanned: tuple[str, ...]
    require_specialist_skills: bool
    recommended_specialist_catalog: str
    warnings: list[str]


def _has_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _unquote_yaml_scalar(val: str) -> str:
    if len(val) >= 2 and val[0] == val[-1]:
        if val[0] == "'":
            inner = val[1:-1]
            if "'" in inner.replace("''", ""):
                return val
            return inner.replace("''", "'")
        if val[0] == '"':
            try:
                decoded = json.loads(val)
            except json.JSONDecodeError:
                return val
            if isinstance(decoded, str) and not _has_surrogate(decoded):
                return decoded
            return val[1:-1]
    return val


def _finalize_block_scalar(lines: list[str], style: str) -> str:
    trimmed = list(lines)
    while trimmed and not trimmed[-1].strip():
        trimmed.pop()
    if not trimmed:
        return ""
    if style == "literal":
        non_empty = [line for line in trimmed if line.strip()]
        if not non_empty:
            return ""
        min_indent = min(len(line) - len(line.lstrip(" \t")) for line in non_empty)
        dedented = [
            line[min_indent:] if len(line) >= min_indent else "" for line in trimmed
        ]
        return "\n".join(dedented).strip("\n")

    paragraphs: list[str] = []
    current_para: list[str] = []
    for line in trimmed:
        stripped = line.strip()
        if not stripped:
            if current_para:
                paragraphs.append(" ".join(current_para))
                current_para = []
        else:
            current_para.append(stripped)
    if current_para:
        paragraphs.append(" ".join(current_para))
    return "\n".join(paragraphs)


def _parse_frontmatter(text: str) -> dict[str, str] | None:
    """Parse simple YAML frontmatter (`---\\n...\\n---`) using pure stdlib.

    Supports quoted/unquoted values, plain indented continuations, and folded
    (`>`, `>-`, `>+`) or literal (`|`, `|-`, `|+`) block scalars.
    """
    cleaned = text[1:] if text.startswith("\ufeff") else text
    lines = cleaned.splitlines()
    if not lines or lines[0].rstrip(" \t") != "---":
        return None
    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].rstrip(" \t") == "---":
            end_idx = idx
            break
    if end_idx is None:
        return None

    data: dict[str, str] = {}
    current_key: str | None = None
    block_style: str | None = None
    block_lines: list[str] = []

    def _flush_block() -> None:
        nonlocal block_style, block_lines
        if current_key is not None and block_style is not None:
            data[current_key] = _finalize_block_scalar(block_lines, block_style)
        block_style = None
        block_lines = []

    for raw in lines[1:end_idx]:
        is_indented = raw.startswith(" ") or raw.startswith("\t")
        if block_style is not None:
            if not raw.strip() or is_indented:
                block_lines.append(raw)
                continue
            _flush_block()

        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if is_indented and current_key is not None:
            continuation = raw.strip()
            data[current_key] = (
                f"{data[current_key]} {continuation}".strip()
                if data[current_key]
                else continuation
            )
            continue
        if ":" not in raw:
            return None
        key, raw_val = raw.split(":", 1)
        key = key.strip()
        if not key:
            return None
        val = raw_val.strip()
        if val in _BLOCK_SCALAR_FOLDED:
            data[key] = ""
            current_key = key
            block_style = "folded"
            block_lines = []
            continue
        if val in _BLOCK_SCALAR_LITERAL:
            data[key] = ""
            current_key = key
            block_style = "literal"
            block_lines = []
            continue
        data[key] = _unquote_yaml_scalar(val)
        current_key = key

    _flush_block()
    return data


def _is_truncated_utf8_tail(tail: bytes) -> bool:
    """Return True if `tail` (1..3 bytes) is a valid incomplete leading UTF-8 sequence."""
    n = len(tail)
    if n < 1 or n > 3:
        return False
    lead = tail[0]
    if 0xC2 <= lead <= 0xDF:
        expected = 2
    elif 0xE0 <= lead <= 0xEF:
        expected = 3
    elif 0xF0 <= lead <= 0xF4:
        expected = 4
    else:
        return False
    if n >= expected:
        return False
    for b in tail[1:]:
        if not (0x80 <= b <= 0xBF):
            return False
    if n >= 2:
        b1 = tail[1]
        if lead == 0xE0 and b1 < 0xA0:
            return False
        if lead == 0xED and b1 > 0x9F:
            return False
        if lead == 0xF0 and b1 < 0x90:
            return False
        if lead == 0xF4 and b1 > 0x8F:
            return False
    return True


def _read_skill_text_bounded(skill_md: Path) -> tuple[str | None, str | None]:
    """Safely read up to `_MAX_SKILL_READ_BYTES` from a regular `SKILL.md` file."""
    try:
        st = os.stat(skill_md)
    except OSError as exc:
        return None, f"{skill_md}: unable to inspect file ({exc})"
    if not stat.S_ISREG(st.st_mode):
        return None, f"{skill_md}: skipping non-regular file"

    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(skill_md, flags)
    except OSError as exc:
        return None, f"{skill_md}: unable to read file ({exc})"

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, f"{skill_md}: skipping non-regular file"
        chunks: list[bytes] = []
        remaining = _MAX_SKILL_READ_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    except OSError as exc:
        return None, f"{skill_md}: unable to read file ({exc})"
    finally:
        os.close(fd)

    truncated = len(raw) > _MAX_SKILL_READ_BYTES
    data = raw[:_MAX_SKILL_READ_BYTES] if truncated else raw
    try:
        return data.decode("utf-8"), None
    except UnicodeDecodeError as exc:
        if truncated and exc.end == len(data) and _is_truncated_utf8_tail(data[exc.start :]):
            return data[: exc.start].decode("utf-8"), None
        return None, f"{skill_md}: invalid UTF-8 ({exc})"


def _normalize_selected_harnesses(harnesses: Sequence[str]) -> tuple[str, ...]:
    if isinstance(harnesses, str):
        items: Sequence[str] = [harnesses]
    else:
        items = harnesses
    requested: set[str] = set()
    for raw in items:
        if not isinstance(raw, str):
            raise SkillsError(f"harness ID must be a string (got {raw!r})")
        cleaned = raw.strip().lower()
        if not cleaned:
            raise SkillsError("harness ID must be non-empty")
        if cleaned not in HARNESS_SPECS:
            allowed = ", ".join(HARNESS_SPECS)
            raise SkillsError(f"unknown harness {raw!r}; allowed values: {allowed}")
        requested.add(cleaned)
    if not requested:
        raise SkillsError("at least one harness must be specified")
    return tuple(h for h in HARNESS_SPECS if h in requested)


@dataclass
class _SkillAccumulator:
    name: str
    description: str
    dir_name: str
    category: str | None
    path: Path
    harnesses: set[str]
    managed: bool


def discover_skills(
    repo_root: Path | None = None,
    *,
    harnesses: Sequence[str] | None = None,
    home_dir: Path | None = None,
    include_managed: bool = False,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> SkillsInventory:
    """Discover installed specialist skills across configured coding harnesses."""
    require_specialist_skills = False
    recommended_specialist_catalog = DEFAULT_SPECIALIST_CATALOG
    cfg_harnesses: Sequence[str] | None = None

    if repo_root is not None:
        raw_repo = Path(repo_root).expanduser()
        try:
            resolved_repo = resolve_path_strict_cycles(raw_repo)
        except (OSError, RuntimeError) as exc:
            raise SkillsError(
                f"unable to resolve repository directory {repo_root}: {exc}"
            ) from exc
        try:
            repo_exists = resolved_repo.exists()
            repo_is_dir = resolved_repo.is_dir() if repo_exists else False
        except OSError as exc:
            raise SkillsError(
                f"unable to inspect repository directory {repo_root}: {exc}"
            ) from exc
        if not repo_exists:
            raise SkillsError(f"repository directory does not exist: {repo_root}")
        if not repo_is_dir:
            raise SkillsError(f"repository path is not a directory: {resolved_repo}")
        cfg, _sources = resolve_config_with_sources(
            resolved_repo,
            home_dir=home_dir,
            env=env,
            platform=platform,
        )
        require_specialist_skills = cfg.require_specialist_skills
        recommended_specialist_catalog = cfg.recommended_specialist_catalog
        cfg_harnesses = cfg.harnesses

    if harnesses is not None:
        harnesses_scanned = _normalize_selected_harnesses(harnesses)
    elif cfg_harnesses is not None:
        allowed_set = set(cfg_harnesses)
        harnesses_scanned = tuple(h for h in HARNESS_SPECS if h in allowed_set)
    else:
        harnesses_scanned = tuple(HARNESS_SPECS)

    managed_names = frozenset(MANAGED_SKILL_NAMES)
    warnings: list[str] = []
    seen_warnings: set[str] = set()
    by_canonical: dict[Path, _SkillAccumulator] = {}

    def _warn(msg: str) -> None:
        if msg not in seen_warnings:
            seen_warnings.add(msg)
            warnings.append(msg)

    def _validate_dir_entry(entry: Path) -> bool:
        try:
            is_link = entry.is_symlink() or _is_symlink_or_junction(entry)
        except OSError as exc:
            _warn(f"{entry}: unable to inspect entry ({exc})")
            return False
        if is_link:
            try:
                resolve_path_strict_cycles(entry)
            except (OSError, RuntimeError) as exc:
                _warn(f"{entry}: skipping cyclic or unreadable symlink ({exc})")
                return False
            try:
                target_exists = entry.exists()
            except OSError as exc:
                _warn(f"{entry}: unable to inspect symlink target ({exc})")
                return False
            if not target_exists:
                _warn(f"{entry}: skipping broken symlink")
                return False
        try:
            return entry.is_dir()
        except OSError as exc:
            _warn(f"{entry}: unable to inspect directory ({exc})")
            return False

    def _inspect_skill_md(
        skill_md: Path,
        *,
        dir_name: str,
        category: str | None,
        harness: str,
    ) -> None:
        try:
            canonical = resolve_path_strict_cycles(skill_md)
        except (OSError, RuntimeError) as exc:
            _warn(f"{skill_md}: skipping cyclic or unreadable symlink ({exc})")
            return
        try:
            canonical_exists = canonical.exists()
        except OSError as exc:
            _warn(f"{skill_md}: unable to inspect file ({exc})")
            return
        if not canonical_exists:
            _warn(f"{skill_md}: skipping broken symlink")
            return

        existing = by_canonical.get(canonical)
        if existing is not None:
            existing.harnesses.add(harness)
            if existing.category is None and category is not None:
                existing.category = category
            return

        text, read_warning = _read_skill_text_bounded(canonical)
        if read_warning is not None or text is None:
            if read_warning is not None:
                _warn(read_warning)
            return

        fm = _parse_frontmatter(text)
        if fm is None:
            _warn(
                f"{canonical}: missing or malformed YAML frontmatter; "
                f"falling back to directory name {dir_name!r}"
            )
            name = dir_name
            description = ""
        else:
            raw_name = fm.get("name", "").strip()
            name = raw_name if raw_name else dir_name
            description = fm.get("description", "").strip()

        is_managed = (dir_name in managed_names) or (name in managed_names)
        if is_managed and not include_managed:
            return

        by_canonical[canonical] = _SkillAccumulator(
            name=name,
            description=description,
            dir_name=dir_name,
            category=category,
            path=canonical,
            harnesses={harness},
            managed=is_managed,
        )

    def _probe_skill_md(parent: Path) -> Path | None:
        candidate = parent / "SKILL.md"
        try:
            os.lstat(candidate)
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError as exc:
            _warn(f"{candidate}: unable to inspect file ({exc})")
            return None
        return candidate

    for harness in harnesses_scanned:
        spec = HARNESS_SPECS[harness]
        paths = resolve_harness_paths(spec, home=home_dir, env=env, platform=platform)
        for sdir in paths.specialist_skill_dirs:
            try:
                sdir_is_link = sdir.is_symlink() or _is_symlink_or_junction(sdir)
            except OSError as exc:
                _warn(f"{sdir}: unable to inspect skills directory ({exc})")
                continue
            if sdir_is_link:
                try:
                    resolve_path_strict_cycles(sdir)
                except (OSError, RuntimeError) as exc:
                    _warn(f"{sdir}: skipping cyclic or unreadable symlink ({exc})")
                    continue
                try:
                    sdir_exists = sdir.exists()
                except OSError as exc:
                    _warn(f"{sdir}: unable to inspect skills directory ({exc})")
                    continue
                if not sdir_exists:
                    _warn(f"{sdir}: skipping broken symlink")
                    continue
            try:
                if not sdir.is_dir():
                    continue
                children = sorted(sdir.iterdir(), key=lambda p: p.name)
            except OSError as exc:
                _warn(f"{sdir}: unable to list skills directory ({exc})")
                continue

            for child in children:
                if child.name.startswith("."):
                    continue
                if not include_managed and child.name in managed_names:
                    continue
                if not _validate_dir_entry(child):
                    continue

                flat_md = _probe_skill_md(child)
                if flat_md is not None:
                    _inspect_skill_md(
                        flat_md,
                        dir_name=child.name,
                        category=None,
                        harness=harness,
                    )
                    continue

                try:
                    grandchildren = sorted(child.iterdir(), key=lambda p: p.name)
                except OSError as exc:
                    _warn(f"{child}: unable to list category directory ({exc})")
                    continue

                for grandchild in grandchildren:
                    if grandchild.name.startswith("."):
                        continue
                    if not include_managed and grandchild.name in managed_names:
                        continue
                    if not _validate_dir_entry(grandchild):
                        continue
                    nested_md = _probe_skill_md(grandchild)
                    if nested_md is not None:
                        _inspect_skill_md(
                            nested_md,
                            dir_name=grandchild.name,
                            category=child.name,
                            harness=harness,
                        )

    discovered = [
        DiscoveredSkill(
            name=acc.name,
            description=acc.description,
            dir_name=acc.dir_name,
            category=acc.category,
            path=acc.path,
            harnesses=tuple(h for h in HARNESS_SPECS if h in acc.harnesses),
            managed=acc.managed,
        )
        for acc in by_canonical.values()
    ]
    discovered.sort(key=lambda s: (s.name.casefold(), s.dir_name.casefold(), str(s.path)))

    return SkillsInventory(
        skills=discovered,
        harnesses_scanned=harnesses_scanned,
        require_specialist_skills=require_specialist_skills,
        recommended_specialist_catalog=recommended_specialist_catalog,
        warnings=warnings,
    )


def _tokenize(text: str) -> list[str]:
    """Extract lowercase tokens plus compound sub-tokens preserving order."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in _TOKEN_RE.findall(text.lower()):
        cleaned = raw.rstrip("._-")
        if not cleaned:
            continue
        if cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
        parts = [p for p in _COMPOUND_SPLIT_RE.split(cleaned) if p]
        if len(parts) > 1:
            for part in parts:
                if part not in seen:
                    seen.add(part)
                    out.append(part)
    return out


def _normalize_phrase(text: str) -> str:
    return _NORM_SEP_RE.sub(" ", text.lower()).strip()


def _compile_phrase_pattern(phrase: str) -> re.Pattern[str] | None:
    if len(phrase) < 3:
        return None
    words = phrase.split()
    if not words:
        return None
    if len(words[-1]) < 4:
        return re.compile(rf"(?<![a-z0-9+#]){re.escape(phrase)}(?![a-z0-9+#])")
    return re.compile(rf"(?<![a-z0-9+#]){re.escape(phrase)}")


def _phrase_in_normalized(
    phrase: str,
    target: str,
    *,
    compiled: re.Pattern[str] | None = None,
) -> bool:
    if not target:
        return False
    pattern = compiled if compiled is not None else _compile_phrase_pattern(phrase)
    if pattern is None:
        return False
    return pattern.search(target) is not None


def _has_prefix_match(tok: str, candidates: frozenset[str]) -> bool:
    if len(tok) < 4:
        return False
    for cand in candidates:
        if len(cand) >= 4 and (cand.startswith(tok) or tok.startswith(cand)):
            return True
    return False


def match_skills(
    query: str,
    inventory: SkillsInventory,
    *,
    limit: int = 5,
) -> list[SkillMatch]:
    """Deterministically rank skills in `inventory` matching `query`."""
    if not isinstance(query, str) or not query.strip():
        raise SkillsError("query must be non-empty")
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise SkillsError("limit must be >= 1")

    raw_tokens = _tokenize(query)
    if not raw_tokens:
        return []

    filtered = [tok for tok in raw_tokens if tok not in _STOPWORDS]
    query_tokens = tuple(filtered if filtered else raw_tokens)
    norm_query = _normalize_phrase(query)
    phrase_pattern = _compile_phrase_pattern(norm_query)

    matches: list[SkillMatch] = []
    total_query_tokens = len(query_tokens)

    for skill in inventory.skills:
        name_dir_tokens = frozenset(_tokenize(skill.name) + _tokenize(skill.dir_name))
        category_tokens = frozenset(_tokenize(skill.category)) if skill.category else frozenset()
        desc_tokens = frozenset(_tokenize(skill.description))

        raw_score = 0.0
        matched: list[str] = []
        for tok in query_tokens:
            tok_score = 0.0
            if tok in name_dir_tokens:
                tok_score += 6.0
            elif _has_prefix_match(tok, name_dir_tokens):
                tok_score += 4.0

            if tok in category_tokens:
                tok_score += 4.0

            if tok in desc_tokens:
                tok_score += 3.0
            elif _has_prefix_match(tok, desc_tokens):
                tok_score += 1.5

            if tok_score > 0.0:
                matched.append(tok)
                raw_score += tok_score

        if not matched:
            continue

        if phrase_pattern is not None:
            norm_name = _normalize_phrase(skill.name)
            norm_dir = _normalize_phrase(skill.dir_name)
            norm_desc = _normalize_phrase(skill.description)
            if _phrase_in_normalized(
                norm_query, norm_name, compiled=phrase_pattern
            ) or _phrase_in_normalized(norm_query, norm_dir, compiled=phrase_pattern):
                raw_score += 20.0
            elif _phrase_in_normalized(norm_query, norm_desc, compiled=phrase_pattern):
                raw_score += 10.0

        if raw_score <= 0.0:
            continue

        coverage = 0.5 + 0.5 * (len(matched) / total_query_tokens)
        score = round(raw_score * coverage, 2)
        if score <= 0.0:
            continue

        matches.append(
            SkillMatch(
                skill=skill,
                score=score,
                matched_tokens=tuple(matched),
            )
        )

    matches.sort(
        key=lambda m: (
            -m.score,
            -len(m.matched_tokens),
            m.skill.name.casefold(),
            m.skill.dir_name.casefold(),
            str(m.skill.path),
        )
    )
    return matches[:limit]
