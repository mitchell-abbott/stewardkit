"""Local specialist skill discovery and deterministic task-to-skill matching."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat

from stewardkit._git_utils import (
    _OID_HEX_RE,
    _decode_utf8,
    _is_path_exempt,
    _normalize_exempt_patterns,
    _run_git,
    _to_repo_rel,
    _validate_git_ref,
    detect_audit_surfaces,
)
from stewardkit._perf_specs import companion_format_names_for_path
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
    orchestration_mode: str = "auto"


@dataclass(frozen=True)
class DomainSkillMatch:
    """Matched specialist skills for a single inferred domain."""

    domain: str
    query: str
    files: tuple[str, ...]
    matched: bool
    matches: tuple[SkillMatch, ...]


@dataclass(frozen=True)
class DiffSkillRouting:
    """Aggregated diff-scoped specialist routing result."""

    domains: tuple[DomainSkillMatch, ...]
    unmatched_domains: tuple[str, ...]
    require_specialist_skills: bool
    recommended_specialist_catalog: str
    pause_required: bool
    base_ref: str | None = None
    orchestration_mode: str = "auto"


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
    orchestration_mode = "auto"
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
        orchestration_mode = cfg.orchestration_mode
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
        orchestration_mode=orchestration_mode,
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


_DOMAIN_QUERIES: tuple[tuple[str, str], ...] = (
    ("devops", "devops ci cd github actions automation"),
    ("documentation", "technical writer documentation readme"),
    ("testing", "test automation qa testing"),
    ("frontend", "frontend ui web react css"),
    ("database", "database sql schema optimization"),
    ("mobile", "mobile ios android app"),
    ("game-dev", "game developer shader godot unity unreal"),
    ("prompt-engineering", "prompt engineer skill instructions"),
    ("backend", "backend software architecture engineering"),
)

_FRONTEND_EXTS: frozenset[str] = frozenset(
    {
        ".tsx",
        ".jsx",
        ".vue",
        ".svelte",
        ".css",
        ".scss",
        ".sass",
        ".less",
        ".html",
        ".htm",
        ".astro",
        ".mdx",
        ".qml",
        ".xaml",
        ".ui",
    }
)
_BUNDLER_CONFIG_EXTS: frozenset[str] = frozenset(
    {".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".json", ".yaml", ".yml", ".toml"}
)
_MOBILE_EXTS: frozenset[str] = frozenset(
    {
        ".swift",
        ".kt",
        ".kts",
        ".dart",
        ".m",
        ".mm",
        ".storyboard",
        ".xib",
    }
)
_GAMEDEV_EXTS: frozenset[str] = frozenset(
    {
        ".gd",
        ".tscn",
        ".tres",
        ".shader",
        ".gdshader",
        ".compute",
        ".cginc",
        ".hlsl",
        ".glsl",
        ".wgsl",
        ".vert",
        ".frag",
        ".comp",
        ".usf",
        ".ush",
        ".metal",
        ".unity",
        ".uproject",
        ".uplugin",
        ".uasset",
    }
)
_DOC_EXTS: frozenset[str] = frozenset({".md", ".rst", ".adoc"})
_BACKEND_EXTS: frozenset[str] = frozenset(
    {
        ".py",
        ".pyi",
        ".ipynb",
        ".go",
        ".rs",
        ".java",
        ".rb",
        ".rake",
        ".gemspec",
        ".php",
        ".phtml",
        ".cs",
        ".vb",
        ".c",
        ".cc",
        ".cpp",
        ".cxx",
        ".h",
        ".hh",
        ".hpp",
        ".hxx",
        ".zig",
        ".ex",
        ".exs",
        ".gleam",
        ".scala",
        ".sc",
        ".ts",
        ".js",
        ".mjs",
        ".cjs",
        ".sh",
        ".bash",
        ".bats",
        ".ps1",
        ".psm1",
        ".psd1",
        ".pl",
        ".pm",
        ".t",
        ".lua",
        ".r",
        ".rmd",
        ".cbl",
        ".cob",
        ".cpy",
    }
)


def _classify_path_domain(rel_path: str) -> str | None:
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    if not norm:
        return None

    posix = PurePosixPath(norm)
    parts_lower = tuple(p.lower() for p in posix.parts)
    name = posix.name
    lower_name = name.lower()
    lower_norm = norm.lower()
    suffix = posix.suffix.lower()

    # 1. Tests
    if (
        lower_norm.startswith("tests/")
        or lower_norm.startswith("test/")
        or lower_name.startswith("test_")
        or "_test." in lower_name
        or ".spec." in lower_name
        or ".test." in lower_name
    ):
        return "testing"

    # 2. CI/CD / DevOps / IaC / Policy / Helm / Release scripts
    if (
        lower_norm.startswith(".github/workflows/")
        or lower_norm.startswith(".github/actions/")
        or lower_norm.startswith("scripts/")
        or lower_name.startswith("dockerfile")
        or lower_name.startswith("docker-compose")
        or suffix in {".tf", ".tfvars", ".tofu", ".rego", ".tpl"}
        or lower_name in {"makefile", "justfile", "chart.yaml", "wrangler.toml", "serverless.yml", "serverless.yaml"}
        or lower_name.startswith("makefile.")
        or (
            (
                lower_norm.startswith(("charts/", "templates/"))
                or "charts" in parts_lower[:-1]
                or "templates" in parts_lower[:-1]
            )
            and suffix in {".yaml", ".yml"}
        )
    ):
        return "devops"

    # 3. Skills / Prompts
    if lower_norm.startswith("skills/") or lower_norm.startswith("prompts/"):
        return "prompt-engineering"

    # 4. Database / SQL
    if (
        suffix == ".sql"
        or lower_norm.startswith("migrations/")
        or "migrations" in parts_lower[:-1]
        or lower_name == "schema.prisma"
    ):
        return "database"

    # 5. Mobile
    if (
        suffix in _MOBILE_EXTS
        or lower_norm.startswith("ios/")
        or lower_norm.startswith("android/")
        or (
            suffix == ".xml"
            and "res" in parts_lower[:-1]
            and any(p == "layout" or p.startswith("layout-") for p in parts_lower[:-1])
        )
    ):
        return "mobile"

    # 6. Game Dev
    if suffix in _GAMEDEV_EXTS or lower_name == "project.godot":
        return "game-dev"

    # 7. Frontend / UI / Desktop UI
    if (
        suffix in _FRONTEND_EXTS
        or lower_name == "tauri.conf.json"
        or (
            suffix in _BUNDLER_CONFIG_EXTS
            and "Web & App Bundlers" in companion_format_names_for_path(norm)
        )
    ):
        return "frontend"

    # 8. Documentation / Markdown
    if lower_norm.startswith("docs/") or suffix in _DOC_EXTS:
        return "documentation"

    # 9. Backend / Core code
    if suffix in _BACKEND_EXTS:
        return "backend"

    return None


def infer_domains_from_paths(
    paths: Sequence[str],
    *,
    security_sensitive: bool = False,
    security_files: Sequence[str] = (),
    performance_sensitive: bool = False,
    performance_files: Sequence[str] = (),
    include_code_review: bool = True,
    include_git_workflow: bool = False,
    include_triage: bool = False,
) -> list[tuple[str, str, tuple[str, ...]]]:
    """Deterministically map changed file paths to `(domain_label, query, matched_files)`."""
    unique_paths: list[str] = []
    seen_paths: set[str] = set()
    for raw in paths:
        if raw and raw not in seen_paths:
            seen_paths.add(raw)
            unique_paths.append(raw)

    buckets: dict[str, list[str]] = {}
    for rel_path in unique_paths:
        domain = _classify_path_domain(rel_path)
        if domain is not None:
            buckets.setdefault(domain, []).append(rel_path)

    inferred: list[tuple[str, str, tuple[str, ...]]] = []
    for domain, query in _DOMAIN_QUERIES:
        matched_files = buckets.get(domain)
        if matched_files:
            inferred.append((domain, query, tuple(matched_files)))

    if include_code_review and unique_paths:
        inferred.append(
            ("code-review", "code reviewer review correctness", tuple(unique_paths))
        )

    if security_sensitive:
        sec_unique: list[str] = []
        seen_sec: set[str] = set()
        for raw in security_files:
            if raw and raw not in seen_sec:
                seen_sec.add(raw)
                sec_unique.append(raw)
        sec_scope = tuple(sec_unique) if sec_unique else tuple(unique_paths)
        inferred.append(
            ("security-audit", "application security audit appsec", sec_scope)
        )

    if performance_sensitive:
        perf_unique: list[str] = []
        seen_perf: set[str] = set()
        for raw in performance_files:
            if raw and raw not in seen_perf:
                seen_perf.add(raw)
                perf_unique.append(raw)
        perf_scope = tuple(perf_unique) if perf_unique else tuple(unique_paths)
        inferred.append(
            (
                "performance-audit",
                "performance benchmarker optimization latency complexity",
                perf_scope,
            )
        )

    if include_git_workflow and unique_paths:
        inferred.append(
            ("git-workflow", "git workflow branching commits", tuple(unique_paths))
        )

    if include_triage and unique_paths:
        inferred.append(
            ("triage", "reality checker evidence verification qa", tuple(unique_paths))
        )

    return inferred


def match_skills_from_paths(
    paths: Sequence[str],
    inventory: SkillsInventory,
    *,
    security_sensitive: bool = False,
    security_files: Sequence[str] = (),
    performance_sensitive: bool = False,
    performance_files: Sequence[str] = (),
    include_code_review: bool = True,
    include_git_workflow: bool = False,
    include_triage: bool = False,
    limit: int = 3,
    base_ref: str | None = None,
    _query_cache: dict[tuple[str, int], tuple[SkillMatch, ...]] | None = None,
) -> DiffSkillRouting:
    """Match installed specialist skills against domains inferred from `paths`."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise SkillsError("limit must be >= 1")

    inferred = infer_domains_from_paths(
        paths,
        security_sensitive=security_sensitive,
        security_files=security_files,
        performance_sensitive=performance_sensitive,
        performance_files=performance_files,
        include_code_review=include_code_review,
        include_git_workflow=include_git_workflow,
        include_triage=include_triage,
    )
    domain_matches: list[DomainSkillMatch] = []
    for domain, query, files in inferred:
        if _query_cache is not None:
            cache_key = (query, limit)
            ranked = _query_cache.get(cache_key)
            if ranked is None:
                ranked = tuple(match_skills(query, inventory, limit=limit))
                _query_cache[cache_key] = ranked
        else:
            ranked = tuple(match_skills(query, inventory, limit=limit))
        domain_matches.append(
            DomainSkillMatch(
                domain=domain,
                query=query,
                files=files,
                matched=bool(ranked),
                matches=ranked,
            )
        )

    unmatched = tuple(d.domain for d in domain_matches if not d.matched)
    pause_required = bool(
        inventory.require_specialist_skills
        and inventory.orchestration_mode != "single-agent"
        and unmatched
    )
    return DiffSkillRouting(
        domains=tuple(domain_matches),
        unmatched_domains=unmatched,
        require_specialist_skills=inventory.require_specialist_skills,
        recommended_specialist_catalog=inventory.recommended_specialist_catalog,
        pause_required=pause_required,
        base_ref=base_ref,
        orchestration_mode=inventory.orchestration_mode,
    )


def _extract_non_exempt_diff_paths_z(
    raw: str,
    repo_subpath: str,
    exempt_patterns: tuple[str, ...],
) -> tuple[list[str], list[str]]:
    tokens = raw.split("\0")
    out: list[str] = []
    seen: set[str] = set()
    reviewable_git_paths: set[str] = set()
    exempt_git_candidates: list[str] = []
    idx = 0
    total = len(tokens)
    while idx < total:
        status = tokens[idx]
        idx += 1
        if not status:
            continue
        if status[0] in {"R", "C"}:
            if idx + 1 >= total:
                break
            old_git = tokens[idx]
            new_git = tokens[idx + 1]
            idx += 2
            old_rel, old_inside = _to_repo_rel(old_git, repo_subpath)
            new_rel, new_inside = _to_repo_rel(new_git, repo_subpath)
            is_exempt = (
                old_inside
                and new_inside
                and _is_path_exempt(old_rel, exempt_patterns)
                and _is_path_exempt(new_rel, exempt_patterns)
            )
            if is_exempt:
                exempt_git_candidates.extend((old_git, new_git))
            else:
                reviewable_git_paths.add(old_git)
                reviewable_git_paths.add(new_git)
                if new_inside and new_rel and new_rel != "." and new_rel not in seen:
                    seen.add(new_rel)
                    out.append(new_rel)
                if (
                    old_inside
                    and old_rel
                    and old_rel != "."
                    and not _is_path_exempt(old_rel, exempt_patterns)
                    and old_rel not in seen
                ):
                    seen.add(old_rel)
                    out.append(old_rel)
        else:
            if idx >= total:
                break
            git_path = tokens[idx]
            idx += 1
            rel, inside = _to_repo_rel(git_path, repo_subpath)
            if inside and _is_path_exempt(rel, exempt_patterns):
                exempt_git_candidates.append(git_path)
            else:
                reviewable_git_paths.add(git_path)
                if inside and rel and rel != "." and rel not in seen:
                    seen.add(rel)
                    out.append(rel)

    exempt_git_paths: list[str] = []
    seen_exempt: set[str] = set()
    for p in exempt_git_candidates:
        if p not in reviewable_git_paths and p not in seen_exempt:
            seen_exempt.add(p)
            exempt_git_paths.append(p)
    return out, exempt_git_paths


def _parse_porcelain_non_exempt_z(
    raw: str,
    repo_subpath: str,
    exempt_patterns: tuple[str, ...],
) -> tuple[list[str], list[str]]:
    tokens = raw.split("\0")
    out: list[str] = []
    seen: set[str] = set()
    reviewable_git_paths: set[str] = set()
    exempt_git_candidates: list[str] = []
    idx = 0
    total = len(tokens)
    while idx < total:
        entry = tokens[idx]
        idx += 1
        if not entry or len(entry) < 4:
            continue
        xy = entry[:2]
        dest_git = entry[3:]
        src_git: str | None = None
        if "R" in xy or "C" in xy:
            if idx < total:
                src_git = tokens[idx]
                idx += 1
        if xy == "!!":
            continue
        dest_rel, dest_inside = _to_repo_rel(dest_git, repo_subpath)
        if src_git is not None:
            src_rel, src_inside = _to_repo_rel(src_git, repo_subpath)
            is_exempt = (
                src_inside
                and dest_inside
                and _is_path_exempt(src_rel, exempt_patterns)
                and _is_path_exempt(dest_rel, exempt_patterns)
            )
            if is_exempt:
                exempt_git_candidates.extend((src_git, dest_git))
            else:
                reviewable_git_paths.add(src_git)
                reviewable_git_paths.add(dest_git)
                if dest_inside and dest_rel and dest_rel != "." and dest_rel not in seen:
                    seen.add(dest_rel)
                    out.append(dest_rel)
                if (
                    src_inside
                    and src_rel
                    and src_rel != "."
                    and not _is_path_exempt(src_rel, exempt_patterns)
                    and src_rel not in seen
                ):
                    seen.add(src_rel)
                    out.append(src_rel)
        else:
            if dest_inside and _is_path_exempt(dest_rel, exempt_patterns):
                exempt_git_candidates.append(dest_git)
            else:
                reviewable_git_paths.add(dest_git)
                if dest_inside and dest_rel and dest_rel != "." and dest_rel not in seen:
                    seen.add(dest_rel)
                    out.append(dest_rel)

    exempt_git_paths: list[str] = []
    seen_exempt: set[str] = set()
    for p in exempt_git_candidates:
        if p not in reviewable_git_paths and p not in seen_exempt:
            seen_exempt.add(p)
            exempt_git_paths.append(p)
    return out, exempt_git_paths


def match_skills_from_diff(
    repo_root: Path,
    *,
    base_ref: str | None = None,
    harnesses: Sequence[str] | None = None,
    home_dir: Path | None = None,
    limit: int = 3,
    include_working_tree: bool = True,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> tuple[list[str], DiffSkillRouting, SkillsInventory]:
    """Resolve non-exempt git diff paths and route them to installed specialist skills."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise SkillsError("limit must be >= 1")

    raw_repo = Path(repo_root).expanduser()
    try:
        root = resolve_path_strict_cycles(raw_repo)
    except (OSError, RuntimeError) as exc:
        raise SkillsError(f"unable to resolve repository directory {repo_root}: {exc}") from exc
    try:
        exists = root.exists()
        is_dir = root.is_dir() if exists else False
    except OSError as exc:
        raise SkillsError(f"unable to inspect repository directory {repo_root}: {exc}") from exc
    if not exists:
        raise SkillsError(f"repository directory does not exist: {repo_root}")
    if not is_dir:
        raise SkillsError(f"repository path is not a directory: {root}")

    resolved_home: Path | None = None
    if home_dir is not None:
        try:
            resolved_home = resolve_path_strict_cycles(Path(home_dir).expanduser())
        except (OSError, RuntimeError) as exc:
            raise SkillsError(f"unable to resolve home directory {home_dir}: {exc}") from exc

    cfg, _sources = resolve_config_with_sources(
        root, home_dir=resolved_home, env=env, platform=platform
    )
    if cfg.mode == "excluded":
        raise SkillsError("directory is excluded by user config (projectless.exclude_paths)")

    toplevel_proc = _run_git(root, "rev-parse", "--show-toplevel")
    if toplevel_proc is None or toplevel_proc.returncode != 0:
        raise SkillsError("not a git repository")
    toplevel_str = _decode_utf8(toplevel_proc.stdout).strip()
    if not toplevel_str:
        raise SkillsError("not a git repository")
    try:
        git_toplevel = resolve_path_strict_cycles(Path(toplevel_str))
        rel_sub = root.relative_to(git_toplevel)
    except (OSError, RuntimeError, ValueError) as exc:
        raise SkillsError(f"unable to resolve git worktree for {root}: {exc}") from exc

    repo_subpath = "" if rel_sub == Path(".") else rel_sub.as_posix()
    scope = f":(literal){repo_subpath}" if repo_subpath else "."

    effective_base = _validate_git_ref(
        base_ref if base_ref is not None else cfg.git.default_branch,
        label="base ref",
        error_cls=SkillsError,
    )

    head_proc = _run_git(git_toplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
    if head_proc is None or head_proc.returncode != 0 or not _decode_utf8(head_proc.stdout).strip():
        raise SkillsError("HEAD has no commits yet")
    head_sha = _decode_utf8(head_proc.stdout).strip()
    if not _OID_HEX_RE.fullmatch(head_sha):
        raise SkillsError(f"unexpected HEAD commit OID: {head_sha!r}")

    base_proc = _run_git(
        git_toplevel, "rev-parse", "--verify", "--quiet", f"{effective_base}^{{commit}}"
    )
    if base_proc is None or base_proc.returncode != 0 or not _decode_utf8(base_proc.stdout).strip():
        raise SkillsError(
            f"base ref {effective_base!r} could not be resolved; pass --base <ref>"
        )
    base_sha = _decode_utf8(base_proc.stdout).strip()
    if not _OID_HEX_RE.fullmatch(base_sha):
        raise SkillsError(
            f"unexpected base commit OID for {effective_base!r}: {base_sha!r}"
        )

    name_status_proc = _run_git(
        git_toplevel,
        "-c",
        "core.quotepath=false",
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        "--name-status",
        "-z",
        f"{base_sha}..{head_sha}",
        "--",
        scope,
    )
    if name_status_proc is None or name_status_proc.returncode != 0:
        err_msg = (
            _decode_utf8(name_status_proc.stderr).strip()
            if name_status_proc is not None
            else "git unavailable"
        )
        raise SkillsError(f"unable to list changed files: {err_msg}")

    exempt_patterns = _normalize_exempt_patterns(cfg.bar.exempt_review_files)
    changed_paths, exempt_git_paths = _extract_non_exempt_diff_paths_z(
        _decode_utf8(name_status_proc.stdout),
        repo_subpath,
        exempt_patterns,
    )

    wt_exempt_git_paths: list[str] = []
    if include_working_tree:
        status_proc = _run_git(
            git_toplevel,
            "-c",
            "core.quotepath=false",
            "status",
            "--porcelain",
            "-z",
            "--untracked-files=all",
            "--",
            scope,
        )
        if status_proc is None or status_proc.returncode != 0:
            err_msg = (
                _decode_utf8(status_proc.stderr).strip()
                if status_proc is not None
                else "git unavailable"
            )
            raise SkillsError(f"unable to inspect git working tree status: {err_msg}")
        wt_paths, wt_exempt_git_paths = _parse_porcelain_non_exempt_z(
            _decode_utf8(status_proc.stdout),
            repo_subpath,
            exempt_patterns,
        )
        seen_paths = set(changed_paths)
        for rel in wt_paths:
            if rel not in seen_paths:
                seen_paths.add(rel)
                changed_paths.append(rel)

    diff_text = ""
    if changed_paths and (cfg.bar.security_audit or cfg.bar.performance_audit):
        diff_parts: list[str] = []
        committed_pathspecs = [
            "--",
            scope,
            *(f":(exclude,literal){p}" for p in exempt_git_paths),
        ]
        committed_diff_proc = _run_git(
            git_toplevel,
            "-c",
            "core.quotepath=false",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            f"{base_sha}..{head_sha}",
            *committed_pathspecs,
        )
        if committed_diff_proc is None or committed_diff_proc.returncode != 0:
            err_msg = (
                _decode_utf8(committed_diff_proc.stderr).strip()
                if committed_diff_proc is not None
                else "git unavailable"
            )
            raise SkillsError(f"unable to inspect git diff: {err_msg}")
        committed_diff = _decode_utf8(committed_diff_proc.stdout)
        if committed_diff:
            diff_parts.append(committed_diff)

        if include_working_tree:
            wt_pathspecs = [
                "--",
                scope,
                *(f":(exclude,literal){p}" for p in wt_exempt_git_paths),
            ]
            wt_diff_proc = _run_git(
                git_toplevel,
                "-c",
                "core.quotepath=false",
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                head_sha,
                *wt_pathspecs,
            )
            if wt_diff_proc is None or wt_diff_proc.returncode != 0:
                err_msg = (
                    _decode_utf8(wt_diff_proc.stderr).strip()
                    if wt_diff_proc is not None
                    else "git unavailable"
                )
                raise SkillsError(f"unable to inspect working tree git diff: {err_msg}")
            wt_diff = _decode_utf8(wt_diff_proc.stdout)
            if wt_diff:
                diff_parts.append(wt_diff)

        diff_text = "\n".join(diff_parts)

    if changed_paths and (cfg.bar.security_audit or cfg.bar.performance_audit):
        triggers, perf_triggers = detect_audit_surfaces(
            changed_paths,
            diff_text,
            repo_subpath=repo_subpath,
            include_security=cfg.bar.security_audit,
            include_performance=cfg.bar.performance_audit,
        )
    else:
        triggers, perf_triggers = [], []
    sec_files = tuple(dict.fromkeys(t.path for t in triggers))
    perf_files = tuple(dict.fromkeys(t.path for t in perf_triggers))

    inventory = discover_skills(
        repo_root=root,
        harnesses=harnesses,
        home_dir=resolved_home,
        include_managed=False,
        env=env,
        platform=platform,
    )
    routing = match_skills_from_paths(
        changed_paths,
        inventory,
        security_sensitive=bool(triggers),
        security_files=sec_files,
        performance_sensitive=bool(perf_triggers),
        performance_files=perf_files,
        include_code_review=True,
        include_git_workflow=(cfg.orchestration_mode != "single-agent"),
        include_triage=(cfg.orchestration_mode != "single-agent" and cfg.profile != "light"),
        limit=limit,
        base_ref=effective_base,
    )
    return changed_paths, routing, inventory
