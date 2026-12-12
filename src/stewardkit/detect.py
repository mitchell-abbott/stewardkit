"""Purely read-only repository discovery for `stewardkit init --detect`."""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field
import os
from pathlib import Path, PurePosixPath
import shlex
import stat

from stewardkit._git_utils import _decode_utf8, _run_git, _validate_git_ref
from stewardkit._perf_specs import (
    COMPANION_FORMAT_NAMES,
    companion_format_names_for_path,
)
from stewardkit.config import (
    CONFIG_FILENAME,
    LOCAL_CONFIG_FILENAME,
    ConfigError,
    _is_symlink_or_junction,
    assert_contained_path,
    detect_git_context,
    resolve_path_strict_cycles,
)
from stewardkit.harnesses import detect_installed_harnesses
from stewardkit.markers import _scan_markers
from stewardkit.skills import SkillsError, discover_skills
from stewardkit.test_parity import _SKIP_DIRS
from stewardkit.test_parsers import (
    ALL_LANGUAGE_ADAPTERS,
    UNSUPPORTED_TEST_FILE_RE,
    read_regular_utf8_bounded,
)

_MAX_DETECT_READ_BYTES = 1_048_576
_MAX_WALK_FILES = 5_000
_MAX_WALK_DIRS = 2_000
_MAX_WALK_ENTRIES = 10_000
_MAX_WALK_DEPTH = 8
_GIT_DETECT_TIMEOUT_SEC = 10.0

_DETECT_SKIP_DIRS: frozenset[str] = _SKIP_DIRS | frozenset(
    {
        ".tox",
        ".mypy_cache",
        ".ruff_cache",
        ".cache",
        ".hg",
        ".svn",
        ".idea",
        ".vscode",
    }
)

_RULE_FILE_CANDIDATES: tuple[str, ...] = (
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".github/copilot-instructions.md",
    ".github/instructions/stewardkit.instructions.md",
    ".junie/guidelines.md",
)

_CODEOWNERS_CANDIDATES: tuple[str, ...] = (
    ".github/CODEOWNERS",
    "CODEOWNERS",
    "docs/CODEOWNERS",
)

_STANDARD_TEST_DIR_NAMES: frozenset[str] = frozenset(
    {
        "tests",
        "test",
        "spec",
        "specs",
        "__tests__",
        "e2e",
        "integration",
        "unit",
    }
)


class DetectError(RuntimeError):
    """Raised when `detect_repo_onboarding` cannot inspect the target directory."""


@dataclass(frozen=True)
class ExistingRuleFile:
    """Metadata for an existing harness instruction/rule file discovered in the repo."""

    path: str
    bytes: int
    has_managed_markers: bool


@dataclass
class RepoDetectionReport:
    """Purely read-only discovery report returned by `detect_repo_onboarding`."""

    repo_root: Path
    is_git_repo: bool
    default_branch: str
    commit_count: int
    author_count: int
    has_codeowners: bool
    has_workflows: bool
    has_gitattributes: bool
    team_detected: bool
    has_stewardkit_config: bool
    has_local_config: bool
    existing_rule_files: list[ExistingRuleFile]
    has_readme: bool
    existing_docs: dict[str, bool]
    gitignore_has_local_config: bool
    installed_harnesses: list[str]
    specialist_skill_count: int
    detected_test_roots: list[str]
    detected_languages: list[str]
    detected_test_files: int
    unsupported_test_files: list[str]
    scan_truncated: bool
    recommended_profile: str
    recommended_team: bool
    recommended_antigravity_file: str
    recommended_default_branch: str
    recommended_test_roots: list[str]
    recommended_flags: list[str]
    recommended_command: str
    detected_companion_formats: list[str] = field(default_factory=list)


def _path_exists_no_follow(path: Path) -> bool:
    try:
        os.lstat(path)
    except OSError:
        return False
    return True


def _is_contained_regular_non_symlink(root: Path, rel_path: str) -> bool:
    try:
        contained = assert_contained_path(root / Path(rel_path), root, allow_symlinks=False)
    except ConfigError:
        return False
    try:
        if _is_symlink_or_junction(contained):
            return False
        st = os.lstat(contained)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _is_contained_dir_non_symlink(root: Path, rel_path: str) -> bool:
    try:
        contained = assert_contained_path(root / Path(rel_path), root, allow_symlinks=False)
    except ConfigError:
        return False
    try:
        if _is_symlink_or_junction(contained):
            return False
        st = os.lstat(contained)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode)


def _has_readme(root: Path) -> bool:
    if _is_contained_regular_non_symlink(root, "README.md"):
        return True
    try:
        for entry in root.iterdir():
            if entry.name.lower() == "readme.md":
                if _is_contained_regular_non_symlink(root, entry.name):
                    return True
    except OSError:
        pass
    return False


def _has_github_workflows(root: Path) -> bool:
    if not _is_contained_dir_non_symlink(root, ".github/workflows"):
        return False
    wf_dir = root / ".github" / "workflows"
    try:
        for entry in wf_dir.iterdir():
            if entry.name.lower().endswith((".yml", ".yaml")):
                try:
                    if _is_symlink_or_junction(entry):
                        continue
                    st = os.lstat(entry)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    return True
    except OSError:
        return False
    return False


def _inspect_rule_files(root: Path) -> list[ExistingRuleFile]:
    found: list[ExistingRuleFile] = []
    for rel in _RULE_FILE_CANDIDATES:
        try:
            contained = assert_contained_path(root / Path(rel), root, allow_symlinks=False)
        except ConfigError:
            continue
        try:
            if _is_symlink_or_junction(contained):
                continue
            st = os.lstat(contained)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        byte_size = int(st.st_size)
        has_markers = False
        try:
            text = read_regular_utf8_bounded(
                contained,
                max_bytes=_MAX_DETECT_READ_BYTES,
                nofollow=True,
            )
        except (OSError, UnicodeDecodeError):
            has_markers = False
        else:
            starts, ends = _scan_markers(text)
            has_markers = bool(starts and ends)
        found.append(
            ExistingRuleFile(
                path=rel,
                bytes=byte_size,
                has_managed_markers=has_markers,
            )
        )
    return found


def _gitignore_has_local_config(root: Path) -> bool:
    try:
        contained = assert_contained_path(root / ".gitignore", root, allow_symlinks=False)
    except ConfigError:
        return False
    try:
        if _is_symlink_or_junction(contained):
            return False
        text = read_regular_utf8_bounded(
            contained,
            max_bytes=_MAX_DETECT_READ_BYTES,
            nofollow=True,
        )
    except (OSError, UnicodeDecodeError):
        return False
    targets = {
        LOCAL_CONFIG_FILENAME,
        f"/{LOCAL_CONFIG_FILENAME}",
        f"./{LOCAL_CONFIG_FILENAME}",
    }
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped in targets:
            return True
    return False


def _infer_test_root(rel_posix: str) -> str:
    parts = PurePosixPath(rel_posix).parts
    if len(parts) <= 1:
        return "."
    dir_parts = parts[:-1]
    for idx, seg in enumerate(dir_parts):
        if seg.lower() in _STANDARD_TEST_DIR_NAMES:
            return PurePosixPath(*dir_parts[: idx + 1]).as_posix()
    return dir_parts[0]


def _collapse_test_roots(raw_roots: set[str]) -> list[str]:
    if not raw_roots:
        return []
    if "." in raw_roots:
        return ["."]
    ordered = sorted(raw_roots, key=lambda r: (len(PurePosixPath(r).parts), r))
    kept: list[str] = []
    for cand in ordered:
        if any(
            cand == existing or cand.startswith(existing + "/")
            for existing in kept
        ):
            continue
        kept.append(cand)
    return sorted(kept)


def _sanitize_cli_test_roots(roots: Sequence[str]) -> list[str]:
    """Filter control chars/commas and prefix leading-'-' paths with './' for argparse safety."""
    safe: list[str] = []
    for root_entry in roots:
        if "," in root_entry or any(ord(c) < 0x20 or ord(c) == 0x7F for c in root_entry):
            continue
        safe.append(f"./{root_entry}" if root_entry.startswith("-") else root_entry)
    return safe


def _discover_tests_universal(
    root: Path,
    *,
    max_files: int = _MAX_WALK_FILES,
    max_depth: int = _MAX_WALK_DEPTH,
    max_dirs: int = _MAX_WALK_DIRS,
    max_entries: int = _MAX_WALK_ENTRIES,
) -> tuple[list[str], list[str], int, list[str], bool, list[str]]:
    """Walk `root` safely (no symlinks, bounded depth/count) for 27 test adapters and companion formats."""
    detected_roots_raw: set[str] = set()
    detected_lang_names: set[str] = set()
    detected_companion_names: set[str] = set()
    detected_test_files = 0
    unsupported_files: list[str] = []
    inspected_files = 0
    inspected_dirs = 0
    inspected_entries = 0
    truncated = False

    queue: deque[tuple[Path, int]] = deque([(root, 0)])
    while queue and not truncated:
        cur_dir, depth = queue.popleft()
        inspected_dirs += 1
        if inspected_dirs > max_dirs:
            truncated = True
            break

        raw_entries: list[os.DirEntry[str]] = []
        hit_entry_cap = False
        try:
            with os.scandir(cur_dir) as it:
                for entry in it:
                    raw_entries.append(entry)
                    if inspected_entries + len(raw_entries) > max_entries:
                        hit_entry_cap = True
                        break
        except OSError:
            continue
        if hit_entry_cap:
            truncated = True
        raw_entries.sort(key=lambda e: e.name)

        subdirs: list[Path] = []
        for entry in raw_entries:
            inspected_entries += 1
            if inspected_entries > max_entries:
                truncated = True
                break

            entry_path = Path(entry.path)
            try:
                if _is_symlink_or_junction(entry_path):
                    continue
                st = os.lstat(entry_path)
            except OSError:
                continue

            if stat.S_ISDIR(st.st_mode):
                if entry.name in _DETECT_SKIP_DIRS:
                    continue
                if depth + 1 <= max_depth:
                    subdirs.append(entry_path)
                continue

            if not stat.S_ISREG(st.st_mode):
                continue

            inspected_files += 1
            if inspected_files > max_files:
                truncated = True
                break

            rel_posix = entry_path.relative_to(root).as_posix()
            companion_matches = companion_format_names_for_path(rel_posix)
            if companion_matches:
                detected_companion_names.update(companion_matches)

            if st.st_size > _MAX_DETECT_READ_BYTES:
                continue

            matched_adapter = None
            for adapter in ALL_LANGUAGE_ADAPTERS:
                try:
                    if adapter.matches_file(entry_path, rel_posix):
                        matched_adapter = adapter
                        break
                except OSError:
                    continue

            if matched_adapter is not None:
                detected_test_files += 1
                detected_lang_names.add(matched_adapter.name)
                detected_roots_raw.add(_infer_test_root(rel_posix))
            elif UNSUPPORTED_TEST_FILE_RE.search(entry.name):
                unsupported_files.append(rel_posix)

        if not truncated:
            for sd in subdirs:
                queue.append((sd, depth + 1))

    canonical_languages = [
        adapter.name for adapter in ALL_LANGUAGE_ADAPTERS if adapter.name in detected_lang_names
    ]
    canonical_companion_formats = [
        name for name in COMPANION_FORMAT_NAMES if name in detected_companion_names
    ]
    return (
        _collapse_test_roots(detected_roots_raw),
        canonical_languages,
        detected_test_files,
        sorted(unsupported_files),
        truncated,
        canonical_companion_formats,
    )


def detect_repo_onboarding(
    repo_root: Path,
    *,
    home_dir: Path | None = None,
) -> RepoDetectionReport:
    """Inspect `repo_root` read-only and emit deterministic `stewardkit init` recommendations."""
    raw_repo = Path(repo_root).expanduser()
    try:
        root = resolve_path_strict_cycles(raw_repo)
    except (OSError, RuntimeError) as exc:
        raise DetectError(f"unable to resolve repository directory {repo_root}: {exc}") from exc
    if not root.exists():
        raise DetectError(f"repository directory does not exist: {repo_root}")
    if not root.is_dir():
        raise DetectError(f"repository path is not a directory: {root}")

    resolved_home: Path | None = None
    if home_dir is not None:
        try:
            resolved_home = resolve_path_strict_cycles(Path(home_dir).expanduser())
        except (OSError, RuntimeError) as exc:
            raise DetectError(f"unable to resolve home directory {home_dir}: {exc}") from exc

    # 1. Git context (read-only)
    is_git_repo, default_branch = detect_git_context(root)
    commit_count = 0
    author_count = 0
    if is_git_repo:
        count_proc = _run_git(
            root,
            "rev-list",
            "--count",
            "--max-count=100",
            "HEAD",
            timeout=_GIT_DETECT_TIMEOUT_SEC,
        )
        if count_proc is not None and count_proc.returncode == 0:
            raw_count = _decode_utf8(count_proc.stdout).strip()
            if raw_count.isdigit():
                commit_count = int(raw_count)

        authors_proc = _run_git(
            root,
            "log",
            "-n",
            "100",
            "--format=%ae",
            timeout=_GIT_DETECT_TIMEOUT_SEC,
        )
        if authors_proc is not None and authors_proc.returncode == 0:
            emails = {
                line.strip().lower()
                for line in _decode_utf8(authors_proc.stdout).splitlines()
                if line.strip()
            }
            author_count = len(emails)

    has_codeowners = any(
        _is_contained_regular_non_symlink(root, cand) for cand in _CODEOWNERS_CANDIDATES
    )
    has_workflows = _has_github_workflows(root)
    has_gitattributes = _is_contained_regular_non_symlink(root, ".gitattributes")
    team_detected = author_count >= 2 or has_codeowners

    # 2. Existing config & harness rule files (read-only, O_NOFOLLOW)
    has_stewardkit_config = _path_exists_no_follow(root / CONFIG_FILENAME)
    has_local_config = _path_exists_no_follow(root / LOCAL_CONFIG_FILENAME)
    existing_rule_files = _inspect_rule_files(root)

    # 3. Existing docs & .gitignore
    has_readme = _has_readme(root)
    existing_docs: dict[str, bool] = {
        "intent": (
            _is_contained_regular_non_symlink(root, "docs/intent.md")
            or _is_contained_dir_non_symlink(root, "docs/decisions")
        ),
        "how_it_works": (
            _is_contained_regular_non_symlink(root, "docs/how-it-works.md")
            or _is_contained_dir_non_symlink(root, "docs/architecture")
        ),
        "tests": (
            _is_contained_regular_non_symlink(root, "docs/tests.md")
            or _is_contained_dir_non_symlink(root, "docs/tests")
        ),
        "findings": (
            _is_contained_regular_non_symlink(root, "docs/findings.md")
            or _is_contained_dir_non_symlink(root, "docs/findings")
        ),
        "nits_dir": _is_contained_dir_non_symlink(root, "docs/nits"),
    }
    gitignore_has_local = _gitignore_has_local_config(root)

    # 4. Installed harnesses & specialist skills
    installed_harnesses = detect_installed_harnesses(home=resolved_home)
    try:
        inventory = discover_skills(
            repo_root=root,
            home_dir=resolved_home,
            include_managed=False,
        )
    except (ConfigError, SkillsError):
        inventory = discover_skills(
            repo_root=None,
            home_dir=resolved_home,
            include_managed=False,
        )
    specialist_skill_count = len(inventory.skills)

    # 5. Universal 27-language test & companion-format discovery
    (
        detected_test_roots,
        detected_languages,
        detected_test_files,
        unsupported_test_files,
        scan_truncated,
        detected_companion_formats,
    ) = _discover_tests_universal(root)

    # 6. Deterministic recommendations
    recommended_profile = "standard"
    recommended_team = team_detected
    recommended_antigravity_file = (
        "GEMINI.md"
        if any(rf.path == "GEMINI.md" for rf in existing_rule_files)
        else "AGENTS.md"
    )
    try:
        recommended_default_branch = _validate_git_ref(
            default_branch, label="default branch", error_cls=ConfigError
        )
    except (ValueError, ConfigError):
        recommended_default_branch = "main"
    safe_cli_test_roots = _sanitize_cli_test_roots(detected_test_roots)
    recommended_test_roots = list(safe_cli_test_roots) if safe_cli_test_roots else ["tests"]

    recommended_flags: list[str] = []
    if recommended_team:
        recommended_flags.extend(["--team", "--update-gitattributes"])
    if recommended_antigravity_file != "AGENTS.md":
        recommended_flags.extend(["--antigravity-file", recommended_antigravity_file])
    if recommended_default_branch != "main":
        recommended_flags.extend(["--default-branch", recommended_default_branch])
    if safe_cli_test_roots and safe_cli_test_roots != ["tests"]:
        recommended_flags.append("--test-roots")
        recommended_flags.extend(safe_cli_test_roots)
    if not gitignore_has_local:
        recommended_flags.append("--update-gitignore")
    if not (existing_docs["intent"] and existing_docs["how_it_works"]):
        recommended_flags.append("--scaffold-docs")

    if recommended_flags:
        quoted = " ".join(shlex.quote(flag) for flag in recommended_flags)
        recommended_command = f"stewardkit init {quoted}"
    else:
        recommended_command = "stewardkit init"

    return RepoDetectionReport(
        repo_root=root,
        is_git_repo=is_git_repo,
        default_branch=default_branch,
        commit_count=commit_count,
        author_count=author_count,
        has_codeowners=has_codeowners,
        has_workflows=has_workflows,
        has_gitattributes=has_gitattributes,
        team_detected=team_detected,
        has_stewardkit_config=has_stewardkit_config,
        has_local_config=has_local_config,
        existing_rule_files=existing_rule_files,
        has_readme=has_readme,
        existing_docs=existing_docs,
        gitignore_has_local_config=gitignore_has_local,
        installed_harnesses=installed_harnesses,
        specialist_skill_count=specialist_skill_count,
        detected_test_roots=detected_test_roots,
        detected_languages=detected_languages,
        detected_test_files=detected_test_files,
        unsupported_test_files=unsupported_test_files,
        scan_truncated=scan_truncated,
        recommended_profile=recommended_profile,
        recommended_team=recommended_team,
        recommended_antigravity_file=recommended_antigravity_file,
        recommended_default_branch=recommended_default_branch,
        recommended_test_roots=recommended_test_roots,
        recommended_flags=recommended_flags,
        recommended_command=recommended_command,
        detected_companion_formats=detected_companion_formats,
    )
