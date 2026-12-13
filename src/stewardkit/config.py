"""Configuration loading, validation, and serialization for `.stewardkit.toml`."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import errno
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import tomllib
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

CONFIG_FILENAME = ".stewardkit.toml"
LOCAL_CONFIG_FILENAME = ".stewardkit.local.toml"
USER_CONFIG_FILENAME = "config.toml"
CURRENT_SCHEMA_VERSION = 1

VALID_PROFILES: tuple[str, ...] = ("light", "standard", "strict")
VALID_ORCHESTRATION_MODES: tuple[str, ...] = ("auto", "subagents", "single-agent")
VALID_DELIVERY_MODES: tuple[str, ...] = ("pull-request", "direct-merge")
VALID_STATE_MODES: tuple[str, ...] = ("chat", "external")
VALID_MODES: tuple[str, ...] = ("project", "global", "excluded")

VALID_HARNESSES: tuple[str, ...] = (
    "antigravity",
    "claude",
    "codex",
    "copilot",
    "junie",
    "opencode",
    "pi",
    "qwen",
    "deepseek",
    "goose",
    "hermes",
    "cursor",
    "windsurf",
    "gemini",
    "cline",
    "roo",
    "amp",
    "kiro",
    "factory",
)
HARNESSES_ALL = "all"
HISTORICAL_DEFAULT_HARNESS_SETS: tuple[frozenset[str], ...] = (
    frozenset({"antigravity", "claude", "codex", "copilot", "junie"}),
    frozenset(
        {
            "antigravity",
            "claude",
            "codex",
            "copilot",
            "junie",
            "opencode",
            "pi",
            "qwen",
            "deepseek",
            "goose",
        }
    ),
    frozenset(
        {
            "antigravity",
            "claude",
            "codex",
            "copilot",
            "junie",
            "opencode",
            "pi",
            "qwen",
            "deepseek",
            "goose",
            "hermes",
        }
    ),
)
VALID_ANTIGRAVITY_FILES: tuple[str, ...] = ("AGENTS.md", "GEMINI.md")
VALID_SKILLS_MODES: tuple[str, ...] = ("global",)
VALID_MERGE_STRATEGIES: tuple[str, ...] = ("no-ff", "squash", "ff-only")
VALID_CLOCK_FORMATS: tuple[str, ...] = ("12h", "24h")

PROFILE_DEFAULTS: dict[str, dict[str, Any]] = {
    "light": {
        "orchestration_mode": "auto",
        "require_specialist_skills": False,
        "git.delivery_mode": "direct-merge",
        "bar.require_tests_doc_parity": False,
        "bar.no_test_figures_in_docs": False,
        "bar.real_cases_only": False,
        "hygiene.max_followups_before_checkin": 0,
        "hygiene.allow_overnight_loops": False,
    },
    "standard": {
        "orchestration_mode": "auto",
        "require_specialist_skills": False,
        "git.delivery_mode": "pull-request",
        "bar.require_tests_doc_parity": False,
        "bar.no_test_figures_in_docs": True,
        "bar.real_cases_only": False,
        "hygiene.max_followups_before_checkin": 2,
        "hygiene.allow_overnight_loops": False,
    },
    "strict": {
        "orchestration_mode": "subagents",
        "require_specialist_skills": True,
        "git.delivery_mode": "pull-request",
        "bar.require_tests_doc_parity": True,
        "bar.no_test_figures_in_docs": True,
        "bar.real_cases_only": False,
        "hygiene.max_followups_before_checkin": 2,
        "hygiene.allow_overnight_loops": False,
    },
}

DEFAULT_BLOCKED_STAGED_GLOBS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "!.env.example",
    LOCAL_CONFIG_FILENAME,
    "*.db",
    "*.sqlite",
    "*.sqlite3",
    "*.pem",
    "*.key",
)
DEFAULT_SPECIALIST_CATALOG = "https://github.com/msitarzewski/agency-agents"

_ROOT_KEYS = frozenset({"stewardkit"})
_STEWARDKIT_KEYS = frozenset(
    {
        "schema_version",
        "profile",
        "orchestration_mode",
        "require_specialist_skills",
        "harnesses",
        "antigravity_file",
        "junie_legacy_guidelines",
        "copilot_apply_to",
        "skills_mode",
        "recommended_specialist_catalog",
        "git",
        "hygiene",
        "bar",
        "docs",
        "tests",
    }
)
_GIT_KEYS = frozenset(
    {"default_branch", "delivery_mode", "merge_strategy", "blocked_staged_globs"}
)
_HYGIENE_KEYS = frozenset(
    {
        "min_free_disk_gb",
        "disk_check_path",
        "max_followups_before_checkin",
        "allow_overnight_loops",
    }
)
_BAR_KEYS = frozenset(
    {
        "real_cases_only",
        "no_test_figures_in_docs",
        "require_tests_doc_parity",
        "security_audit",
        "performance_audit",
        "protected_files",
        "exempt_review_files",
    }
)
_DOCS_KEYS = frozenset(
    {"intent", "how_it_works", "tests", "findings", "nits_dir", "timezone", "clock_format"}
)
_TESTS_KEYS = frozenset({"roots", "check_doc_readers", "ignore_globs", "command"})

LOCAL_ALLOWED_STEWARDKIT_KEYS = frozenset(
    {"orchestration_mode", "recommended_specialist_catalog"}
)
LOCAL_ALLOWED_TABLES = frozenset({"docs", "hygiene"})
LOCAL_ALLOWED_DOCS_KEYS = frozenset({"timezone", "clock_format"})
LOCAL_ALLOWED_HYGIENE_KEYS = frozenset(
    {"min_free_disk_gb", "disk_check_path", "allow_overnight_loops"}
)
_LOCAL_LOCKED_TABLES = frozenset({"bar", "git", "tests"})
_LOCAL_LOCKED_STEWARDKIT_KEYS = (
    _STEWARDKIT_KEYS
    - LOCAL_ALLOWED_STEWARDKIT_KEYS
    - LOCAL_ALLOWED_TABLES
    - _LOCAL_LOCKED_TABLES
)
_LOCAL_LOCKED_DOCS_KEYS = _DOCS_KEYS - LOCAL_ALLOWED_DOCS_KEYS
_LOCAL_LOCKED_HYGIENE_KEYS = _HYGIENE_KEYS - LOCAL_ALLOWED_HYGIENE_KEYS

USER_ALLOWED_STEWARDKIT_KEYS = frozenset(
    {
        "schema_version",
        "profile",
        "orchestration_mode",
        "require_specialist_skills",
        "recommended_specialist_catalog",
        "git",
        "hygiene",
        "bar",
        "docs",
        "projectless",
    }
)
USER_ALLOWED_GIT_KEYS = frozenset({"delivery_mode", "blocked_staged_globs"})
USER_ALLOWED_HYGIENE_KEYS = frozenset(
    {
        "min_free_disk_gb",
        "disk_check_path",
        "max_followups_before_checkin",
        "allow_overnight_loops",
    }
)
USER_ALLOWED_BAR_KEYS = frozenset({"security_audit", "performance_audit"})
USER_ALLOWED_DOCS_KEYS = frozenset({"timezone", "clock_format"})
USER_ALLOWED_PROJECTLESS_KEYS = frozenset({"state_mode", "exclude_paths"})

_USER_REPO_ONLY_STEWARDKIT_KEYS = _STEWARDKIT_KEYS - USER_ALLOWED_STEWARDKIT_KEYS
_USER_REPO_ONLY_GIT_KEYS = _GIT_KEYS - USER_ALLOWED_GIT_KEYS
_USER_REPO_ONLY_BAR_KEYS = _BAR_KEYS - USER_ALLOWED_BAR_KEYS
_USER_REPO_ONLY_DOCS_KEYS = _DOCS_KEYS - USER_ALLOWED_DOCS_KEYS


class ConfigError(ValueError):
    """Raised when `.stewardkit.toml` is missing, malformed, or invalid."""


_MAX_SYMLINK_HOPS = 40
_WIN_ERROR_CANT_RESOLVE_FILENAME = 1921


def _is_symlink_loop_error(exc: BaseException) -> bool:
    if isinstance(exc, RuntimeError):
        return True
    if isinstance(exc, OSError):
        if exc.errno == errno.ELOOP:
            return True
        if getattr(exc, "winerror", None) == _WIN_ERROR_CANT_RESOLVE_FILENAME:
            return True
    return False


def _strip_win_extended_prefix(target: str) -> str:
    if os.name != "nt":
        return target
    if target.startswith("\\\\?\\UNC\\"):
        return "\\\\" + target[8:]
    if target.startswith("\\\\?\\") and len(target) >= 6 and target[5] == ":":
        return target[4:]
    return target


def resolve_path_strict_cycles(path: Path) -> Path:
    """Resolve `path` while reliably raising `OSError(ELOOP)` on any symlink cycle.

    In Python 3.13 (CPython GH-108843) and Windows Python 3.12+ for paths traversing a
    cyclic symlink with a trailing segment (`loop_a/sub`), `Path.resolve(strict=False)`
    silently stops resolving without raising. This helper tries `strict=True` first and,
    when the target does not exist, performs a bounded component-by-component symlink
    traversal before final canonicalization so:
    - direct loops (`a -> a`), mutual loops (`a -> b -> a`), relative loops (`../b`),
      growing loops, and loops with trailing segments (`loop_a/sub`) always raise
      `OSError(errno.ELOOP, ...)`;
    - existing paths, non-existent paths (`repo/missing/file`), and genuine non-cyclic
      dangling symlinks (`dangling -> missing_target`) resolve cleanly;
    - protected ancestors returning `EPERM` (e.g., macOS Seatbelt) do not falsely fail.
    """
    raw = Path(path)
    if ".." not in raw.parts:
        try:
            return raw.resolve(strict=True)
        except RuntimeError as exc:
            raise OSError(errno.ELOOP, f"Symlink loop while resolving {raw}", str(raw)) from exc
        except OSError as exc:
            if _is_symlink_loop_error(exc):
                raise OSError(errno.ELOOP, f"Symlink loop while resolving {raw}", str(raw)) from exc

    seen: dict[str, Path | None] = {}
    hops = 0
    is_junction_fn = getattr(os.path, "isjunction", None) if os.name == "nt" else None

    def _split_anchor(p: Path, default_base: Path) -> tuple[Path, tuple[str, ...]]:
        if p.is_absolute():
            return Path(p.anchor), p.parts[1:]
        if os.name == "nt" and (p.drive or p.root):
            if p.drive:
                drive_cwd = Path(os.path.abspath(p.drive))
                try:
                    drive_cwd = drive_cwd.resolve(strict=True)
                except (OSError, RuntimeError):
                    pass
                return drive_cwd, p.parts[1:]
            return Path(default_base.drive + p.root), p.parts[1:]
        return default_base, p.parts

    def _walk(base: Path, parts: tuple[str, ...]) -> Path:
        nonlocal hops
        current = base
        for part in parts:
            if part in {"", "."}:
                continue
            if part == "..":
                current = current.parent
                continue
            candidate = current / part
            try:
                st = os.lstat(candidate)
            except OSError as exc:
                if _is_symlink_loop_error(exc):
                    raise OSError(
                        errno.ELOOP, f"Symlink loop while resolving {raw}", str(raw)
                    ) from exc
                current = candidate
                continue

            is_link = stat.S_ISLNK(st.st_mode)
            if not is_link and os.name == "nt":
                if getattr(st, "st_reparse_tag", 0) == getattr(
                    stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003
                ):
                    is_link = True
                elif callable(is_junction_fn):
                    try:
                        is_link = bool(is_junction_fn(candidate))
                    except OSError:
                        is_link = False
            if not is_link:
                current = candidate
                continue

            key = os.path.normcase(str(candidate))
            if key in seen:
                cached = seen[key]
                if cached is None:
                    raise OSError(errno.ELOOP, f"Symlink loop while resolving {raw}", str(raw))
                current = cached
                continue

            hops += 1
            if hops > _MAX_SYMLINK_HOPS:
                raise OSError(
                    errno.ELOOP,
                    f"Too many levels of symbolic links while resolving {raw}",
                    str(raw),
                )
            seen[key] = None
            try:
                link_target = os.readlink(candidate)
            except OSError as exc:
                if _is_symlink_loop_error(exc):
                    raise OSError(
                        errno.ELOOP, f"Symlink loop while resolving {raw}", str(raw)
                    ) from exc
                seen[key] = candidate
                current = candidate
                continue

            target_path = Path(_strip_win_extended_prefix(link_target))
            target_base, target_parts = _split_anchor(target_path, current)
            resolved_target = _walk(target_base, target_parts)
            seen[key] = resolved_target
            current = resolved_target
        return current

    if raw.is_absolute():
        start_base, start_parts = Path(raw.anchor), raw.parts[1:]
    else:
        try:
            cwd = Path.cwd().resolve(strict=True)
        except (OSError, RuntimeError):
            cwd = Path.cwd()
        start_base, start_parts = _split_anchor(raw, cwd)

    resolved_no_cycles = _walk(start_base, start_parts)
    try:
        return resolved_no_cycles.resolve(strict=False)
    except RuntimeError as exc:
        raise OSError(errno.ELOOP, f"Symlink loop while resolving {raw}", str(raw)) from exc
    except OSError as exc:
        if _is_symlink_loop_error(exc):
            raise OSError(errno.ELOOP, f"Symlink loop while resolving {raw}", str(raw)) from exc
        raise


def _is_contained_in_home(raw: str, home_resolved: Path) -> bool:
    try:
        resolved_env = resolve_path_strict_cycles(Path(raw).expanduser())
    except (OSError, RuntimeError):
        return False
    return resolved_env.is_relative_to(home_resolved)


def _resolve_home_env(
    *,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> tuple[str, Path, bool, Mapping[str, str]]:
    plat = platform if platform is not None else sys.platform
    real_home = resolve_path_strict_cycles(Path.home().expanduser())
    home_path = (
        resolve_path_strict_cycles(Path(home).expanduser()) if home is not None else real_home
    )
    custom_home = home is not None and home_path != real_home
    environ = env if env is not None else os.environ
    return plat, home_path, custom_home, environ


def _is_truly_absolute_env_path(val: str) -> bool:
    """Return True if `val` is a truly absolute POSIX or Windows path.

    Rejects relative paths, Windows drive-relative paths (`C:relative`), and
    Windows root-relative paths (`\\relative`) so env overrides never depend on CWD.
    """
    if not val or "\x00" in val:
        return False
    return PureWindowsPath(val).is_absolute() or PurePosixPath(val).is_absolute()


def user_config_path(
    *,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> Path:
    """Resolve the cross-OS path to the user-level `stewardkit` config file.

    - On Windows (`platform == "win32"`): `%APPDATA%/stewardkit/config.toml` when `%APPDATA%`
      is set and truly absolute, else `<home>/AppData/Roaming/stewardkit/config.toml`.
    - On POSIX (`platform != "win32"`): `$XDG_CONFIG_HOME/stewardkit/config.toml` when
      `$XDG_CONFIG_HOME` is set and absolute, else `<home>/.config/stewardkit/config.toml`.
    - When a custom `home` override is passed and `env is None`, ambient host env vars outside
      `home` are ignored so sandboxed `--home` calls never escape `home`.
    """
    plat, home_path, custom_home, environ = _resolve_home_env(
        home=home, env=env, platform=platform
    )
    if plat == "win32":
        appdata = environ.get("APPDATA", "").strip()
        use_appdata = _is_truly_absolute_env_path(appdata)
        if use_appdata and env is None and custom_home:
            if not _is_contained_in_home(appdata, home_path):
                use_appdata = False
        if use_appdata:
            return Path(appdata) / "stewardkit" / USER_CONFIG_FILENAME
        return home_path / "AppData" / "Roaming" / "stewardkit" / USER_CONFIG_FILENAME

    xdg = environ.get("XDG_CONFIG_HOME", "").strip()
    use_xdg = bool(xdg) and "\x00" not in xdg and Path(xdg).is_absolute()
    if use_xdg and env is None and custom_home:
        if not _is_contained_in_home(xdg, home_path):
            use_xdg = False
    if use_xdg:
        return Path(xdg) / "stewardkit" / USER_CONFIG_FILENAME
    return home_path / ".config" / "stewardkit" / USER_CONFIG_FILENAME


def external_state_base(
    *,
    home_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> Path:
    """Return the trusted state-base directory above `stewardkit/repos/<slug>` for Global Mode.

    Never creates directories on read.
    """
    plat, home_path, custom_home, environ = _resolve_home_env(
        home=home_dir, env=env, platform=platform
    )
    if plat == "win32":
        local_appdata = environ.get("LOCALAPPDATA", "").strip()
        use_local = _is_truly_absolute_env_path(local_appdata)
        if use_local and env is None and custom_home:
            if not _is_contained_in_home(local_appdata, home_path):
                use_local = False
        if use_local:
            return Path(local_appdata)
        return home_path / "AppData" / "Local"

    xdg_state = environ.get("XDG_STATE_HOME", "").strip()
    use_xdg = bool(xdg_state) and "\x00" not in xdg_state and Path(xdg_state).is_absolute()
    if use_xdg and env is None and custom_home:
        if not _is_contained_in_home(xdg_state, home_path):
            use_xdg = False
    if use_xdg:
        return Path(xdg_state)
    return home_path / ".local" / "state"


def external_state_dir(
    repo_root: Path,
    *,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> Path:
    """Compute the deterministic external state directory for a repo in Global Mode.

    Never creates directories on read.
    """
    state_base = external_state_base(home_dir=home, env=env, platform=platform)

    try:
        resolved_repo = resolve_path_strict_cycles(Path(repo_root).expanduser())
    except (OSError, RuntimeError) as exc:
        raise ConfigError(f"unable to resolve repository root {repo_root}: {exc}") from exc

    digest = hashlib.sha256(resolved_repo.as_posix().encode("utf-8")).hexdigest()[:12]
    sanitized = re.sub(r"[^a-zA-Z0-9._-]+", "-", resolved_repo.name).strip("-") or "repo"
    return state_base / "stewardkit" / "repos" / f"{sanitized}-{digest}"


def _is_anchored_path(raw: str | Path) -> bool:
    """Return True if `raw` is absolute, rooted, drive-relative, or UNC on POSIX or Windows."""
    text = str(raw)
    if not text:
        return False
    if text.startswith(("/", "\\")):
        return True
    p = Path(raw)
    if p.is_absolute() or bool(p.drive) or bool(p.root):
        return True
    wp = PureWindowsPath(text)
    return bool(wp.drive) or bool(wp.root)


def _is_symlink_or_junction(path: Path) -> bool:
    """Return True if `path` is a symlink or Windows NTFS directory junction.

    Returns False on `FileNotFoundError` / `NotADirectoryError`; propagates all
    other `OSError`s (`EACCES`, `ELOOP`, etc.) fail-closed.
    """
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    if os.name == "nt":
        if getattr(st, "st_reparse_tag", 0) == getattr(
            stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003
        ):
            return True
        is_junction_fn = getattr(os.path, "isjunction", None)
        if callable(is_junction_fn):
            try:
                return bool(is_junction_fn(path))
            except OSError:
                return False
    return False


def assert_contained_path(
    path: Path,
    root: Path,
    *,
    allow_symlinks: bool = False,
) -> Path:
    """Verify `path` stays strictly inside `root`, rejecting symlinks/junctions by default.

    Walks every path component from `root` down to `path` so live, dangling, and
    cyclic symlinks or Windows NTFS junctions at any intermediate directory or
    leaf are caught before I/O.
    """
    raw_root = Path(root).expanduser()
    try:
        root_resolved = raw_root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ConfigError(f"unable to resolve repository root {root}: {exc}") from exc

    raw_path = Path(path).expanduser()
    rel_parts: tuple[str, ...] | None = None
    if not _is_anchored_path(path) and not _is_anchored_path(raw_path):
        rel_parts = raw_path.parts
        if not _is_anchored_path(root) and not _is_anchored_path(raw_root):
            root_norm = tuple(p for p in raw_root.parts if p not in {"", "."})
            path_norm = tuple(p for p in raw_path.parts if p not in {"", "."})
            if root_norm and path_norm[: len(root_norm)] == root_norm:
                rel_parts = path_norm[len(root_norm) :]
    else:
        if not raw_path.is_absolute():
            raise ConfigError(f"path {path} escapes repository root {root_resolved}")
        if raw_path.drive and raw_path.drive.casefold() not in {
            root_resolved.drive.casefold(),
            raw_root.drive.casefold(),
        }:
            raise ConfigError(f"path {path} escapes repository root {root_resolved}")
        for base in (root_resolved, raw_root):
            if not base.is_absolute():
                continue
            try:
                rel_parts = raw_path.relative_to(base).parts
                break
            except ValueError:
                continue
        if rel_parts is None:
            for anc in (raw_path, *raw_path.parents):
                try:
                    if _is_symlink_or_junction(anc):
                        continue
                    if anc.resolve(strict=True) == root_resolved:
                        rel_parts = raw_path.relative_to(anc).parts
                        break
                except (OSError, RuntimeError):
                    continue

    if rel_parts is None:
        raise ConfigError(f"path {path} escapes repository root {root_resolved}")

    current = root_resolved
    for part in rel_parts:
        if part in {"", "."}:
            continue
        if part == "..":
            current = current.parent
            if not current.is_relative_to(root_resolved):
                raise ConfigError(f"path {path} escapes repository root {root_resolved}")
            continue
        current = current / part
        if not allow_symlinks:
            try:
                is_link = _is_symlink_or_junction(current)
            except OSError as exc:
                raise ConfigError(f"unable to inspect path component {current}: {exc}") from exc
            if is_link:
                raise ConfigError(
                    f"refusing to traverse or modify symlink or junction inside repository: {current}"
                )

    try:
        resolved = resolve_path_strict_cycles(current)
    except (OSError, RuntimeError) as exc:
        raise ConfigError(f"unable to resolve path {path}: {exc}") from exc

    if not resolved.is_relative_to(root_resolved):
        raise ConfigError(f"path {path} resolves outside repository root {root_resolved}")
    return resolved


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    """Atomically write `data` to `path` via a sibling temporary file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        if os.name == "nt":
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=path.parent,
                prefix=f".{path.name}.",
                suffix=".tmp",
                delete=False,
            ) as fh:
                tmp_path = Path(fh.name)
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
        else:
            existing_mode: int | None = None
            try:
                st = path.lstat()
            except FileNotFoundError:
                existing_mode = None
            else:
                if stat.S_ISREG(st.st_mode):
                    existing_mode = stat.S_IMODE(st.st_mode)

            create_mode = (existing_mode | 0o200) if existing_mode is not None else 0o666
            fd: int | None = None
            for _ in range(32):
                candidate = path.parent / f".{path.name}.{secrets.token_hex(6)}.tmp"
                try:
                    fd = os.open(
                        candidate,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                        create_mode,
                    )
                except FileExistsError:
                    continue
                tmp_path = candidate
                break
            if fd is None or tmp_path is None:
                raise OSError(f"unable to allocate unique temporary file for {path}")

            try:
                with os.fdopen(fd, "wb") as fh:
                    fd = None
                    fh.write(data)
                    fh.flush()
                    os.fsync(fh.fileno())
            finally:
                if fd is not None:
                    os.close(fd)

            if existing_mode is not None:
                os.chmod(tmp_path, existing_mode)

        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _atomic_write_text(path: Path, text: str) -> None:
    """Atomically write UTF-8 text to `path` with LF (`\\n`) line endings."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    _atomic_write_bytes(path, normalized.encode("utf-8"))


def _validate_rel_path(value: Any, field_name: str, *, allow_dot: bool = False) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{field_name} must be a non-empty relative path string")
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise ConfigError(
            f"{field_name} must not contain newline or NUL control characters (got {value!r})"
        )
    raw_stripped = value.strip()
    if _is_anchored_path(raw_stripped):
        raise ConfigError(f"{field_name} must be a relative path inside the repo (got {value!r})")
    cleaned = raw_stripped.replace("\\", "/")
    p = PurePosixPath(cleaned)
    if p.is_absolute() or Path(cleaned).is_absolute() or ".." in p.parts:
        raise ConfigError(f"{field_name} must be a relative path inside the repo (got {value!r})")
    if not p.parts:
        if allow_dot:
            return "."
        raise ConfigError(
            f"{field_name} must point to a path inside the repo, not the repository root "
            f"(got {value!r})"
        )
    return p.as_posix()


def _validate_nonempty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{field_name} must be a non-empty string")
    return value.strip()


def _validate_str_list(
    value: Any,
    field_name: str,
    *,
    allow_empty: bool = True,
    rel_paths: bool = False,
    allow_dot: bool = False,
    dedupe: bool = True,
) -> list[str]:
    if not isinstance(value, list):
        raise ConfigError(f"{field_name} must be a list of strings")
    if not allow_empty and not value:
        raise ConfigError(f"{field_name} must be a non-empty list")
    cleaned: list[str] = []
    seen: set[str] = set()
    for idx, item in enumerate(value):
        if rel_paths:
            entry = _validate_rel_path(item, f"{field_name}[{idx}]", allow_dot=allow_dot)
        else:
            entry = _validate_nonempty_str(item, f"{field_name}[{idx}]")
        if not dedupe:
            cleaned.append(entry)
        elif entry not in seen:
            seen.add(entry)
            cleaned.append(entry)
    return cleaned


_ZONEINFO_SEGMENT_RE = re.compile(r"/zoneinfo(?:\.[^/]+)?/(.+)$")


def _try_iana_zone(candidate: str) -> str | None:
    cleaned = candidate.strip()
    if not cleaned:
        return None
    if cleaned.startswith(":"):
        cleaned = cleaned[1:].strip()
    match = _ZONEINFO_SEGMENT_RE.search(cleaned.replace("\\", "/"))
    if match:
        cleaned = match.group(1).strip()
    if not cleaned:
        return None
    try:
        ZoneInfo(cleaned)
    except (ZoneInfoNotFoundError, ValueError, KeyError):
        return None
    return cleaned


def detect_local_timezone(
    env: Mapping[str, str] | None = None,
    localtime_path: Path = Path("/etc/localtime"),
) -> str:
    """Detect the user's current IANA timezone from `TZ` or `localtime_path`, else `"UTC"`."""
    environ = env if env is not None else os.environ
    tz_env = environ.get("TZ")
    if isinstance(tz_env, str):
        detected = _try_iana_zone(tz_env)
        if detected is not None:
            return detected

    try:
        lt_path = Path(localtime_path)
        if lt_path.exists() or lt_path.is_symlink():
            resolved = resolve_path_strict_cycles(lt_path).as_posix()
            match = _ZONEINFO_SEGMENT_RE.search(resolved)
            if match:
                detected = _try_iana_zone(match.group(1))
                if detected is not None:
                    return detected
    except (OSError, RuntimeError):
        pass

    return "UTC"


def resolve_timezone(
    tz: str,
    env: Mapping[str, str] | None = None,
    localtime_path: Path = Path("/etc/localtime"),
) -> str:
    """Resolve `"local"` to the detected local IANA timezone (or `"UTC"`), else validate `tz`."""
    validated = _validate_timezone(tz)
    if validated == "local":
        return detect_local_timezone(env=env, localtime_path=localtime_path)
    return validated


def _validate_timezone(value: Any) -> str:
    tz = _validate_nonempty_str(value, "docs.timezone")
    if tz == "local":
        return tz
    try:
        ZoneInfo(tz)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ConfigError(
            f"docs.timezone must be 'local' or a valid IANA timezone (got {value!r})"
        ) from exc
    return tz


def normalize_blocked_staged_glob_pattern(
    pattern: str,
) -> tuple[bool, bool, bool, tuple[str, ...]]:
    """Parse a `git.blocked_staged_globs` entry into `(negated, anchored, dir_only, segments)`.

    Normalizes separators to `/`, drops empty and `.` segments, detects leading `!`
    negation, treats any `/` except trailing slashes as anchoring the rule to repo root,
    and treats trailing `/` or `/.` as directory-only rules.
    """
    negated = pattern.startswith("!")
    raw_pat = pattern[1:] if negated else pattern
    if not raw_pat.strip():
        return negated, False, False, ()
    pat_norm = raw_pat.replace("\\", "/")
    stripped_trailing = pat_norm.rstrip("/")
    anchored = "/" in stripped_trailing
    dir_only = pat_norm.endswith("/") or stripped_trailing.endswith("/.")
    segments = tuple(seg for seg in pat_norm.split("/") if seg and seg != ".")
    return negated, anchored, dir_only, segments


@dataclass
class GitConfig:
    """Git branch, delivery, merge, and staging hygiene rules (`[stewardkit.git]`)."""

    default_branch: str = "main"
    delivery_mode: str = "pull-request"
    merge_strategy: str = "no-ff"
    blocked_staged_globs: list[str] = field(
        default_factory=lambda: list(DEFAULT_BLOCKED_STAGED_GLOBS)
    )

    def __post_init__(self) -> None:
        branch = _validate_nonempty_str(self.default_branch, "git.default_branch")
        if any(ch.isspace() for ch in branch):
            raise ConfigError(f"git.default_branch must not contain whitespace (got {branch!r})")
        self.default_branch = branch

        if not isinstance(self.delivery_mode, str) or self.delivery_mode not in VALID_DELIVERY_MODES:
            allowed = ", ".join(VALID_DELIVERY_MODES)
            raise ConfigError(
                f"git.delivery_mode must be one of {allowed} (got {self.delivery_mode!r})"
            )

        if not isinstance(self.merge_strategy, str) or self.merge_strategy not in VALID_MERGE_STRATEGIES:
            allowed = ", ".join(VALID_MERGE_STRATEGIES)
            raise ConfigError(
                f"git.merge_strategy must be one of {allowed} (got {self.merge_strategy!r})"
            )

        self.blocked_staged_globs = _validate_str_list(
            self.blocked_staged_globs,
            "git.blocked_staged_globs",
            allow_empty=True,
            dedupe=False,
        )
        for idx, entry in enumerate(self.blocked_staged_globs):
            negated, _anchored, _dir_only, segments = normalize_blocked_staged_glob_pattern(entry)
            if not segments:
                if negated:
                    raise ConfigError(
                        f"git.blocked_staged_globs[{idx}] negation pattern must not be empty"
                    )
                raise ConfigError(f"git.blocked_staged_globs[{idx}] pattern must not be empty")


@dataclass
class HygieneConfig:
    """Disk space and loop/check-in guardrails (`[stewardkit.hygiene]`)."""

    min_free_disk_gb: float = 5.0
    disk_check_path: str = ""
    max_followups_before_checkin: int = 2
    allow_overnight_loops: bool = False

    def __post_init__(self) -> None:
        if isinstance(self.min_free_disk_gb, bool) or not isinstance(
            self.min_free_disk_gb, (int, float)
        ):
            raise ConfigError("hygiene.min_free_disk_gb must be a number >= 0")
        val = float(self.min_free_disk_gb)
        if not math.isfinite(val) or val < 0:
            raise ConfigError(
                f"hygiene.min_free_disk_gb must be a finite number >= 0 (got {self.min_free_disk_gb!r})"
            )
        self.min_free_disk_gb = val

        if not isinstance(self.disk_check_path, str):
            raise ConfigError("hygiene.disk_check_path must be a string")
        self.disk_check_path = self.disk_check_path.strip()

        if isinstance(self.max_followups_before_checkin, bool) or not isinstance(
            self.max_followups_before_checkin, int
        ):
            raise ConfigError("hygiene.max_followups_before_checkin must be an integer >= 0")
        if self.max_followups_before_checkin < 0:
            raise ConfigError(
                "hygiene.max_followups_before_checkin must be >= 0 "
                f"(got {self.max_followups_before_checkin!r})"
            )

        if not isinstance(self.allow_overnight_loops, bool):
            raise ConfigError("hygiene.allow_overnight_loops must be a boolean")


_NON_EXEMPT_CONFIG_NAMES = frozenset(
    {CONFIG_FILENAME.lower(), LOCAL_CONFIG_FILENAME.lower()}
)


@dataclass
class BarConfig:
    """Review bar and file-protection policies (`[stewardkit.bar]`)."""

    real_cases_only: bool = False
    no_test_figures_in_docs: bool = True
    require_tests_doc_parity: bool = False
    security_audit: bool = True
    performance_audit: bool = True
    protected_files: list[str] = field(default_factory=lambda: ["docs/intent.md"])
    exempt_review_files: list[str] = field(
        default_factory=lambda: ["docs/findings.md", "docs/nits"]
    )

    def __post_init__(self) -> None:
        if not isinstance(self.real_cases_only, bool):
            raise ConfigError("bar.real_cases_only must be a boolean")
        if not isinstance(self.no_test_figures_in_docs, bool):
            raise ConfigError("bar.no_test_figures_in_docs must be a boolean")
        if not isinstance(self.require_tests_doc_parity, bool):
            raise ConfigError("bar.require_tests_doc_parity must be a boolean")
        if not isinstance(self.security_audit, bool):
            raise ConfigError("bar.security_audit must be a boolean")
        if not isinstance(self.performance_audit, bool):
            raise ConfigError("bar.performance_audit must be a boolean")
        self.protected_files = _validate_str_list(
            self.protected_files,
            "bar.protected_files",
            allow_empty=True,
            rel_paths=True,
        )
        self.exempt_review_files = _validate_str_list(
            self.exempt_review_files,
            "bar.exempt_review_files",
            allow_empty=True,
            rel_paths=True,
        )
        for entry in self.exempt_review_files:
            norm = entry.rstrip("/")
            if PurePosixPath(norm).name.lower() in _NON_EXEMPT_CONFIG_NAMES:
                raise ConfigError(
                    f"bar.exempt_review_files cannot exempt '{CONFIG_FILENAME}' or "
                    f"'{LOCAL_CONFIG_FILENAME}' (got {entry!r})"
                )


@dataclass
class DocsConfig:
    """Repo documentation paths and timestamp formatting (`[stewardkit.docs]`)."""

    intent: str = "docs/intent.md"
    how_it_works: str = "docs/how-it-works.md"
    tests: str = "docs/tests.md"
    findings: str = "docs/findings.md"
    nits_dir: str = "docs/nits"
    timezone: str = "local"
    clock_format: str = "12h"

    def __post_init__(self) -> None:
        self.intent = _validate_rel_path(self.intent, "docs.intent")
        self.how_it_works = _validate_rel_path(self.how_it_works, "docs.how_it_works")
        self.tests = _validate_rel_path(self.tests, "docs.tests")
        if not isinstance(self.findings, str):
            raise ConfigError(
                "docs.findings must be a relative path string or empty string to disable"
            )
        if not self.findings.strip():
            self.findings = ""
        else:
            self.findings = _validate_rel_path(self.findings, "docs.findings")
        if not isinstance(self.nits_dir, str):
            raise ConfigError("docs.nits_dir must be a relative path string or empty string to disable")
        if not self.nits_dir.strip():
            self.nits_dir = ""
        else:
            self.nits_dir = _validate_rel_path(self.nits_dir, "docs.nits_dir")
        self.timezone = _validate_timezone(self.timezone)
        if not isinstance(self.clock_format, str) or self.clock_format not in VALID_CLOCK_FORMATS:
            allowed = ", ".join(VALID_CLOCK_FORMATS)
            raise ConfigError(
                f"docs.clock_format must be one of {allowed} (got {self.clock_format!r})"
            )


@dataclass
class TestsConfig:
    """Test discovery roots, parity options, and opt-in test runner command (`[stewardkit.tests]`)."""

    __test__ = False

    roots: list[str] = field(default_factory=lambda: ["tests"])
    check_doc_readers: bool = True
    ignore_globs: list[str] = field(default_factory=list)
    command: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        self.roots = _validate_str_list(
            self.roots,
            "tests.roots",
            allow_empty=False,
            rel_paths=True,
            allow_dot=True,
        )
        if not isinstance(self.check_doc_readers, bool):
            raise ConfigError("tests.check_doc_readers must be a boolean")
        self.ignore_globs = _validate_str_list(
            self.ignore_globs,
            "tests.ignore_globs",
            allow_empty=True,
        )
        if not isinstance(self.command, (list, tuple)):
            raise ConfigError("tests.command must be a list of non-empty strings")
        cleaned_cmd: list[str] = []
        for idx, item in enumerate(self.command):
            if not isinstance(item, str) or not item.strip():
                raise ConfigError(f"tests.command[{idx}] must be a non-empty string")
            if "\x00" in item:
                raise ConfigError(f"tests.command[{idx}] must not contain NUL bytes")
            cleaned_cmd.append(item)
        self.command = tuple(cleaned_cmd)


def _is_valid_exclude_path(entry: str) -> bool:
    """Return True if `entry` is `~`, `~/...`, `~\\...`, or a truly absolute POSIX/Windows path."""
    if not entry or "\x00" in entry:
        return False
    if entry == "~" or entry.startswith(("~/", "~\\")):
        return True
    return _is_truly_absolute_env_path(entry)


def _expand_exclude_entry(entry: str, home_dir: Path | None) -> Path | None:
    """Expand an absolute or `~`-prefixed exclude path using `home_dir` when provided."""
    if not entry or "\x00" in entry:
        return None
    if entry == "~":
        return Path(home_dir).expanduser() if home_dir is not None else Path.home()
    if entry.startswith(("~/", "~\\")):
        base = Path(home_dir).expanduser() if home_dir is not None else Path.home()
        rest = entry[2:]
        parts = [p for p in re.split(r"[/\\]+", rest) if p]
        return base.joinpath(*parts) if parts else base
    if _is_truly_absolute_env_path(entry):
        return Path(entry)
    return None


@dataclass
class ProjectlessConfig:
    """User-level Global Mode settings (`[stewardkit.projectless]`)."""

    state_mode: str = "chat"
    exclude_paths: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not isinstance(self.state_mode, str) or self.state_mode not in VALID_STATE_MODES:
            allowed = ", ".join(VALID_STATE_MODES)
            raise ConfigError(
                f"projectless.state_mode must be one of {allowed} (got {self.state_mode!r})"
            )
        if not isinstance(self.exclude_paths, list):
            raise ConfigError("projectless.exclude_paths must be a list of strings")
        cleaned: list[str] = []
        seen: set[str] = set()
        for idx, item in enumerate(self.exclude_paths):
            if not isinstance(item, str) or not item.strip():
                raise ConfigError(f"projectless.exclude_paths[{idx}] must be a non-empty string")
            if "\x00" in item:
                raise ConfigError(
                    f"projectless.exclude_paths[{idx}] must not contain NUL bytes"
                )
            entry = item.strip()
            if not _is_valid_exclude_path(entry):
                raise ConfigError(
                    f"projectless.exclude_paths[{idx}] must be an absolute path or start with "
                    f"'~' / '~/' (got {entry!r})"
                )
            if entry not in seen:
                seen.add(entry)
                cleaned.append(entry)
        self.exclude_paths = cleaned


def is_path_excluded(
    target: Path,
    exclude_paths: list[str],
    *,
    home_dir: Path | None = None,
) -> bool:
    """Return True if resolved `target` falls under any expanded entry in `exclude_paths`."""
    if not exclude_paths:
        return False
    target_str = str(target)
    if target_str == "~" or target_str.startswith(("~/", "~\\")):
        expanded_target = _expand_exclude_entry(target_str, home_dir)
        if expanded_target is None:
            return False
    else:
        expanded_target = Path(target).expanduser()
    try:
        target_resolved = resolve_path_strict_cycles(expanded_target)
    except (OSError, RuntimeError):
        return False
    for raw in exclude_paths:
        if not isinstance(raw, str):
            continue
        entry = raw.strip()
        expanded_excl = _expand_exclude_entry(entry, home_dir)
        if expanded_excl is None:
            continue
        try:
            excl_resolved = resolve_path_strict_cycles(expanded_excl)
        except (OSError, RuntimeError):
            continue
        if target_resolved.is_relative_to(excl_resolved):
            return True
    return False


def detect_git_context(repo_root: Path) -> tuple[bool, str]:
    """Detect whether `repo_root` is inside a git work tree and infer its default branch."""
    root = Path(repo_root).expanduser()
    if not root.is_dir():
        return False, "main"

    def _run_git(*args: str) -> subprocess.CompletedProcess[str] | None:
        try:
            return subprocess.run(
                ["git", "-C", str(root), *args],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
        except OSError:
            return None

    inside = _run_git("rev-parse", "--is-inside-work-tree")
    if inside is None or inside.returncode != 0 or inside.stdout.strip().lower() != "true":
        return False, "main"

    origin_head = _run_git("symbolic-ref", "--short", "refs/remotes/origin/HEAD")
    if origin_head is not None and origin_head.returncode == 0:
        ref_name = origin_head.stdout.strip()
        if ref_name.startswith("origin/"):
            ref_name = ref_name[len("origin/") :]
        if ref_name:
            return True, ref_name

    for candidate in ("main", "master"):
        ref_check = _run_git("show-ref", "--verify", "--quiet", f"refs/heads/{candidate}")
        if ref_check is not None and ref_check.returncode == 0:
            return True, candidate

    return True, "main"


def is_legacy_default_harnesses(raw_harnesses: Any) -> bool:
    """Return True if a raw TOML `harnesses` value matches a historical or current full default list."""
    if raw_harnesses is None or isinstance(raw_harnesses, str):
        return False
    if not isinstance(raw_harnesses, list) or not raw_harnesses:
        return False
    if not all(isinstance(item, str) for item in raw_harnesses):
        return False
    normalized = frozenset(item.strip().lower() for item in raw_harnesses)
    if normalized == frozenset({HARNESSES_ALL}):
        return False
    return normalized in HISTORICAL_DEFAULT_HARNESS_SETS or normalized == frozenset(VALID_HARNESSES)


def _validate_profile(value: Any) -> str:
    if not isinstance(value, str) or value not in VALID_PROFILES:
        allowed = ", ".join(VALID_PROFILES)
        raise ConfigError(f"profile must be one of {allowed} (got {value!r})")
    return value


def _validate_schema_version(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ConfigError(f"schema_version must be an integer >= 1 (got {value!r})")
    return value


@dataclass
class WorkflowConfig:
    """Validated workflow configuration across project, global, and excluded modes."""

    schema_version: int = CURRENT_SCHEMA_VERSION
    profile: str = "standard"
    orchestration_mode: str = "auto"
    require_specialist_skills: bool = False
    harnesses: list[str] = field(default_factory=lambda: list(VALID_HARNESSES))
    antigravity_file: str = "AGENTS.md"
    junie_legacy_guidelines: bool = False
    copilot_apply_to: str = "**"
    skills_mode: str = "global"
    recommended_specialist_catalog: str = DEFAULT_SPECIALIST_CATALOG
    git: GitConfig = field(default_factory=GitConfig)
    hygiene: HygieneConfig = field(default_factory=HygieneConfig)
    bar: BarConfig = field(default_factory=BarConfig)
    docs: DocsConfig = field(default_factory=DocsConfig)
    tests: TestsConfig = field(default_factory=TestsConfig)
    local_overrides: list[str] = field(default_factory=list)
    config_warnings: list[str] = field(default_factory=list)
    mode: str = "project"
    projectless: ProjectlessConfig = field(default_factory=ProjectlessConfig)
    user_config_path: str = ""
    user_overrides: list[str] = field(default_factory=list)

    @classmethod
    def for_profile(cls, profile: str = "standard") -> WorkflowConfig:
        """Build a default `WorkflowConfig` populated with `PROFILE_DEFAULTS[profile]`."""
        return default_config_for_profile(profile)

    def __post_init__(self) -> None:
        self.schema_version = _validate_schema_version(self.schema_version)
        self.profile = _validate_profile(self.profile)

        if (
            not isinstance(self.orchestration_mode, str)
            or self.orchestration_mode not in VALID_ORCHESTRATION_MODES
        ):
            allowed = ", ".join(VALID_ORCHESTRATION_MODES)
            raise ConfigError(
                f"orchestration_mode must be one of {allowed} (got {self.orchestration_mode!r})"
            )

        if not isinstance(self.require_specialist_skills, bool):
            raise ConfigError("require_specialist_skills must be a boolean")

        if isinstance(self.harnesses, str):
            if self.harnesses.strip().lower() == HARNESSES_ALL:
                self.harnesses = list(VALID_HARNESSES)
            else:
                raise ConfigError("harnesses must be 'all' or a non-empty list of harness names")
        elif isinstance(self.harnesses, list) and self.harnesses:
            cleaned_names: list[tuple[str, str]] = []
            for h in self.harnesses:
                if not isinstance(h, str):
                    raise ConfigError(f"harness entries must be strings (got {h!r})")
                cleaned_names.append((h, h.strip().lower()))
            if any(name == HARNESSES_ALL for _raw, name in cleaned_names):
                if all(name == HARNESSES_ALL for _raw, name in cleaned_names):
                    self.harnesses = list(VALID_HARNESSES)
                else:
                    raise ConfigError(
                        "harnesses cannot mix 'all' with explicit harness names; "
                        "use 'all' or a list of specific harnesses"
                    )
            else:
                normalized: list[str] = []
                seen: set[str] = set()
                for raw_h, name in cleaned_names:
                    if name not in VALID_HARNESSES:
                        allowed = ", ".join(VALID_HARNESSES)
                        raise ConfigError(
                            f"unknown harness {raw_h!r}; allowed values: {allowed}"
                        )
                    if name not in seen:
                        seen.add(name)
                        normalized.append(name)
                if frozenset(normalized) == frozenset(VALID_HARNESSES):
                    self.harnesses = list(VALID_HARNESSES)
                else:
                    self.harnesses = normalized
        else:
            raise ConfigError("harnesses must be 'all' or a non-empty list of harness names")

        if (
            not isinstance(self.antigravity_file, str)
            or self.antigravity_file not in VALID_ANTIGRAVITY_FILES
        ):
            allowed = ", ".join(VALID_ANTIGRAVITY_FILES)
            raise ConfigError(
                f"antigravity_file must be one of {allowed} (got {self.antigravity_file!r})"
            )

        if not isinstance(self.junie_legacy_guidelines, bool):
            raise ConfigError("junie_legacy_guidelines must be a boolean")

        self.copilot_apply_to = _validate_nonempty_str(
            self.copilot_apply_to, "copilot_apply_to"
        )

        if not isinstance(self.skills_mode, str) or self.skills_mode not in VALID_SKILLS_MODES:
            raise ConfigError(
                "skills_mode must be 'global' (user specialist skills are never copied "
                f"into repos; got {self.skills_mode!r})"
            )

        if not isinstance(self.recommended_specialist_catalog, str):
            raise ConfigError("recommended_specialist_catalog must be a string")
        self.recommended_specialist_catalog = self.recommended_specialist_catalog.strip()

        if not isinstance(self.git, GitConfig):
            raise ConfigError("git must be a GitConfig instance")
        if not isinstance(self.hygiene, HygieneConfig):
            raise ConfigError("hygiene must be a HygieneConfig instance")
        if not isinstance(self.bar, BarConfig):
            raise ConfigError("bar must be a BarConfig instance")
        if not isinstance(self.docs, DocsConfig):
            raise ConfigError("docs must be a DocsConfig instance")
        if not isinstance(self.tests, TestsConfig):
            raise ConfigError("tests must be a TestsConfig instance")

        self.local_overrides = _validate_str_list(
            self.local_overrides, "local_overrides", allow_empty=True
        )
        self.config_warnings = _validate_str_list(
            self.config_warnings, "config_warnings", allow_empty=True
        )
        if not isinstance(self.mode, str) or self.mode not in VALID_MODES:
            allowed = ", ".join(VALID_MODES)
            raise ConfigError(f"mode must be one of {allowed} (got {self.mode!r})")
        if not isinstance(self.projectless, ProjectlessConfig):
            raise ConfigError("projectless must be a ProjectlessConfig instance")
        if not isinstance(self.user_config_path, str):
            raise ConfigError("user_config_path must be a string")
        self.user_overrides = _validate_str_list(
            self.user_overrides, "user_overrides", allow_empty=True
        )


def default_config_for_profile(profile: str = "standard") -> WorkflowConfig:
    """Return a validated `WorkflowConfig` initialized with `PROFILE_DEFAULTS[profile]`."""
    validated = _validate_profile(profile)
    defaults = PROFILE_DEFAULTS[validated]
    return WorkflowConfig(
        profile=validated,
        orchestration_mode=defaults["orchestration_mode"],
        require_specialist_skills=defaults["require_specialist_skills"],
        git=GitConfig(delivery_mode=defaults["git.delivery_mode"]),
        hygiene=HygieneConfig(
            max_followups_before_checkin=defaults["hygiene.max_followups_before_checkin"],
            allow_overnight_loops=defaults["hygiene.allow_overnight_loops"],
        ),
        bar=BarConfig(
            real_cases_only=defaults["bar.real_cases_only"],
            no_test_figures_in_docs=defaults["bar.no_test_figures_in_docs"],
            require_tests_doc_parity=defaults["bar.require_tests_doc_parity"],
        ),
    )


def find_repo_root(start: Path) -> Path:
    """Walk upward from `start` to locate the nearest `.stewardkit.toml`, stopping at `.git`.

    If `start` is an existing file, starts from its parent directory. If `start` does not
    exist (or is a dangling non-config symlink), returns `start.resolve()` immediately
    without walking upward so typo paths fail closed instead of targeting a parent repo.
    Never escapes past a git repository boundary (`.git` directory or file). If no
    `.stewardkit.toml` is found up to and including the git root (or filesystem root
    when outside git), returns the resolved starting directory unchanged.
    """
    raw = Path(start).expanduser()
    if raw.is_symlink():
        if raw.name in {CONFIG_FILENAME, LOCAL_CONFIG_FILENAME}:
            return resolve_path_strict_cycles(raw.parent)
        if not raw.exists():
            return resolve_path_strict_cycles(raw)
        if raw.is_dir():
            start_dir = resolve_path_strict_cycles(raw)
        else:
            start_dir = resolve_path_strict_cycles(raw.parent)
    elif not raw.exists():
        return resolve_path_strict_cycles(raw)
    elif raw.is_file():
        start_dir = resolve_path_strict_cycles(raw.parent)
    else:
        start_dir = resolve_path_strict_cycles(raw)

    cur = start_dir
    while True:
        cfg_candidate = cur / CONFIG_FILENAME
        try:
            has_cfg = cfg_candidate.exists() or cfg_candidate.is_symlink()
        except OSError:
            has_cfg = False
        if has_cfg:
            return cur

        git_marker = cur / ".git"
        try:
            at_git_root = git_marker.exists() or git_marker.is_symlink()
        except OSError:
            at_git_root = False
        if at_git_root:
            return start_dir

        parent = cur.parent
        if parent == cur:
            return start_dir
        cur = parent


def config_path_for(path_or_repo: Path) -> Path:
    """Resolve a repo directory or explicit file path to the `.stewardkit.toml` file."""
    path = Path(path_or_repo).expanduser()
    if path.name in {CONFIG_FILENAME, LOCAL_CONFIG_FILENAME}:
        return path
    if path.suffix.lower() == ".toml" and (path.is_symlink() or not path.is_dir()):
        return path
    return path / CONFIG_FILENAME


def local_config_path_for(path_or_repo: Path) -> Path:
    """Resolve a repo directory or explicit config path to its sibling `.stewardkit.local.toml`."""
    path = Path(path_or_repo).expanduser()
    if path.name == LOCAL_CONFIG_FILENAME:
        return path
    return config_path_for(path).parent / LOCAL_CONFIG_FILENAME


def _expect_table(
    parent: dict[str, Any],
    key: str,
    allowed: frozenset[str],
    cfg_file: Path,
    *,
    allow_unknown: bool = False,
    warnings: list[str] | None = None,
    schema_version: int = CURRENT_SCHEMA_VERSION,
) -> dict[str, Any]:
    raw = parent.get(key, {})
    if not isinstance(raw, dict):
        raise ConfigError(f"[stewardkit.{key}] in {cfg_file} must be a table")
    unknown = sorted(set(raw) - allowed)
    if unknown:
        if allow_unknown:
            if warnings is not None:
                warnings.append(
                    f"{cfg_file}: ignoring unknown [stewardkit.{key}] key(s) for "
                    f"schema_version {schema_version}: {', '.join(unknown)}"
                )
        else:
            raise ConfigError(
                f"unknown [stewardkit.{key}] key(s) in {cfg_file}: {', '.join(unknown)}"
            )
    return raw


def _local_config_present(local_file: Path) -> bool:
    try:
        return local_file.exists() or local_file.is_symlink()
    except OSError:
        return True


def _load_local_override_tables(
    local_file: Path,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], list[str]]:
    """Parse and strictly allowlist-validate `.stewardkit.local.toml` if present."""
    raw_local = Path(local_file).expanduser()
    raw_parent = raw_local.parent
    if not raw_parent.exists() and not raw_parent.is_symlink():
        return {}, {}, {}, []
    try:
        parent_resolved = raw_parent.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ConfigError(f"unable to resolve local config directory {raw_parent}: {exc}") from exc

    candidate = parent_resolved / raw_local.name
    if not _local_config_present(candidate):
        return {}, {}, {}, []

    validated = assert_contained_path(candidate, parent_resolved, allow_symlinks=False)

    if not validated.is_file():
        raise ConfigError(f"local config path must be a regular file: {local_file}")

    try:
        raw_text = validated.read_text(encoding="utf-8")
        data = tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {local_file}: {exc}") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"unable to read {local_file}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"{local_file} must decode to a TOML table")

    unknown_root = sorted(set(data) - _ROOT_KEYS)
    if unknown_root:
        raise ConfigError(
            f"unknown top-level key(s) in {local_file}: {', '.join(unknown_root)} "
            "(all settings live under [stewardkit])"
        )
    if "stewardkit" not in data:
        return {}, {}, {}, []

    wk = data["stewardkit"]
    if not isinstance(wk, dict):
        raise ConfigError(f"[stewardkit] in {local_file} must be a table")

    locked_tables = sorted(k for k in wk if k in _LOCAL_LOCKED_TABLES)
    if locked_tables:
        labels = ", ".join(f"[stewardkit.{t}]" for t in locked_tables)
        raise ConfigError(
            f"{labels} in {local_file} is locked to shared {CONFIG_FILENAME} "
            "and cannot be overridden locally"
        )

    locked_wk = sorted(k for k in wk if k in _LOCAL_LOCKED_STEWARDKIT_KEYS)
    if locked_wk:
        raise ConfigError(
            f"[stewardkit] key(s) {', '.join(locked_wk)} in {local_file} are locked to shared "
            f"{CONFIG_FILENAME} and cannot be overridden locally"
        )

    unknown_wk = sorted(set(wk) - _STEWARDKIT_KEYS)
    if unknown_wk:
        raise ConfigError(
            f"unknown [stewardkit] key(s) in {local_file}: {', '.join(unknown_wk)}"
        )

    docs_overrides: dict[str, Any] = {}
    if "docs" in wk:
        raw_docs = wk["docs"]
        if not isinstance(raw_docs, dict):
            raise ConfigError(f"[stewardkit.docs] in {local_file} must be a table")
        locked_docs = sorted(k for k in raw_docs if k in _LOCAL_LOCKED_DOCS_KEYS)
        if locked_docs:
            labels = ", ".join(f"docs.{k}" for k in locked_docs)
            raise ConfigError(
                f"key(s) {labels} in {local_file} are locked to shared {CONFIG_FILENAME} "
                "and cannot be overridden locally"
            )
        unknown_docs = sorted(set(raw_docs) - _DOCS_KEYS)
        if unknown_docs:
            raise ConfigError(
                f"unknown [stewardkit.docs] key(s) in {local_file}: {', '.join(unknown_docs)}"
            )
        docs_overrides = dict(raw_docs)

    hygiene_overrides: dict[str, Any] = {}
    if "hygiene" in wk:
        raw_hygiene = wk["hygiene"]
        if not isinstance(raw_hygiene, dict):
            raise ConfigError(f"[stewardkit.hygiene] in {local_file} must be a table")
        locked_hygiene = sorted(k for k in raw_hygiene if k in _LOCAL_LOCKED_HYGIENE_KEYS)
        if locked_hygiene:
            labels = ", ".join(f"hygiene.{k}" for k in locked_hygiene)
            raise ConfigError(
                f"key(s) {labels} in {local_file} are locked to shared {CONFIG_FILENAME} "
                "and cannot be overridden locally"
            )
        unknown_hygiene = sorted(set(raw_hygiene) - _HYGIENE_KEYS)
        if unknown_hygiene:
            raise ConfigError(
                f"unknown [stewardkit.hygiene] key(s) in {local_file}: "
                f"{', '.join(unknown_hygiene)}"
            )
        hygiene_overrides = dict(raw_hygiene)

    wk_overrides = {
        k: v for k, v in wk.items() if k in LOCAL_ALLOWED_STEWARDKIT_KEYS
    }

    applied: list[str] = []
    for key in ("orchestration_mode", "recommended_specialist_catalog"):
        if key in wk_overrides:
            applied.append(key)
    for key in ("timezone", "clock_format"):
        if key in docs_overrides:
            applied.append(f"docs.{key}")
    for key in ("min_free_disk_gb", "disk_check_path", "allow_overnight_loops"):
        if key in hygiene_overrides:
            applied.append(f"hygiene.{key}")

    return wk_overrides, docs_overrides, hygiene_overrides, applied


def _apply_local_overrides(base_cfg: WorkflowConfig, local_file: Path) -> WorkflowConfig:
    """Apply optional `.stewardkit.local.toml` overrides onto an already-validated config."""
    wk_ov, docs_ov, hygiene_ov, applied = _load_local_override_tables(local_file)
    if not applied:
        return base_cfg

    hygiene_cfg = HygieneConfig(
        min_free_disk_gb=hygiene_ov.get("min_free_disk_gb", base_cfg.hygiene.min_free_disk_gb),
        disk_check_path=hygiene_ov.get("disk_check_path", base_cfg.hygiene.disk_check_path),
        max_followups_before_checkin=base_cfg.hygiene.max_followups_before_checkin,
        allow_overnight_loops=hygiene_ov.get(
            "allow_overnight_loops", base_cfg.hygiene.allow_overnight_loops
        ),
    )
    docs_cfg = DocsConfig(
        intent=base_cfg.docs.intent,
        how_it_works=base_cfg.docs.how_it_works,
        tests=base_cfg.docs.tests,
        findings=base_cfg.docs.findings,
        nits_dir=base_cfg.docs.nits_dir,
        timezone=docs_ov.get("timezone", base_cfg.docs.timezone),
        clock_format=docs_ov.get("clock_format", base_cfg.docs.clock_format),
    )
    applied_set = set(applied)
    remaining_user_overrides = [k for k in base_cfg.user_overrides if k not in applied_set]
    return WorkflowConfig(
        schema_version=base_cfg.schema_version,
        profile=base_cfg.profile,
        orchestration_mode=wk_ov.get("orchestration_mode", base_cfg.orchestration_mode),
        require_specialist_skills=base_cfg.require_specialist_skills,
        harnesses=list(base_cfg.harnesses),
        antigravity_file=base_cfg.antigravity_file,
        junie_legacy_guidelines=base_cfg.junie_legacy_guidelines,
        copilot_apply_to=base_cfg.copilot_apply_to,
        skills_mode=base_cfg.skills_mode,
        recommended_specialist_catalog=wk_ov.get(
            "recommended_specialist_catalog", base_cfg.recommended_specialist_catalog
        ),
        git=base_cfg.git,
        hygiene=hygiene_cfg,
        bar=base_cfg.bar,
        docs=docs_cfg,
        tests=base_cfg.tests,
        local_overrides=applied,
        config_warnings=list(base_cfg.config_warnings),
        mode=base_cfg.mode,
        projectless=base_cfg.projectless,
        user_config_path=base_cfg.user_config_path,
        user_overrides=remaining_user_overrides,
    )


def apply_local_overrides(base_cfg: WorkflowConfig, path_or_repo: Path) -> WorkflowConfig:
    """Apply sibling `.stewardkit.local.toml` overrides onto a validated `WorkflowConfig`."""
    return _apply_local_overrides(base_cfg, local_config_path_for(path_or_repo))


def validate_local_config(path_or_repo: Path) -> list[str]:
    """Validate `.stewardkit.local.toml` (if present) and return active override dotted keys."""
    return list(apply_local_overrides(WorkflowConfig(), path_or_repo).local_overrides)


@dataclass(frozen=True)
class UserConfigData:
    """Validated user-level defaults loaded from `~/.config/stewardkit/config.toml`."""

    path: Path
    schema_version: int
    wk: dict[str, Any]
    git: dict[str, Any]
    hygiene: dict[str, Any]
    bar: dict[str, Any]
    docs: dict[str, Any]
    projectless_raw: dict[str, Any]
    projectless: ProjectlessConfig
    warnings: list[str]

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key in (
            "schema_version",
            "profile",
            "orchestration_mode",
            "require_specialist_skills",
            "recommended_specialist_catalog",
        ):
            if key in self.wk:
                out[key] = self.wk[key]
        if self.git:
            out["git"] = {
                k: list(v) if isinstance(v, list) else v for k, v in self.git.items()
            }
        if self.hygiene:
            out["hygiene"] = dict(self.hygiene)
        if self.bar:
            out["bar"] = dict(self.bar)
        if self.docs:
            out["docs"] = dict(self.docs)
        if self.projectless_raw:
            out["projectless"] = {
                k: list(v) if isinstance(v, list) else v
                for k, v in self.projectless_raw.items()
            }
        return out


def _check_user_table_keys(
    raw: dict[str, Any],
    table_label: str,
    allowed: frozenset[str],
    repo_only: frozenset[str],
    cfg_file: Path,
    *,
    is_newer_schema: bool,
    warnings: list[str],
    schema_version: int,
) -> None:
    disallowed = sorted(set(raw) - allowed)
    if not disallowed:
        return
    if is_newer_schema:
        warnings.append(
            f"{cfg_file}: ignoring unknown {table_label} key(s) for "
            f"schema_version {schema_version}: {', '.join(disallowed)}"
        )
        return
    repo_only_hits = sorted(k for k in disallowed if k in repo_only)
    if repo_only_hits:
        raise ConfigError(
            f"repo-only {table_label} key(s) {', '.join(repo_only_hits)} in {cfg_file} "
            f"are not allowed in user config (set them in per-repo {CONFIG_FILENAME})"
        )
    raise ConfigError(
        f"unknown {table_label} key(s) in {cfg_file}: {', '.join(disallowed)}"
    )


def _inspect_user_config_path(uc_file: Path) -> bool:
    """Return True if `uc_file` exists (including as a symlink), False if genuinely absent.

    Raises `ConfigError` when `uc_file` or an ancestor directory is a broken/cyclic symlink,
    a non-directory file blocking traversal, or inaccessible due to permissions/OS errors.
    """
    try:
        os.lstat(uc_file)
        return True
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise ConfigError(f"unable to inspect user config path {uc_file}: {exc}") from exc

    cur = uc_file.parent
    while True:
        try:
            st_link = os.lstat(cur)
        except FileNotFoundError:
            parent = cur.parent
            if parent == cur:
                return False
            cur = parent
            continue
        except OSError as exc:
            # Sandboxed macOS environments (Seatbelt) can return EPERM when lstat walks
            # above an absent `stewardkit/` dir onto a protected ancestor like `~/.config`.
            if cur != uc_file.parent and exc.errno == errno.EPERM:
                return False
            raise ConfigError(
                f"unable to inspect user config parent directory {cur}: {exc}"
            ) from exc

        try:
            st_target = os.stat(cur)
        except OSError as exc:
            kind = "broken symlink" if stat.S_ISLNK(st_link.st_mode) else "inaccessible path"
            raise ConfigError(
                f"user config parent directory {cur} is a {kind}: {exc}"
            ) from exc

        if not stat.S_ISDIR(st_target.st_mode):
            raise ConfigError(f"user config parent directory {cur} is not a directory")
        return False


def load_user_config_data(
    *,
    home_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> UserConfigData | None:
    """Load and validate user-level config if present; returns `None` if absent.

    Symlinks are allowed (for dotfiles users), while broken/cyclic symlinks,
    non-directory/broken parent directories, directories, invalid TOML, and
    unknown/repo-only keys raise `ConfigError`.
    """
    uc_file = user_config_path(home=home_dir, env=env, platform=platform)
    if not _inspect_user_config_path(uc_file):
        return None

    try:
        resolved = uc_file.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ConfigError(f"unable to resolve user config {uc_file}: {exc}") from exc

    if not resolved.is_file():
        raise ConfigError(f"user config path must be a regular file: {uc_file}")

    try:
        raw_text = resolved.read_text(encoding="utf-8")
        data = tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {uc_file}: {exc}") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"unable to read {uc_file}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"{uc_file} must decode to a TOML table")

    wk_candidate = data.get("stewardkit")
    if isinstance(wk_candidate, dict):
        schema_version = _validate_schema_version(
            wk_candidate.get("schema_version", CURRENT_SCHEMA_VERSION)
        )
    else:
        schema_version = CURRENT_SCHEMA_VERSION
    is_newer_schema = schema_version > CURRENT_SCHEMA_VERSION
    warnings: list[str] = []
    if is_newer_schema:
        warnings.append(
            f"{uc_file}: schema_version = {schema_version} is newer than supported "
            f"version {CURRENT_SCHEMA_VERSION}; unknown keys/tables will be ignored "
            "(upgrade stewardkit to use newer features)"
        )

    unknown_root = sorted(set(data) - _ROOT_KEYS)
    if unknown_root:
        if is_newer_schema:
            warnings.append(
                f"{uc_file}: ignoring unknown top-level key(s) for schema_version "
                f"{schema_version}: {', '.join(unknown_root)}"
            )
        else:
            raise ConfigError(
                f"unknown top-level key(s) in {uc_file}: {', '.join(unknown_root)} "
                "(all settings live under [stewardkit])"
            )

    if "stewardkit" not in data:
        return UserConfigData(
            path=uc_file,
            schema_version=schema_version,
            wk={},
            git={},
            hygiene={},
            bar={},
            docs={},
            projectless_raw={},
            projectless=ProjectlessConfig(),
            warnings=warnings,
        )

    wk = data["stewardkit"]
    if not isinstance(wk, dict):
        raise ConfigError(f"[stewardkit] in {uc_file} must be a table")
    _check_user_table_keys(
        wk,
        "[stewardkit]",
        USER_ALLOWED_STEWARDKIT_KEYS,
        _USER_REPO_ONLY_STEWARDKIT_KEYS,
        uc_file,
        is_newer_schema=is_newer_schema,
        warnings=warnings,
        schema_version=schema_version,
    )

    git_raw = wk.get("git", {})
    if not isinstance(git_raw, dict):
        raise ConfigError(f"[stewardkit.git] in {uc_file} must be a table")
    _check_user_table_keys(
        git_raw,
        "[stewardkit.git]",
        USER_ALLOWED_GIT_KEYS,
        _USER_REPO_ONLY_GIT_KEYS,
        uc_file,
        is_newer_schema=is_newer_schema,
        warnings=warnings,
        schema_version=schema_version,
    )

    hygiene_raw = _expect_table(
        wk,
        "hygiene",
        USER_ALLOWED_HYGIENE_KEYS,
        uc_file,
        allow_unknown=is_newer_schema,
        warnings=warnings,
        schema_version=schema_version,
    )

    bar_raw = wk.get("bar", {})
    if not isinstance(bar_raw, dict):
        raise ConfigError(f"[stewardkit.bar] in {uc_file} must be a table")
    _check_user_table_keys(
        bar_raw,
        "[stewardkit.bar]",
        USER_ALLOWED_BAR_KEYS,
        _USER_REPO_ONLY_BAR_KEYS,
        uc_file,
        is_newer_schema=is_newer_schema,
        warnings=warnings,
        schema_version=schema_version,
    )

    docs_raw = wk.get("docs", {})
    if not isinstance(docs_raw, dict):
        raise ConfigError(f"[stewardkit.docs] in {uc_file} must be a table")
    _check_user_table_keys(
        docs_raw,
        "[stewardkit.docs]",
        USER_ALLOWED_DOCS_KEYS,
        _USER_REPO_ONLY_DOCS_KEYS,
        uc_file,
        is_newer_schema=is_newer_schema,
        warnings=warnings,
        schema_version=schema_version,
    )

    proj_raw = _expect_table(
        wk,
        "projectless",
        USER_ALLOWED_PROJECTLESS_KEYS,
        uc_file,
        allow_unknown=is_newer_schema,
        warnings=warnings,
        schema_version=schema_version,
    )

    # Validate all present values eagerly so invalid user config always fails closed
    wk_valid: dict[str, Any] = {}
    if "schema_version" in wk:
        wk_valid["schema_version"] = schema_version
    if "profile" in wk:
        wk_valid["profile"] = _validate_profile(wk["profile"])
    if "orchestration_mode" in wk:
        om = wk["orchestration_mode"]
        if not isinstance(om, str) or om not in VALID_ORCHESTRATION_MODES:
            allowed = ", ".join(VALID_ORCHESTRATION_MODES)
            raise ConfigError(f"orchestration_mode must be one of {allowed} (got {om!r})")
        wk_valid["orchestration_mode"] = om
    if "require_specialist_skills" in wk:
        req_spec = wk["require_specialist_skills"]
        if not isinstance(req_spec, bool):
            raise ConfigError("require_specialist_skills must be a boolean")
        wk_valid["require_specialist_skills"] = req_spec
    if "recommended_specialist_catalog" in wk:
        cat = wk["recommended_specialist_catalog"]
        if not isinstance(cat, str):
            raise ConfigError("recommended_specialist_catalog must be a string")
        wk_valid["recommended_specialist_catalog"] = cat.strip()

    git_checked = GitConfig(
        delivery_mode=git_raw.get("delivery_mode", GitConfig.delivery_mode),
        blocked_staged_globs=git_raw.get(
            "blocked_staged_globs", list(DEFAULT_BLOCKED_STAGED_GLOBS)
        ),
    )
    git_valid: dict[str, Any] = {}
    if "delivery_mode" in git_raw:
        git_valid["delivery_mode"] = git_checked.delivery_mode
    if "blocked_staged_globs" in git_raw:
        git_valid["blocked_staged_globs"] = list(git_checked.blocked_staged_globs)

    hygiene_checked = HygieneConfig(
        min_free_disk_gb=hygiene_raw.get("min_free_disk_gb", HygieneConfig.min_free_disk_gb),
        disk_check_path=hygiene_raw.get("disk_check_path", HygieneConfig.disk_check_path),
        max_followups_before_checkin=hygiene_raw.get(
            "max_followups_before_checkin", HygieneConfig.max_followups_before_checkin
        ),
        allow_overnight_loops=hygiene_raw.get(
            "allow_overnight_loops", HygieneConfig.allow_overnight_loops
        ),
    )
    hygiene_valid: dict[str, Any] = {}
    for key in (
        "min_free_disk_gb",
        "disk_check_path",
        "max_followups_before_checkin",
        "allow_overnight_loops",
    ):
        if key in hygiene_raw:
            hygiene_valid[key] = getattr(hygiene_checked, key)

    bar_checked = BarConfig(
        security_audit=bar_raw.get("security_audit", BarConfig.security_audit),
        performance_audit=bar_raw.get("performance_audit", BarConfig.performance_audit),
    )
    bar_valid: dict[str, Any] = {}
    if "security_audit" in bar_raw:
        bar_valid["security_audit"] = bar_checked.security_audit
    if "performance_audit" in bar_raw:
        bar_valid["performance_audit"] = bar_checked.performance_audit

    docs_checked = DocsConfig(
        timezone=docs_raw.get("timezone", DocsConfig.timezone),
        clock_format=docs_raw.get("clock_format", DocsConfig.clock_format),
    )
    docs_valid: dict[str, Any] = {}
    if "timezone" in docs_raw:
        docs_valid["timezone"] = docs_checked.timezone
    if "clock_format" in docs_raw:
        docs_valid["clock_format"] = docs_checked.clock_format

    proj_checked = ProjectlessConfig(
        state_mode=proj_raw.get("state_mode", ProjectlessConfig.state_mode),
        exclude_paths=proj_raw.get("exclude_paths", []),
    )
    proj_valid: dict[str, Any] = {}
    if "state_mode" in proj_raw:
        proj_valid["state_mode"] = proj_checked.state_mode
    if "exclude_paths" in proj_raw:
        proj_valid["exclude_paths"] = list(proj_checked.exclude_paths)

    return UserConfigData(
        path=uc_file,
        schema_version=schema_version,
        wk=wk_valid,
        git=git_valid,
        hygiene=hygiene_valid,
        bar=bar_valid,
        docs=docs_valid,
        projectless_raw=proj_valid,
        projectless=proj_checked,
        warnings=warnings,
    )


def dump_user_config(
    *,
    profile: str = "standard",
    orchestration_mode: str | None = None,
    require_specialist_skills: bool | None = None,
    recommended_specialist_catalog: str | None = None,
    delivery_mode: str | None = None,
    blocked_staged_globs: list[str] | None = None,
    min_free_disk_gb: float = 5.0,
    disk_check_path: str = "",
    max_followups_before_checkin: int | None = None,
    allow_overnight_loops: bool | None = None,
    security_audit: bool | None = None,
    performance_audit: bool | None = None,
    timezone: str = "local",
    clock_format: str = "12h",
    state_mode: str = "chat",
    exclude_paths: list[str] | None = None,
    schema_version: int = CURRENT_SCHEMA_VERSION,
) -> str:
    """Validate and serialize user-level defaults to canonical TOML."""
    validated_sv = _validate_schema_version(schema_version)
    validated_profile = _validate_profile(profile)
    if orchestration_mode is not None:
        if (
            not isinstance(orchestration_mode, str)
            or orchestration_mode not in VALID_ORCHESTRATION_MODES
        ):
            allowed = ", ".join(VALID_ORCHESTRATION_MODES)
            raise ConfigError(
                f"orchestration_mode must be one of {allowed} (got {orchestration_mode!r})"
            )
    if require_specialist_skills is not None and not isinstance(require_specialist_skills, bool):
        raise ConfigError("require_specialist_skills must be a boolean")
    if recommended_specialist_catalog is not None:
        if not isinstance(recommended_specialist_catalog, str):
            raise ConfigError("recommended_specialist_catalog must be a string")
        recommended_specialist_catalog = recommended_specialist_catalog.strip()

    git_checked = GitConfig(
        delivery_mode=delivery_mode if delivery_mode is not None else GitConfig.delivery_mode,
        blocked_staged_globs=(
            blocked_staged_globs
            if blocked_staged_globs is not None
            else list(DEFAULT_BLOCKED_STAGED_GLOBS)
        ),
    )
    hygiene_checked = HygieneConfig(
        min_free_disk_gb=min_free_disk_gb,
        disk_check_path=disk_check_path,
        max_followups_before_checkin=(
            max_followups_before_checkin
            if max_followups_before_checkin is not None
            else HygieneConfig.max_followups_before_checkin
        ),
        allow_overnight_loops=(
            allow_overnight_loops
            if allow_overnight_loops is not None
            else HygieneConfig.allow_overnight_loops
        ),
    )
    bar_checked = BarConfig(
        security_audit=(
            security_audit if security_audit is not None else BarConfig.security_audit
        ),
        performance_audit=(
            performance_audit if performance_audit is not None else BarConfig.performance_audit
        ),
    )
    docs_checked = DocsConfig(timezone=timezone, clock_format=clock_format)
    proj_checked = ProjectlessConfig(
        state_mode=state_mode,
        exclude_paths=list(exclude_paths) if exclude_paths is not None else [],
    )

    lines: list[str] = [
        "# User-level defaults for stewardkit.",
        "# Applies automatically in repos without .stewardkit.toml (Global Mode),",
        "# and provides personal/machine fallbacks in repos with .stewardkit.toml.",
        "",
        "[stewardkit]",
        f"schema_version = {validated_sv}",
        f"profile = {_toml_str(validated_profile)}",
    ]
    if orchestration_mode is not None:
        lines.append(f"orchestration_mode = {_toml_str(orchestration_mode)}")
    if require_specialist_skills is not None:
        lines.append(f"require_specialist_skills = {_toml_bool(require_specialist_skills)}")
    if recommended_specialist_catalog is not None:
        lines.append(
            f"recommended_specialist_catalog = {_toml_str(recommended_specialist_catalog)}"
        )

    if delivery_mode is not None or blocked_staged_globs is not None:
        lines.extend(["", "[stewardkit.git]"])
        if delivery_mode is not None:
            lines.append(f"delivery_mode = {_toml_str(git_checked.delivery_mode)}")
        if blocked_staged_globs is not None:
            lines.append(
                f"blocked_staged_globs = {_toml_str_list(git_checked.blocked_staged_globs)}"
            )

    lines.extend(
        [
            "",
            "[stewardkit.hygiene]",
            f"min_free_disk_gb = {_toml_float(hygiene_checked.min_free_disk_gb)}",
        ]
    )
    if hygiene_checked.disk_check_path:
        lines.append(f"disk_check_path = {_toml_str(hygiene_checked.disk_check_path)}")
    if max_followups_before_checkin is not None:
        lines.append(
            f"max_followups_before_checkin = {hygiene_checked.max_followups_before_checkin}"
        )
    if allow_overnight_loops is not None:
        lines.append(
            f"allow_overnight_loops = {_toml_bool(hygiene_checked.allow_overnight_loops)}"
        )

    if security_audit is not None or performance_audit is not None:
        lines.extend(["", "[stewardkit.bar]"])
        if security_audit is not None:
            lines.append(f"security_audit = {_toml_bool(bar_checked.security_audit)}")
        if performance_audit is not None:
            lines.append(f"performance_audit = {_toml_bool(bar_checked.performance_audit)}")

    lines.extend(
        [
            "",
            "[stewardkit.docs]",
            f"timezone = {_toml_str(docs_checked.timezone)}",
            f"clock_format = {_toml_str(docs_checked.clock_format)}",
            "",
            "[stewardkit.projectless]",
            f"state_mode = {_toml_str(proj_checked.state_mode)}",
            f"exclude_paths = {_toml_str_list(proj_checked.exclude_paths)}",
            "",
        ]
    )
    return "\n".join(lines)


def write_user_config(
    path: Path,
    *,
    profile: str = "standard",
    orchestration_mode: str | None = None,
    require_specialist_skills: bool | None = None,
    recommended_specialist_catalog: str | None = None,
    delivery_mode: str | None = None,
    blocked_staged_globs: list[str] | None = None,
    min_free_disk_gb: float = 5.0,
    disk_check_path: str = "",
    max_followups_before_checkin: int | None = None,
    allow_overnight_loops: bool | None = None,
    security_audit: bool | None = None,
    performance_audit: bool | None = None,
    timezone: str = "local",
    clock_format: str = "12h",
    state_mode: str = "chat",
    exclude_paths: list[str] | None = None,
    schema_version: int = CURRENT_SCHEMA_VERSION,
    force: bool = False,
) -> Path:
    """Atomically write user-level `config.toml`, refusing symlinks and existing files unless `force=True`."""
    content = dump_user_config(
        profile=profile,
        orchestration_mode=orchestration_mode,
        require_specialist_skills=require_specialist_skills,
        recommended_specialist_catalog=recommended_specialist_catalog,
        delivery_mode=delivery_mode,
        blocked_staged_globs=blocked_staged_globs,
        min_free_disk_gb=min_free_disk_gb,
        disk_check_path=disk_check_path,
        max_followups_before_checkin=max_followups_before_checkin,
        allow_overnight_loops=allow_overnight_loops,
        security_audit=security_audit,
        performance_audit=performance_audit,
        timezone=timezone,
        clock_format=clock_format,
        state_mode=state_mode,
        exclude_paths=exclude_paths,
        schema_version=schema_version,
    )
    target = Path(path).expanduser()
    try:
        is_link = target.is_symlink()
    except OSError as exc:
        raise ConfigError(f"unable to inspect user config path {target}: {exc}") from exc
    if is_link:
        raise ConfigError(f"refusing to overwrite symlinked user config: {target}")
    try:
        exists = target.exists()
    except OSError as exc:
        raise ConfigError(f"unable to inspect user config path {target}: {exc}") from exc
    if exists:
        if target.is_dir():
            raise ConfigError(
                f"user config path must be a regular file, not a directory: {target}"
            )
        if not force:
            raise ConfigError(
                f"user config already exists: {target} (pass --force to overwrite)"
            )
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write_text(target, content)
    except OSError as exc:
        raise ConfigError(f"unable to write user config {target}: {exc}") from exc
    return target


def _is_explicit_toml_path(path: Path) -> bool:
    if path.name in {CONFIG_FILENAME, LOCAL_CONFIG_FILENAME}:
        return True
    if path.suffix.lower() == ".toml":
        try:
            if path.is_symlink():
                return True
            if not path.is_dir():
                return True
        except OSError:
            return True
    return False


def _resolve_global_config(
    repo_dir: Path,
    *,
    include_local: bool,
    include_user: bool,
    home_dir: Path | None,
    env: Mapping[str, str] | None,
    platform: str | None,
) -> tuple[WorkflowConfig, dict[str, str]]:
    user_data = (
        load_user_config_data(home_dir=home_dir, env=env, platform=platform)
        if include_user
        else None
    )
    u_wk = user_data.wk if user_data is not None else {}
    u_git = user_data.git if user_data is not None else {}
    u_hyg = user_data.hygiene if user_data is not None else {}
    u_bar = user_data.bar if user_data is not None else {}
    u_docs = user_data.docs if user_data is not None else {}
    u_proj_raw = user_data.projectless_raw if user_data is not None else {}
    u_proj = user_data.projectless if user_data is not None else ProjectlessConfig()
    warnings = list(user_data.warnings) if user_data is not None else []
    uc_path_str = str(user_data.path) if user_data is not None else ""

    mode = (
        "excluded"
        if is_path_excluded(repo_dir, u_proj.exclude_paths, home_dir=home_dir)
        else "global"
    )
    _is_git, inferred_branch = detect_git_context(repo_dir)

    profile = u_wk.get("profile", "standard")
    pdef = PROFILE_DEFAULTS[profile]

    git_cfg = GitConfig(
        default_branch=inferred_branch,
        delivery_mode=u_git.get("delivery_mode", pdef["git.delivery_mode"]),
        merge_strategy=GitConfig.merge_strategy,
        blocked_staged_globs=u_git.get(
            "blocked_staged_globs", list(DEFAULT_BLOCKED_STAGED_GLOBS)
        ),
    )
    hygiene_cfg = HygieneConfig(
        min_free_disk_gb=u_hyg.get("min_free_disk_gb", HygieneConfig.min_free_disk_gb),
        disk_check_path=u_hyg.get("disk_check_path", HygieneConfig.disk_check_path),
        max_followups_before_checkin=u_hyg.get(
            "max_followups_before_checkin",
            pdef["hygiene.max_followups_before_checkin"],
        ),
        allow_overnight_loops=u_hyg.get(
            "allow_overnight_loops", pdef["hygiene.allow_overnight_loops"]
        ),
    )
    docs_cfg = DocsConfig(
        timezone=u_docs.get("timezone", DocsConfig.timezone),
        clock_format=u_docs.get("clock_format", DocsConfig.clock_format),
    )
    bar_cfg = BarConfig(
        real_cases_only=pdef["bar.real_cases_only"],
        no_test_figures_in_docs=pdef["bar.no_test_figures_in_docs"],
        require_tests_doc_parity=pdef["bar.require_tests_doc_parity"],
        security_audit=u_bar.get("security_audit", BarConfig.security_audit),
        performance_audit=u_bar.get("performance_audit", BarConfig.performance_audit),
        protected_files=[],
        exempt_review_files=[],
    )
    tests_cfg = TestsConfig()

    user_overrides: list[str] = []
    for key in (
        "profile",
        "orchestration_mode",
        "require_specialist_skills",
        "recommended_specialist_catalog",
    ):
        if key in u_wk:
            user_overrides.append(key)
    for key in ("delivery_mode", "blocked_staged_globs"):
        if key in u_git:
            user_overrides.append(f"git.{key}")
    for key in (
        "min_free_disk_gb",
        "disk_check_path",
        "max_followups_before_checkin",
        "allow_overnight_loops",
    ):
        if key in u_hyg:
            user_overrides.append(f"hygiene.{key}")
    for key in ("security_audit", "performance_audit"):
        if key in u_bar:
            user_overrides.append(f"bar.{key}")
    for key in ("timezone", "clock_format"):
        if key in u_docs:
            user_overrides.append(f"docs.{key}")
    for key in ("state_mode", "exclude_paths"):
        if key in u_proj_raw:
            user_overrides.append(f"projectless.{key}")

    base_cfg = WorkflowConfig(
        schema_version=user_data.schema_version if user_data is not None else CURRENT_SCHEMA_VERSION,
        profile=profile,
        orchestration_mode=u_wk.get("orchestration_mode", pdef["orchestration_mode"]),
        require_specialist_skills=u_wk.get(
            "require_specialist_skills", pdef["require_specialist_skills"]
        ),
        harnesses=list(VALID_HARNESSES),
        antigravity_file="AGENTS.md",
        junie_legacy_guidelines=False,
        copilot_apply_to="**",
        skills_mode="global",
        recommended_specialist_catalog=u_wk.get(
            "recommended_specialist_catalog", DEFAULT_SPECIALIST_CATALOG
        ),
        git=git_cfg,
        hygiene=hygiene_cfg,
        bar=bar_cfg,
        docs=docs_cfg,
        tests=tests_cfg,
        local_overrides=[],
        config_warnings=warnings,
        mode=mode,
        projectless=u_proj,
        user_config_path=uc_path_str,
        user_overrides=user_overrides,
    )

    sources: dict[str, str] = {
        "schema_version": "user" if "schema_version" in u_wk else "default",
        "profile": "user" if "profile" in u_wk else "default",
        "orchestration_mode": "user" if "orchestration_mode" in u_wk else "profile",
        "require_specialist_skills": (
            "user" if "require_specialist_skills" in u_wk else "profile"
        ),
        "harnesses": "default",
        "antigravity_file": "default",
        "junie_legacy_guidelines": "default",
        "copilot_apply_to": "default",
        "skills_mode": "default",
        "recommended_specialist_catalog": (
            "user" if "recommended_specialist_catalog" in u_wk else "default"
        ),
        "git.default_branch": "default",
        "git.delivery_mode": "user" if "delivery_mode" in u_git else "profile",
        "git.merge_strategy": "default",
        "git.blocked_staged_globs": "user" if "blocked_staged_globs" in u_git else "default",
        "hygiene.min_free_disk_gb": "user" if "min_free_disk_gb" in u_hyg else "default",
        "hygiene.disk_check_path": "user" if "disk_check_path" in u_hyg else "default",
        "hygiene.max_followups_before_checkin": (
            "user" if "max_followups_before_checkin" in u_hyg else "profile"
        ),
        "hygiene.allow_overnight_loops": (
            "user" if "allow_overnight_loops" in u_hyg else "profile"
        ),
        "bar.real_cases_only": "profile",
        "bar.no_test_figures_in_docs": "profile",
        "bar.require_tests_doc_parity": "profile",
        "bar.security_audit": "user" if "security_audit" in u_bar else "default",
        "bar.performance_audit": "user" if "performance_audit" in u_bar else "default",
        "bar.protected_files": "default",
        "bar.exempt_review_files": "default",
        "docs.intent": "default",
        "docs.how_it_works": "default",
        "docs.tests": "default",
        "docs.findings": "default",
        "docs.nits_dir": "default",
        "docs.timezone": "user" if "timezone" in u_docs else "default",
        "docs.clock_format": "user" if "clock_format" in u_docs else "default",
        "tests.roots": "default",
        "tests.check_doc_readers": "default",
        "tests.ignore_globs": "default",
        "tests.command": "default",
        "projectless.state_mode": "user" if "state_mode" in u_proj_raw else "default",
        "projectless.exclude_paths": "user" if "exclude_paths" in u_proj_raw else "default",
    }

    if not include_local:
        return base_cfg, sources

    merged = _apply_local_overrides(base_cfg, repo_dir / LOCAL_CONFIG_FILENAME)
    for key in merged.local_overrides:
        sources[key] = "local"
    return merged, sources


def resolve_config_with_sources(
    path_or_repo: Path,
    *,
    include_local: bool = True,
    include_user: bool = True,
    home_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> tuple[WorkflowConfig, dict[str, str]]:
    """Resolve effective config across Project, Global, and Excluded modes with provenance.

    4-layer precedence in Project Mode (`.stewardkit.toml` present):
    1. `PROFILE_DEFAULTS[shared_profile]` (`"profile"` / `"default"`)
    2. User-level config (`"user"`, 7 personal/machine allowlisted keys only where unset in shared)
    3. Explicit shared `.stewardkit.toml` keys (`"shared"`)
    4. Optional `.stewardkit.local.toml` (`"local"`, 7-key allowlist)

    Automatic Global / Excluded Mode (existing directory with no `.stewardkit.toml`):
    1. `PROFILE_DEFAULTS[user_profile]` (`"profile"` / `"default"`, default `"standard"`)
    2. Full user-level config defaults (`"user"`)
    4. Optional `.stewardkit.local.toml` (`"local"`, 7-key allowlist)
    """
    raw_in = Path(path_or_repo).expanduser()
    explicit_toml = _is_explicit_toml_path(raw_in)

    if explicit_toml:
        raw_cfg = config_path_for(raw_in).expanduser()
        raw_parent = raw_cfg.parent
        if raw_parent.exists() or raw_parent.is_symlink():
            try:
                parent_resolved = raw_parent.resolve(strict=True)
            except (OSError, RuntimeError) as exc:
                raise ConfigError(
                    f"unable to resolve repository root {raw_parent}: {exc}"
                ) from exc
            cfg_file = assert_contained_path(
                parent_resolved / raw_cfg.name,
                parent_resolved,
                allow_symlinks=False,
            )
        else:
            cfg_file = raw_cfg
        if not cfg_file.is_file():
            raise ConfigError(f"config file not found: {cfg_file}")
    else:
        try:
            repo_dir = raw_in.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ConfigError(
                f"unable to resolve repository directory {path_or_repo}: {exc}"
            ) from exc
        if not repo_dir.is_dir():
            raise ConfigError(f"repository path is not a directory: {path_or_repo}")

        cfg_candidate = repo_dir / CONFIG_FILENAME
        try:
            has_shared = cfg_candidate.exists() or cfg_candidate.is_symlink()
        except OSError:
            has_shared = True

        if not has_shared:
            return _resolve_global_config(
                repo_dir,
                include_local=include_local,
                include_user=include_user,
                home_dir=home_dir,
                env=env,
                platform=platform,
            )

        cfg_file = assert_contained_path(cfg_candidate, repo_dir, allow_symlinks=False)
        if not cfg_file.is_file():
            raise ConfigError(f"config file not found: {cfg_file}")

    try:
        raw_text = cfg_file.read_text(encoding="utf-8")
        data = tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {cfg_file}: {exc}") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"unable to read {cfg_file}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"{cfg_file} must decode to a TOML table")

    wk_candidate = data.get("stewardkit")
    if isinstance(wk_candidate, dict):
        schema_version = _validate_schema_version(
            wk_candidate.get("schema_version", CURRENT_SCHEMA_VERSION)
        )
    else:
        schema_version = CURRENT_SCHEMA_VERSION
    is_newer_schema = schema_version > CURRENT_SCHEMA_VERSION
    config_warnings: list[str] = []
    if is_newer_schema:
        config_warnings.append(
            f"{cfg_file}: schema_version = {schema_version} is newer than supported "
            f"version {CURRENT_SCHEMA_VERSION}; unknown keys/tables will be ignored "
            "(upgrade stewardkit to use newer features)"
        )

    unknown_root = sorted(set(data) - _ROOT_KEYS)
    if unknown_root:
        if is_newer_schema:
            config_warnings.append(
                f"{cfg_file}: ignoring unknown top-level key(s) for schema_version "
                f"{schema_version}: {', '.join(unknown_root)}"
            )
        else:
            raise ConfigError(
                f"unknown top-level key(s) in {cfg_file}: {', '.join(unknown_root)} "
                "(all settings live under [stewardkit])"
            )
    if "stewardkit" not in data:
        raise ConfigError(f"missing required [stewardkit] table in {cfg_file}")

    wk = data["stewardkit"]
    if not isinstance(wk, dict):
        raise ConfigError(f"[stewardkit] in {cfg_file} must be a table")
    unknown_wk = sorted(set(wk) - _STEWARDKIT_KEYS)
    if unknown_wk:
        if is_newer_schema:
            config_warnings.append(
                f"{cfg_file}: ignoring unknown [stewardkit] key(s) for schema_version "
                f"{schema_version}: {', '.join(unknown_wk)}"
            )
        else:
            raise ConfigError(
                f"unknown [stewardkit] key(s) in {cfg_file}: {', '.join(unknown_wk)}"
            )

    profile = _validate_profile(wk.get("profile", "standard"))
    pdef = PROFILE_DEFAULTS[profile]

    git_raw = _expect_table(
        wk,
        "git",
        _GIT_KEYS,
        cfg_file,
        allow_unknown=is_newer_schema,
        warnings=config_warnings,
        schema_version=schema_version,
    )
    hygiene_raw = _expect_table(
        wk,
        "hygiene",
        _HYGIENE_KEYS,
        cfg_file,
        allow_unknown=is_newer_schema,
        warnings=config_warnings,
        schema_version=schema_version,
    )
    bar_raw = _expect_table(
        wk,
        "bar",
        _BAR_KEYS,
        cfg_file,
        allow_unknown=is_newer_schema,
        warnings=config_warnings,
        schema_version=schema_version,
    )
    docs_raw = _expect_table(
        wk,
        "docs",
        _DOCS_KEYS,
        cfg_file,
        allow_unknown=is_newer_schema,
        warnings=config_warnings,
        schema_version=schema_version,
    )
    tests_raw = _expect_table(
        wk,
        "tests",
        _TESTS_KEYS,
        cfg_file,
        allow_unknown=is_newer_schema,
        warnings=config_warnings,
        schema_version=schema_version,
    )

    # Layer 2 (Project Mode): optional user-level fallbacks for the 7 personal/machine keys only
    user_data = (
        load_user_config_data(home_dir=home_dir, env=env, platform=platform)
        if include_user
        else None
    )
    u_wk = user_data.wk if user_data is not None else {}
    u_hyg = user_data.hygiene if user_data is not None else {}
    u_docs = user_data.docs if user_data is not None else {}
    u_proj_raw = user_data.projectless_raw if user_data is not None else {}
    user_proj = user_data.projectless if user_data is not None else ProjectlessConfig()
    uc_path_str = str(user_data.path) if user_data is not None else ""
    if user_data is not None and user_data.warnings:
        config_warnings.extend(user_data.warnings)

    user_overrides: list[str] = []

    if "orchestration_mode" in wk:
        eff_orch = wk["orchestration_mode"]
        src_orch = "shared"
    elif "orchestration_mode" in u_wk:
        eff_orch = u_wk["orchestration_mode"]
        src_orch = "user"
        user_overrides.append("orchestration_mode")
    else:
        eff_orch = pdef["orchestration_mode"]
        src_orch = "profile"

    if "recommended_specialist_catalog" in wk:
        eff_cat = wk["recommended_specialist_catalog"]
        src_cat = "shared"
    elif "recommended_specialist_catalog" in u_wk:
        eff_cat = u_wk["recommended_specialist_catalog"]
        src_cat = "user"
        user_overrides.append("recommended_specialist_catalog")
    else:
        eff_cat = DEFAULT_SPECIALIST_CATALOG
        src_cat = "default"

    if "timezone" in docs_raw:
        eff_tz = docs_raw["timezone"]
        src_tz = "shared"
    elif "timezone" in u_docs:
        eff_tz = u_docs["timezone"]
        src_tz = "user"
        user_overrides.append("docs.timezone")
    else:
        eff_tz = DocsConfig.timezone
        src_tz = "default"

    if "clock_format" in docs_raw:
        eff_clock = docs_raw["clock_format"]
        src_clock = "shared"
    elif "clock_format" in u_docs:
        eff_clock = u_docs["clock_format"]
        src_clock = "user"
        user_overrides.append("docs.clock_format")
    else:
        eff_clock = DocsConfig.clock_format
        src_clock = "default"

    if "min_free_disk_gb" in hygiene_raw:
        eff_disk_gb = hygiene_raw["min_free_disk_gb"]
        src_disk_gb = "shared"
    elif "min_free_disk_gb" in u_hyg:
        eff_disk_gb = u_hyg["min_free_disk_gb"]
        src_disk_gb = "user"
        user_overrides.append("hygiene.min_free_disk_gb")
    else:
        eff_disk_gb = HygieneConfig.min_free_disk_gb
        src_disk_gb = "default"

    if "disk_check_path" in hygiene_raw:
        eff_disk_path = hygiene_raw["disk_check_path"]
        src_disk_path = "shared"
    elif "disk_check_path" in u_hyg:
        eff_disk_path = u_hyg["disk_check_path"]
        src_disk_path = "user"
        user_overrides.append("hygiene.disk_check_path")
    else:
        eff_disk_path = HygieneConfig.disk_check_path
        src_disk_path = "default"

    if "allow_overnight_loops" in hygiene_raw:
        eff_overnight = hygiene_raw["allow_overnight_loops"]
        src_overnight = "shared"
    elif "allow_overnight_loops" in u_hyg:
        eff_overnight = u_hyg["allow_overnight_loops"]
        src_overnight = "user"
        user_overrides.append("hygiene.allow_overnight_loops")
    else:
        eff_overnight = pdef["hygiene.allow_overnight_loops"]
        src_overnight = "profile"

    git_cfg = GitConfig(
        default_branch=git_raw.get("default_branch", GitConfig.default_branch),
        delivery_mode=git_raw.get("delivery_mode", pdef["git.delivery_mode"]),
        merge_strategy=git_raw.get("merge_strategy", GitConfig.merge_strategy),
        blocked_staged_globs=git_raw.get(
            "blocked_staged_globs", list(DEFAULT_BLOCKED_STAGED_GLOBS)
        ),
    )
    hygiene_cfg = HygieneConfig(
        min_free_disk_gb=eff_disk_gb,
        disk_check_path=eff_disk_path,
        max_followups_before_checkin=hygiene_raw.get(
            "max_followups_before_checkin",
            pdef["hygiene.max_followups_before_checkin"],
        ),
        allow_overnight_loops=eff_overnight,
    )
    docs_cfg = DocsConfig(
        intent=docs_raw.get("intent", DocsConfig.intent),
        how_it_works=docs_raw.get("how_it_works", DocsConfig.how_it_works),
        tests=docs_raw.get("tests", DocsConfig.tests),
        findings=docs_raw.get("findings", DocsConfig.findings),
        nits_dir=docs_raw.get("nits_dir", DocsConfig.nits_dir),
        timezone=eff_tz,
        clock_format=eff_clock,
    )
    default_exempt: list[str] = []
    if docs_cfg.findings:
        default_exempt.append(docs_cfg.findings)
    if docs_cfg.nits_dir:
        default_exempt.append(docs_cfg.nits_dir)
    bar_cfg = BarConfig(
        real_cases_only=bar_raw.get("real_cases_only", pdef["bar.real_cases_only"]),
        no_test_figures_in_docs=bar_raw.get(
            "no_test_figures_in_docs", pdef["bar.no_test_figures_in_docs"]
        ),
        require_tests_doc_parity=bar_raw.get(
            "require_tests_doc_parity", pdef["bar.require_tests_doc_parity"]
        ),
        security_audit=bar_raw.get("security_audit", BarConfig.security_audit),
        performance_audit=bar_raw.get("performance_audit", BarConfig.performance_audit),
        protected_files=bar_raw.get("protected_files", [docs_cfg.intent]),
        exempt_review_files=bar_raw.get("exempt_review_files", default_exempt),
    )
    tests_cfg = TestsConfig(
        roots=tests_raw.get("roots", ["tests"]),
        check_doc_readers=tests_raw.get("check_doc_readers", TestsConfig.check_doc_readers),
        ignore_globs=tests_raw.get("ignore_globs", []),
        command=tests_raw.get("command", ()),
    )

    shared_cfg = WorkflowConfig(
        schema_version=schema_version,
        profile=profile,
        orchestration_mode=eff_orch,
        require_specialist_skills=wk.get(
            "require_specialist_skills", pdef["require_specialist_skills"]
        ),
        harnesses=wk.get("harnesses", list(VALID_HARNESSES)),
        antigravity_file=wk.get("antigravity_file", "AGENTS.md"),
        junie_legacy_guidelines=wk.get("junie_legacy_guidelines", False),
        copilot_apply_to=wk.get("copilot_apply_to", "**"),
        skills_mode=wk.get("skills_mode", "global"),
        recommended_specialist_catalog=eff_cat,
        git=git_cfg,
        hygiene=hygiene_cfg,
        bar=bar_cfg,
        docs=docs_cfg,
        tests=tests_cfg,
        local_overrides=[],
        config_warnings=config_warnings,
        mode="project",
        projectless=user_proj,
        user_config_path=uc_path_str,
        user_overrides=user_overrides,
    )

    sources: dict[str, str] = {
        "schema_version": "shared" if "schema_version" in wk else "default",
        "profile": "shared" if "profile" in wk else "default",
        "orchestration_mode": src_orch,
        "require_specialist_skills": (
            "shared" if "require_specialist_skills" in wk else "profile"
        ),
        "harnesses": "shared" if "harnesses" in wk else "default",
        "antigravity_file": "shared" if "antigravity_file" in wk else "default",
        "junie_legacy_guidelines": "shared" if "junie_legacy_guidelines" in wk else "default",
        "copilot_apply_to": "shared" if "copilot_apply_to" in wk else "default",
        "skills_mode": "shared" if "skills_mode" in wk else "default",
        "recommended_specialist_catalog": src_cat,
        "git.default_branch": "shared" if "default_branch" in git_raw else "default",
        "git.delivery_mode": "shared" if "delivery_mode" in git_raw else "profile",
        "git.merge_strategy": "shared" if "merge_strategy" in git_raw else "default",
        "git.blocked_staged_globs": (
            "shared" if "blocked_staged_globs" in git_raw else "default"
        ),
        "hygiene.min_free_disk_gb": src_disk_gb,
        "hygiene.disk_check_path": src_disk_path,
        "hygiene.max_followups_before_checkin": (
            "shared" if "max_followups_before_checkin" in hygiene_raw else "profile"
        ),
        "hygiene.allow_overnight_loops": src_overnight,
        "bar.real_cases_only": "shared" if "real_cases_only" in bar_raw else "profile",
        "bar.no_test_figures_in_docs": (
            "shared" if "no_test_figures_in_docs" in bar_raw else "profile"
        ),
        "bar.require_tests_doc_parity": (
            "shared" if "require_tests_doc_parity" in bar_raw else "profile"
        ),
        "bar.security_audit": "shared" if "security_audit" in bar_raw else "default",
        "bar.performance_audit": "shared" if "performance_audit" in bar_raw else "default",
        "bar.protected_files": "shared" if "protected_files" in bar_raw else "default",
        "bar.exempt_review_files": "shared" if "exempt_review_files" in bar_raw else "default",
        "docs.intent": "shared" if "intent" in docs_raw else "default",
        "docs.how_it_works": "shared" if "how_it_works" in docs_raw else "default",
        "docs.tests": "shared" if "tests" in docs_raw else "default",
        "docs.findings": "shared" if "findings" in docs_raw else "default",
        "docs.nits_dir": "shared" if "nits_dir" in docs_raw else "default",
        "docs.timezone": src_tz,
        "docs.clock_format": src_clock,
        "tests.roots": "shared" if "roots" in tests_raw else "default",
        "tests.check_doc_readers": "shared" if "check_doc_readers" in tests_raw else "default",
        "tests.ignore_globs": "shared" if "ignore_globs" in tests_raw else "default",
        "tests.command": "shared" if "command" in tests_raw else "default",
        "projectless.state_mode": "user" if "state_mode" in u_proj_raw else "default",
        "projectless.exclude_paths": "user" if "exclude_paths" in u_proj_raw else "default",
    }

    if not include_local:
        return shared_cfg, sources

    merged = _apply_local_overrides(shared_cfg, cfg_file.parent / LOCAL_CONFIG_FILENAME)
    for key in merged.local_overrides:
        sources[key] = "local"
    return merged, sources


def load_config(
    path_or_repo: Path,
    *,
    include_local: bool = True,
    include_user: bool = True,
    home_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> WorkflowConfig:
    """Load and validate effective configuration across Project, Global, and Excluded modes."""
    cfg, _sources = resolve_config_with_sources(
        path_or_repo,
        include_local=include_local,
        include_user=include_user,
        home_dir=home_dir,
        env=env,
        platform=platform,
    )
    return cfg


def config_to_dict(cfg: WorkflowConfig) -> dict[str, Any]:
    """Convert a validated `WorkflowConfig` into a JSON-serializable nested dictionary."""
    return {
        "schema_version": cfg.schema_version,
        "profile": cfg.profile,
        "orchestration_mode": cfg.orchestration_mode,
        "require_specialist_skills": cfg.require_specialist_skills,
        "harnesses": list(cfg.harnesses),
        "antigravity_file": cfg.antigravity_file,
        "junie_legacy_guidelines": cfg.junie_legacy_guidelines,
        "copilot_apply_to": cfg.copilot_apply_to,
        "skills_mode": cfg.skills_mode,
        "recommended_specialist_catalog": cfg.recommended_specialist_catalog,
        "git": {
            "default_branch": cfg.git.default_branch,
            "delivery_mode": cfg.git.delivery_mode,
            "merge_strategy": cfg.git.merge_strategy,
            "blocked_staged_globs": list(cfg.git.blocked_staged_globs),
        },
        "hygiene": {
            "min_free_disk_gb": cfg.hygiene.min_free_disk_gb,
            "disk_check_path": cfg.hygiene.disk_check_path,
            "max_followups_before_checkin": cfg.hygiene.max_followups_before_checkin,
            "allow_overnight_loops": cfg.hygiene.allow_overnight_loops,
        },
        "bar": {
            "real_cases_only": cfg.bar.real_cases_only,
            "no_test_figures_in_docs": cfg.bar.no_test_figures_in_docs,
            "require_tests_doc_parity": cfg.bar.require_tests_doc_parity,
            "security_audit": cfg.bar.security_audit,
            "performance_audit": cfg.bar.performance_audit,
            "protected_files": list(cfg.bar.protected_files),
            "exempt_review_files": list(cfg.bar.exempt_review_files),
        },
        "docs": {
            "intent": cfg.docs.intent,
            "how_it_works": cfg.docs.how_it_works,
            "tests": cfg.docs.tests,
            "findings": cfg.docs.findings,
            "nits_dir": cfg.docs.nits_dir,
            "timezone": cfg.docs.timezone,
            "clock_format": cfg.docs.clock_format,
        },
        "tests": {
            "roots": list(cfg.tests.roots),
            "check_doc_readers": cfg.tests.check_doc_readers,
            "ignore_globs": list(cfg.tests.ignore_globs),
            "command": list(cfg.tests.command),
        },
    }


def _toml_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def _toml_bool(value: bool) -> str:
    return "true" if value else "false"


def _toml_float(value: float) -> str:
    if value.is_integer():
        return f"{value:.1f}"
    return repr(value)


def _toml_str_list(values: list[str]) -> str:
    return "[" + ", ".join(_toml_str(v) for v in values) + "]"


def dump_config(cfg: WorkflowConfig, *, full: bool = False) -> str:
    """Serialize a `WorkflowConfig` to canonical TOML under `[stewardkit]`.

    When `full=False` (default), profile-governed keys matching `PROFILE_DEFAULTS[cfg.profile]`
    are omitted so editing `profile` switches them automatically. Pass `full=True` to emit
    every key explicitly.
    """
    pdef = PROFILE_DEFAULTS[cfg.profile]

    lines: list[str] = [
        "# Managed by stewardkit. Edit settings here and run `stewardkit sync`.",
        "",
        "[stewardkit]",
        f"schema_version = {cfg.schema_version}",
        f"profile = {_toml_str(cfg.profile)}",
    ]
    if full or cfg.orchestration_mode != pdef["orchestration_mode"]:
        lines.append(f"orchestration_mode = {_toml_str(cfg.orchestration_mode)}")
    if full or cfg.require_specialist_skills != pdef["require_specialist_skills"]:
        lines.append(
            f"require_specialist_skills = {_toml_bool(cfg.require_specialist_skills)}"
        )
    harnesses_toml = (
        _toml_str(HARNESSES_ALL)
        if frozenset(cfg.harnesses) == frozenset(VALID_HARNESSES)
        else _toml_str_list(cfg.harnesses)
    )
    lines.extend(
        [
            f"harnesses = {harnesses_toml}",
            f"antigravity_file = {_toml_str(cfg.antigravity_file)}",
            f"junie_legacy_guidelines = {_toml_bool(cfg.junie_legacy_guidelines)}",
            f"copilot_apply_to = {_toml_str(cfg.copilot_apply_to)}",
            f"skills_mode = {_toml_str(cfg.skills_mode)}",
            f"recommended_specialist_catalog = {_toml_str(cfg.recommended_specialist_catalog)}",
            "",
            "[stewardkit.git]",
            f"default_branch = {_toml_str(cfg.git.default_branch)}",
        ]
    )
    if full or cfg.git.delivery_mode != pdef["git.delivery_mode"]:
        lines.append(f"delivery_mode = {_toml_str(cfg.git.delivery_mode)}")
    lines.extend(
        [
            f"merge_strategy = {_toml_str(cfg.git.merge_strategy)}",
            f"blocked_staged_globs = {_toml_str_list(cfg.git.blocked_staged_globs)}",
            "",
            "[stewardkit.hygiene]",
            f"min_free_disk_gb = {_toml_float(cfg.hygiene.min_free_disk_gb)}",
            f"disk_check_path = {_toml_str(cfg.hygiene.disk_check_path)}",
        ]
    )
    if (
        full
        or cfg.hygiene.max_followups_before_checkin != pdef["hygiene.max_followups_before_checkin"]
    ):
        lines.append(f"max_followups_before_checkin = {cfg.hygiene.max_followups_before_checkin}")
    if full or cfg.hygiene.allow_overnight_loops != pdef["hygiene.allow_overnight_loops"]:
        lines.append(f"allow_overnight_loops = {_toml_bool(cfg.hygiene.allow_overnight_loops)}")
    lines.extend(["", "[stewardkit.bar]"])
    if full or cfg.bar.real_cases_only != pdef["bar.real_cases_only"]:
        lines.append(f"real_cases_only = {_toml_bool(cfg.bar.real_cases_only)}")
    if full or cfg.bar.no_test_figures_in_docs != pdef["bar.no_test_figures_in_docs"]:
        lines.append(f"no_test_figures_in_docs = {_toml_bool(cfg.bar.no_test_figures_in_docs)}")
    if full or cfg.bar.require_tests_doc_parity != pdef["bar.require_tests_doc_parity"]:
        lines.append(
            f"require_tests_doc_parity = {_toml_bool(cfg.bar.require_tests_doc_parity)}"
        )
    if full or not cfg.bar.security_audit:
        lines.append(f"security_audit = {_toml_bool(cfg.bar.security_audit)}")
    if full or not cfg.bar.performance_audit:
        lines.append(f"performance_audit = {_toml_bool(cfg.bar.performance_audit)}")
    lines.extend(
        [
            f"protected_files = {_toml_str_list(cfg.bar.protected_files)}",
            f"exempt_review_files = {_toml_str_list(cfg.bar.exempt_review_files)}",
            "",
            "[stewardkit.docs]",
            f"intent = {_toml_str(cfg.docs.intent)}",
            f"how_it_works = {_toml_str(cfg.docs.how_it_works)}",
            f"tests = {_toml_str(cfg.docs.tests)}",
            f"findings = {_toml_str(cfg.docs.findings)}",
            f"nits_dir = {_toml_str(cfg.docs.nits_dir)}",
            f"timezone = {_toml_str(cfg.docs.timezone)}",
            f"clock_format = {_toml_str(cfg.docs.clock_format)}",
            "",
            "[stewardkit.tests]",
            f"roots = {_toml_str_list(cfg.tests.roots)}",
            f"check_doc_readers = {_toml_bool(cfg.tests.check_doc_readers)}",
            f"ignore_globs = {_toml_str_list(cfg.tests.ignore_globs)}",
        ]
    )
    if cfg.tests.command:
        lines.append(f"command = {_toml_str_list(list(cfg.tests.command))}")
    lines.append("")
    return "\n".join(lines)


render_config_toml = dump_config


def _scan_toml_basic_string(text: str, pos: int) -> int:
    n = len(text)
    if text.startswith('"""', pos):
        j = pos + 3
        while j < n:
            if text[j] == "\\":
                j += 2
                continue
            if text.startswith('"""', j):
                run_end = j + 3
                while run_end < n and text[run_end] == '"':
                    run_end += 1
                return run_end
            j += 1
        return n
    j = pos + 1
    while j < n:
        ch = text[j]
        if ch == "\\":
            j += 2
            continue
        if ch == '"':
            return j + 1
        j += 1
    return n


def _scan_toml_literal_string(text: str, pos: int) -> int:
    n = len(text)
    if text.startswith("'''", pos):
        j = pos + 3
        while j < n:
            if text.startswith("'''", j):
                run_end = j + 3
                while run_end < n and text[run_end] == "'":
                    run_end += 1
                return run_end
            j += 1
        return n
    j = pos + 1
    while j < n:
        if text[j] == "'":
            return j + 1
        j += 1
    return n


def _skip_toml_ws(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos] in {" ", "\t"}:
        pos += 1
    return pos


def _skip_toml_line(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos] != "\n":
        pos += 1
    return pos + 1 if pos < n else n


def _parse_toml_key_path(text: str, pos: int) -> tuple[tuple[str, ...], int] | None:
    n = len(text)
    parts: list[str] = []
    while True:
        pos = _skip_toml_ws(text, pos)
        if pos >= n:
            return None
        ch = text[pos]
        if ch == '"':
            end = _scan_toml_basic_string(text, pos)
            try:
                val = tomllib.loads(f"k = {text[pos:end]}")["k"]
            except tomllib.TOMLDecodeError:
                return None
            parts.append(val)
            pos = end
        elif ch == "'":
            end = _scan_toml_literal_string(text, pos)
            parts.append(text[pos + 1 : end - 1])
            pos = end
        else:
            start = pos
            while pos < n and (text[pos].isalnum() or text[pos] in {"_", "-"}):
                pos += 1
            if pos == start:
                return None
            parts.append(text[start:pos])
        pos = _skip_toml_ws(text, pos)
        if pos < n and text[pos] == ".":
            pos += 1
            continue
        return tuple(parts), pos


def _scan_toml_value(text: str, pos: int) -> int:
    n = len(text)
    if pos >= n:
        return n
    ch = text[pos]
    if ch == '"':
        return _scan_toml_basic_string(text, pos)
    if ch == "'":
        return _scan_toml_literal_string(text, pos)
    if ch in {"[", "{"}:
        stack: list[str] = ["]" if ch == "[" else "}"]
        j = pos + 1
        while j < n and stack:
            c = text[j]
            if c == '"':
                j = _scan_toml_basic_string(text, j)
                continue
            if c == "'":
                j = _scan_toml_literal_string(text, j)
                continue
            if c == "#":
                j = _skip_toml_line(text, j)
                continue
            if c == "[":
                stack.append("]")
            elif c == "{":
                stack.append("}")
            elif c == stack[-1]:
                stack.pop()
            j += 1
        return j
    j = pos
    while j < n and text[j] not in {"#", "\r", "\n"}:
        j += 1
    while j > pos and text[j - 1] in {" ", "\t"}:
        j -= 1
    return j


def replace_toml_harnesses_with_all(text: str) -> str:
    """Surgically replace `[stewardkit].harnesses` in TOML text with `"all"`.

    Preserves comments, inline comments, key layout, and LF/CRLF line endings, and verifies
    with `tomllib.loads` that only `stewardkit.harnesses` changed semantically.
    """
    try:
        orig_parsed = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML: {exc}") from exc

    n = len(text)
    pos = 0
    section: tuple[str, ...] = ()
    match_span: tuple[int, int] | None = None

    while pos < n:
        pos = _skip_toml_ws(text, pos)
        if pos >= n:
            break
        ch = text[pos]
        if ch in {"\r", "\n"}:
            pos += 1
            continue
        if ch == "#":
            pos = _skip_toml_line(text, pos)
            continue
        if ch == "[":
            is_array_table = text.startswith("[[", pos)
            parsed = _parse_toml_key_path(text, pos + (2 if is_array_table else 1))
            if parsed is not None:
                section, after_key = parsed
                pos = _skip_toml_line(text, after_key)
                continue
            pos = _skip_toml_line(text, pos)
            continue

        parsed_key = _parse_toml_key_path(text, pos)
        if parsed_key is None:
            pos = _skip_toml_line(text, pos)
            continue
        key_path, after_key = parsed_key
        after_key = _skip_toml_ws(text, after_key)
        if after_key >= n or text[after_key] != "=":
            pos = _skip_toml_line(text, after_key)
            continue
        val_start = _skip_toml_ws(text, after_key + 1)
        val_end = _scan_toml_value(text, val_start)
        if section + key_path == ("stewardkit", "harnesses"):
            match_span = (val_start, val_end)
            break
        pos = _skip_toml_line(text, val_end)

    if match_span is None:
        raise ConfigError(
            'unable to safely locate [stewardkit].harnesses in .stewardkit.toml to rewrite to "all" '
            '(inline tables such as `stewardkit = { harnesses = [...] }` must be updated manually)'
        )

    val_start, val_end = match_span
    updated = text[:val_start] + _toml_str(HARNESSES_ALL) + text[val_end:]

    try:
        new_parsed = tomllib.loads(updated)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"rewritten .stewardkit.toml failed TOML validation: {exc}") from exc

    orig_wk = orig_parsed.get("stewardkit")
    new_wk = new_parsed.get("stewardkit")
    if (
        not isinstance(orig_wk, dict)
        or not isinstance(new_wk, dict)
        or new_wk.get("harnesses") != HARNESSES_ALL
    ):
        raise ConfigError('rewritten .stewardkit.toml did not set stewardkit.harnesses = "all"')

    orig_other = {k: v for k, v in orig_parsed.items() if k != "stewardkit"}
    new_other = {k: v for k, v in new_parsed.items() if k != "stewardkit"}
    orig_wk_rest = {k: v for k, v in orig_wk.items() if k != "harnesses"}
    new_wk_rest = {k: v for k, v in new_wk.items() if k != "harnesses"}
    if orig_other != new_other or orig_wk_rest != new_wk_rest:
        raise ConfigError(
            "rewritten .stewardkit.toml altered settings outside stewardkit.harnesses; aborting"
        )

    return updated


def write_config(repo_root: Path, cfg: WorkflowConfig, *, full: bool = False) -> Path:
    """Atomically write `.stewardkit.toml` inside `repo_root` and return its path."""
    raw_root = Path(repo_root).expanduser()
    raw_root.mkdir(parents=True, exist_ok=True)
    try:
        root = raw_root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ConfigError(f"unable to resolve repository root {repo_root}: {exc}") from exc
    target = assert_contained_path(root / CONFIG_FILENAME, root, allow_symlinks=False)
    if target.is_dir():
        raise ConfigError(f"config path must be a regular file, not a directory: {target}")
    _atomic_write_text(target, dump_config(cfg, full=full))
    return target
