"""Global installation and repository initialization/synchronization for stewardkit."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tomllib
import uuid

from stewardkit.config import (
    CONFIG_FILENAME,
    DEFAULT_SPECIALIST_CATALOG,
    HARNESSES_ALL,
    LOCAL_CONFIG_FILENAME,
    VALID_HARNESSES,
    BarConfig,
    ConfigError,
    DocsConfig,
    GitConfig,
    HygieneConfig,
    TestsConfig,
    WorkflowConfig,
    _atomic_write_bytes,
    _atomic_write_text,
    assert_contained_path,
    default_config_for_profile,
    is_legacy_default_harnesses,
    load_config,
    replace_toml_harnesses_with_all,
    resolve_path_strict_cycles,
    write_config,
)
from stewardkit.harnesses import (
    HARNESS_SPECS,
    KIT_PLUGIN_NAME,
    detect_installed_harnesses,
    repo_targets,
    resolve_harness_paths,
)
from stewardkit.markers import MarkerError, remove_managed_block, upsert_managed_block
from stewardkit.scaffold_ci import (
    scaffold_ci as run_scaffold_ci,
    validate_workflow_branch,
)
from stewardkit.templates import (
    render_findings_dir_readme,
    render_findings_scaffold,
    render_how_it_works_scaffold,
    render_intent_scaffold,
    render_rules_block,
    render_target_content,
    render_tests_scaffold,
    scaffold_nits_readme,
)

MANAGED_SKILL_NAMES: tuple[str, ...] = (
    "steward-init",
    "steward-orchestrate",
    "steward-sweep",
    "steward-intent-bar",
)

_ANTIGRAVITY_PLUGIN_ASSETS: tuple[str, ...] = (
    "plugin.json",
    ".claude-plugin",
    "rules",
    "skills",
)
_ANTIGRAVITY_PLUGIN_FILES: tuple[str, ...] = (
    "plugin.json",
    ".claude-plugin/plugin.json",
    "rules/AGENTS.md",
)
_ANTIGRAVITY_PLUGIN_DIRS: tuple[str, ...] = ("skills",)

_COPY_IGNORE_NAMES = frozenset(
    {".git", ".venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".DS_Store"}
)


@dataclass(frozen=True)
class InstallAction:
    """One filesystem action taken (or planned under dry-run) by `install_global`."""

    harness: str
    action: str  # "symlink", "copy", "update", "unchanged", "remove", "skip"
    target: Path
    source: Path | None = None
    detail: str = ""


@dataclass(frozen=True)
class SyncAction:
    """One filesystem action taken (or planned under dry-run) by `uninstall_repo`."""

    rel_path: str
    action: str  # "removed", "updated", "skip"
    byte_size: int = 0


@dataclass(frozen=True)
class FileSyncResult:
    """Sync status for a single repository target file."""

    rel_path: str
    status: str  # "created", "updated", "unchanged", "drift", "error"
    bytes_size: int
    max_bytes: int | None = None


@dataclass
class SyncReport:
    """Aggregate result of `sync_repo` or `init_repo`."""

    repo_root: Path
    results: list[FileSyncResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    scaffolded: list[str] = field(default_factory=list)
    gitignore_status: str | None = None
    gitattributes_status: str | None = None
    harnesses_backfill: str | None = None
    harnesses_backfill_detail: str = ""

    @property
    def has_drift(self) -> bool:
        return any(r.status in {"drift", "error"} for r in self.results) or bool(self.errors)

    @property
    def ok(self) -> bool:
        return not self.has_drift


def _is_kit_root(candidate: Path) -> bool:
    plugin_json = candidate / "plugin.json"
    if not plugin_json.is_file():
        return False
    if not (candidate / ".claude-plugin" / "plugin.json").is_file():
        return False
    if not (candidate / "rules" / "AGENTS.md").is_file():
        return False
    if not (candidate / "skills").is_dir():
        return False
    try:
        data = json.loads(plugin_json.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    return isinstance(data, dict) and data.get("name") == KIT_PLUGIN_NAME


def _bundled_kit_data_dir() -> Path:
    """Return the path to the bundled wheel package data directory (`stewardkit/_kit_data`)."""
    return Path(__file__).resolve().parent / "_kit_data"


def _is_bundled_kit_data(kit_path: Path) -> bool:
    """Return True if `kit_path` resolves inside the bundled wheel `_kit_data` directory."""
    try:
        bundled = resolve_path_strict_cycles(_bundled_kit_data_dir())
    except (OSError, RuntimeError):
        return False
    return kit_path == bundled or kit_path.is_relative_to(bundled)


def find_kit_root(start: Path | None = None) -> Path:
    """Locate the `stewardkit` root containing manifests, rules, and `skills/`.

    Search order:
    1. Explicit override (`STEWARDKIT_ROOT` env var or `start` parameter)
    2. Source checkout ancestors of this module
    3. Bundled wheel package data (`stewardkit/_kit_data`)
    4. Current working directory (only if it is itself a kit root)
    """
    candidates: list[Path] = []
    env_root = os.environ.get("STEWARDKIT_ROOT")
    if env_root:
        candidates.append(resolve_path_strict_cycles(Path(env_root).expanduser()))
    if start is not None:
        resolved = resolve_path_strict_cycles(Path(start).expanduser())
        candidates.append(resolved)
        candidates.extend(resolved.parents)
    module_path = Path(__file__).resolve()
    candidates.extend(module_path.parents)
    candidates.append(_bundled_kit_data_dir())
    candidates.append(Path.cwd().resolve())

    seen: set[Path] = set()
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        if _is_kit_root(candidate):
            return candidate
    raise FileNotFoundError(
        "Could not locate stewardkit root (expected plugin.json, "
        ".claude-plugin/plugin.json, rules/AGENTS.md, and skills/ directory). "
        "Pass --kit-root or set STEWARDKIT_ROOT."
    )


def _discover_kit_skills(kit_root: Path) -> list[Path]:
    skills_dir = kit_root / "skills"
    if not skills_dir.is_dir():
        return []
    found: list[Path] = []
    for child in sorted(skills_dir.iterdir()):
        if child.is_dir() and (child / "SKILL.md").is_file():
            found.append(child)
    return found


def _read_utf8_file(path: Path) -> str:
    try:
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"{path}: file is not valid UTF-8 ({exc})") from exc


def _ignore_copy(_dir: str, names: list[str]) -> set[str]:
    return {
        name
        for name in names
        if name in _COPY_IGNORE_NAMES or name.endswith((".pyc", ".pyo"))
    }


def _snapshot_subtree(
    base_root: Path,
    start: Path,
    snapshot: dict[str, tuple[str, str, str | bytes]],
) -> None:
    if start.is_symlink():
        rel = start.relative_to(base_root).as_posix()
        snapshot[rel] = ("symlink", rel, os.readlink(start))
        return
    if start.is_file():
        rel = start.relative_to(base_root).as_posix()
        snapshot[rel] = ("file", rel, start.read_bytes())
        return
    if not start.is_dir():
        return

    for dirpath, dirnames, filenames in os.walk(start):
        base = Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in _COPY_IGNORE_NAMES:
                continue
            dpath = base / d
            if dpath.is_symlink():
                rel = dpath.relative_to(base_root).as_posix()
                snapshot[rel] = ("symlink", rel, os.readlink(dpath))
            else:
                kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fname in sorted(filenames):
            if fname in _COPY_IGNORE_NAMES or fname.endswith((".pyc", ".pyo")):
                continue
            fpath = base / fname
            rel = fpath.relative_to(base_root).as_posix()
            if fpath.is_symlink():
                snapshot[rel] = ("symlink", rel, os.readlink(fpath))
            else:
                snapshot[rel] = ("file", rel, fpath.read_bytes())


def _tree_snapshot(
    root: Path,
    *,
    allowlist: Sequence[str] | None = None,
) -> dict[str, tuple[str, str, str | bytes]]:
    snapshot: dict[str, tuple[str, str, str | bytes]] = {}
    if allowlist is None:
        _snapshot_subtree(root, root, snapshot)
        return snapshot

    for rel_file in _ANTIGRAVITY_PLUGIN_FILES:
        top = rel_file.split("/", 1)[0]
        if top not in allowlist:
            continue
        candidate = root / rel_file
        if candidate.exists() or candidate.is_symlink():
            _snapshot_subtree(root, candidate, snapshot)
    for rel_dir in _ANTIGRAVITY_PLUGIN_DIRS:
        if rel_dir not in allowlist:
            continue
        candidate = root / rel_dir
        if candidate.exists() or candidate.is_symlink():
            _snapshot_subtree(root, candidate, snapshot)
    return snapshot


def _copy_allowlisted_plugin(src: Path, dst: Path, allowlist: Sequence[str]) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    for rel_file in _ANTIGRAVITY_PLUGIN_FILES:
        top = rel_file.split("/", 1)[0]
        if top not in allowlist:
            continue
        src_file = src / rel_file
        if src_file.is_file():
            dst_file = dst / rel_file
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file)
    for rel_dir in _ANTIGRAVITY_PLUGIN_DIRS:
        if rel_dir not in allowlist:
            continue
        src_dir = src / rel_dir
        if src_dir.is_dir():
            shutil.copytree(src_dir, dst / rel_dir, ignore=_ignore_copy)


def _dirs_equal(
    src: Path,
    dst: Path,
    *,
    allowlist: Sequence[str] | None = None,
) -> bool:
    if not dst.is_dir() or dst.is_symlink():
        return False
    return _tree_snapshot(src, allowlist=allowlist) == _tree_snapshot(dst)


def _remove_path(target: Path) -> None:
    if target.is_symlink() or target.is_file():
        target.unlink()
    elif target.is_dir():
        shutil.rmtree(target)


def _stage_unique_sibling(target: Path, tag: str) -> Path:
    return target.parent / f".{target.name}.{tag}.{uuid.uuid4().hex[:8]}"


def _swap_staged_into_target(staged: Path, target: Path, *, allow_direct_replace: bool) -> None:
    """Swap a prepared sibling `staged` path into `target` with backup rollback on failure."""
    backup: Path | None = None
    staged_pending: Path | None = staged
    try:
        if target.exists() or target.is_symlink():
            if allow_direct_replace and (target.is_symlink() or not target.is_dir()):
                try:
                    os.replace(staged_pending, target)
                    staged_pending = None
                    return
                except OSError:
                    pass
            backup = _stage_unique_sibling(target, "backup")
            os.replace(target, backup)
        os.replace(staged_pending, target)
        staged_pending = None
    except BaseException:
        if staged_pending is not None and (staged_pending.exists() or staged_pending.is_symlink()):
            try:
                _remove_path(staged_pending)
            except OSError:
                pass
        if backup is not None and not target.exists() and not target.is_symlink():
            try:
                os.replace(backup, target)
                backup = None
            except OSError:
                pass
        raise
    finally:
        if backup is not None and (backup.exists() or backup.is_symlink()):
            try:
                _remove_path(backup)
            except OSError:
                pass


def _install_dir_copy(
    harness: str,
    resolved_src: Path,
    target: Path,
    dry_run: bool,
    detail_suffix: str = "",
    *,
    allowlist: Sequence[str] | None = None,
) -> InstallAction:
    if _dirs_equal(resolved_src, target, allowlist=allowlist):
        return InstallAction(
            harness=harness,
            action="unchanged",
            target=target,
            source=resolved_src,
            detail="copied directory already up to date",
        )
    if not dry_run:
        target.parent.mkdir(parents=True, exist_ok=True)
        staged = _stage_unique_sibling(target, "stage")
        try:
            if allowlist is not None:
                _copy_allowlisted_plugin(resolved_src, staged, allowlist)
            else:
                shutil.copytree(resolved_src, staged, ignore=_ignore_copy)
        except BaseException:
            if staged.exists() or staged.is_symlink():
                try:
                    _remove_path(staged)
                except OSError:
                    pass
            raise
        _swap_staged_into_target(staged, target, allow_direct_replace=False)
    return InstallAction(
        harness=harness,
        action="copy",
        target=target,
        source=resolved_src,
        detail=f"copied from {resolved_src}{detail_suffix}",
    )


def _install_dir_entry(
    harness: str,
    source: Path,
    target: Path,
    mode: str,
    dry_run: bool,
    *,
    allowlist: Sequence[str] | None = None,
) -> InstallAction:
    resolved_src = resolve_path_strict_cycles(source)
    if not target.is_symlink():
        try:
            target_resolved: Path | None = resolve_path_strict_cycles(target)
        except (OSError, RuntimeError):
            target_resolved = None
        if target_resolved is not None and (
            target_resolved == resolved_src
            or target_resolved.is_relative_to(resolved_src)
            or resolved_src.is_relative_to(target_resolved)
        ):
            raise ValueError(
                f"refusing to install {resolved_src} onto overlapping path {target}; "
                "move the checkout out of the target directory first"
            )

    if mode == "auto" and sys.platform == "win32":
        return _install_dir_copy(
            harness,
            resolved_src,
            target,
            dry_run=dry_run,
            allowlist=allowlist,
        )

    if mode in {"symlink", "auto"}:
        if target.is_symlink() and target.exists() and target.resolve() == resolved_src:
            return InstallAction(
                harness=harness,
                action="unchanged",
                target=target,
                source=resolved_src,
                detail="symlink already up to date",
            )
        if dry_run:
            return InstallAction(
                harness=harness,
                action="symlink",
                target=target,
                source=resolved_src,
                detail=f"-> {resolved_src}",
            )

        target.parent.mkdir(parents=True, exist_ok=True)
        staged = _stage_unique_sibling(target, "stage")
        try:
            staged.symlink_to(resolved_src, target_is_directory=True)
        except OSError as exc:
            if staged.exists() or staged.is_symlink():
                try:
                    _remove_path(staged)
                except OSError:
                    pass
            if mode == "auto":
                return _install_dir_copy(
                    harness,
                    resolved_src,
                    target,
                    dry_run=dry_run,
                    detail_suffix=" (symlink fallback)",
                    allowlist=allowlist,
                )
            if sys.platform == "win32":
                raise OSError(
                    f"Cannot create symlink {target} -> {resolved_src} on Windows ({exc}). "
                    "Enable Windows Developer Mode (or run elevated) to allow symlinks, "
                    "or pass `--mode copy`."
                ) from exc
            raise

        _swap_staged_into_target(staged, target, allow_direct_replace=True)
        return InstallAction(
            harness=harness,
            action="symlink",
            target=target,
            source=resolved_src,
            detail=f"-> {resolved_src}",
        )

    return _install_dir_copy(
        harness,
        resolved_src,
        target,
        dry_run=dry_run,
        allowlist=allowlist,
    )


def _uninstall_entry(harness: str, target: Path, dry_run: bool) -> InstallAction:
    if not target.exists() and not target.is_symlink():
        return InstallAction(
            harness=harness,
            action="skip",
            target=target,
            detail="not present",
        )
    if not dry_run:
        _remove_path(target)
    return InstallAction(
        harness=harness,
        action="remove",
        target=target,
        detail="removed",
    )


def _upsert_global_rule_file(
    harness: str,
    target: Path,
    dry_run: bool,
) -> InstallAction:
    if target.is_symlink():
        raise ConfigError(f"refusing to modify symlinked global rules file: {target}")
    cfg = WorkflowConfig()
    block = render_rules_block(cfg)
    existing = _read_utf8_file(target) if target.is_file() else None
    desired = upsert_managed_block(existing, block, path_label=str(target))
    if existing == desired:
        return InstallAction(
            harness=harness,
            action="unchanged",
            target=target,
            detail="global rules already up to date",
        )
    if not dry_run:
        target.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write_bytes(target, desired.encode("utf-8"))
    return InstallAction(
        harness=harness,
        action="update",
        target=target,
        detail="upserted managed global rules block",
    )


def _uninstall_global_rule_file(
    harness: str,
    target: Path,
    dry_run: bool,
) -> InstallAction:
    if target.is_symlink():
        return InstallAction(
            harness=harness,
            action="skip",
            target=target,
            detail="refusing to modify symlinked global rules file",
        )
    if not target.is_file():
        return InstallAction(
            harness=harness,
            action="skip",
            target=target,
            detail="not present",
        )
    existing = _read_utf8_file(target)
    updated, removed = remove_managed_block(existing, path_label=str(target))
    if not removed:
        return InstallAction(
            harness=harness,
            action="skip",
            target=target,
            detail="no managed global rules block present",
        )
    if updated == "":
        if not dry_run:
            target.unlink()
        return InstallAction(
            harness=harness,
            action="removed",
            target=target,
            detail="removed empty global rules file",
        )
    if not dry_run:
        _atomic_write_bytes(target, updated.encode("utf-8"))
    return InstallAction(
        harness=harness,
        action="updated",
        target=target,
        detail="removed managed global rules block",
    )


def _normalize_harnesses(harnesses: Sequence[str] | str | None) -> list[str]:
    if harnesses is None:
        return list(VALID_HARNESSES)
    if isinstance(harnesses, str):
        name = harnesses.strip().lower()
        if name == HARNESSES_ALL:
            return list(VALID_HARNESSES)
        items: Sequence[str] = [harnesses]
    else:
        items = harnesses
    cleaned: list[tuple[str, str]] = []
    for raw in items:
        name = raw.strip().lower()
        if not name:
            continue
        cleaned.append((raw, name))
    if not cleaned:
        raise ValueError("at least one harness must be specified")
    if any(name == HARNESSES_ALL for _raw, name in cleaned):
        if all(name == HARNESSES_ALL for _raw, name in cleaned):
            return list(VALID_HARNESSES)
        raise ValueError(
            "harnesses cannot mix 'all' with explicit harness names; "
            "use 'all' or a list of specific harnesses"
        )
    out: list[str] = []
    seen: set[str] = set()
    for raw, name in cleaned:
        if name not in VALID_HARNESSES:
            allowed = ", ".join(VALID_HARNESSES)
            raise ValueError(f"unknown harness {raw!r}; allowed values: {allowed}")
        if name not in seen:
            seen.add(name)
            out.append(name)
    return out


def _harness_has_installed_artifacts(
    harness: str,
    home: Path,
    managed_names: Sequence[str],
) -> bool:
    """Return True if `harness` has any stewardkit plugin, skill, or global rules file."""
    spec = HARNESS_SPECS[harness]
    paths = resolve_harness_paths(spec, home=home)
    if spec.global_kind == "plugin":
        if paths.global_dir.exists() or paths.global_dir.is_symlink():
            return True
    else:
        skill_roots = [paths.global_dir]
        if paths.global_alt_dir is not None and paths.global_alt_dir.exists():
            skill_roots.append(paths.global_alt_dir)
        for sroot in skill_roots:
            for skill_name in managed_names:
                candidate = sroot / skill_name
                if candidate.exists() or candidate.is_symlink():
                    return True
    if paths.global_rules_path is not None and (
        paths.global_rules_path.is_symlink() or paths.global_rules_path.is_file()
    ):
        return True
    return False


def install_global(
    kit_root: Path,
    home_dir: Path,
    harnesses: Sequence[str] | None = None,
    mode: str = "auto",
    with_global_rules: bool = False,
    uninstall: bool = False,
    dry_run: bool = False,
    install_all: bool = False,
) -> list[InstallAction]:
    """Install (or cleanly uninstall) stewardkit globally across selected harnesses.

    When neither `harnesses` nor `install_all=True` is passed:
    - On install: auto-detects installed harnesses whose on-disk installation markers exist,
      without creating any dot-directories if none are detected.
    - On uninstall: checks all supported harnesses for any existing stewardkit plugin,
      managed skill, or global rules file and removes only what is present.

    Never touches `~/.gemini/config/config.json` or any non-stewardkit user skills.
    """
    if mode not in {"auto", "symlink", "copy"}:
        raise ValueError(f"mode must be 'auto', 'symlink', or 'copy' (got {mode!r})")
    if harnesses is not None and install_all:
        raise ValueError("cannot combine harnesses with install_all=True")

    kit_path = resolve_path_strict_cycles(Path(kit_root).expanduser())
    home = resolve_path_strict_cycles(Path(home_dir).expanduser())

    skills = _discover_kit_skills(kit_path) if kit_path.is_dir() else []
    managed_names = sorted(set(MANAGED_SKILL_NAMES) | {s.name for s in skills})

    actions: list[InstallAction] = []

    if uninstall:
        if harnesses is not None:
            selected = _normalize_harnesses(harnesses)
        elif install_all:
            selected = list(VALID_HARNESSES)
        else:
            selected = [
                h
                for h in VALID_HARNESSES
                if _harness_has_installed_artifacts(h, home, managed_names)
            ]
            if not selected:
                return [
                    InstallAction(
                        harness="auto",
                        action="skip",
                        target=home,
                        detail="no stewardkit global installation found",
                    )
                ]
        for harness in selected:
            spec = HARNESS_SPECS[harness]
            paths = resolve_harness_paths(spec, home=home)
            if spec.global_kind == "plugin":
                actions.append(_uninstall_entry(harness, paths.global_dir, dry_run=dry_run))
            else:
                skill_roots = [paths.global_dir]
                if paths.global_alt_dir is not None and paths.global_alt_dir.exists():
                    skill_roots.append(paths.global_alt_dir)
                for sroot in skill_roots:
                    for skill_name in managed_names:
                        actions.append(
                            _uninstall_entry(harness, sroot / skill_name, dry_run=dry_run)
                        )
            if paths.global_rules_path is not None and (
                paths.global_rules_path.is_symlink() or paths.global_rules_path.is_file()
            ):
                actions.append(
                    _uninstall_global_rule_file(harness, paths.global_rules_path, dry_run=dry_run)
                )
        return actions

    if not _is_kit_root(kit_path):
        raise FileNotFoundError(
            f"kit_root {kit_path} is missing plugin.json or skills/ directory"
        )
    if not skills:
        raise FileNotFoundError(f"no skills with SKILL.md found under {kit_path / 'skills'}")

    if harnesses is not None:
        selected = _normalize_harnesses(harnesses)
    elif install_all:
        selected = list(VALID_HARNESSES)
    else:
        selected = detect_installed_harnesses(home=home)
        if not selected:
            return [
                InstallAction(
                    harness="auto",
                    action="skip",
                    target=home,
                    detail="no supported harness directories detected; pass --harnesses <names> or --all",
                )
            ]

    # Ephemeral wheel installs (uvx / pipx run) unpack into temporary caches; in `auto` mode,
    # copy bundled `_kit_data` assets so global installs never leave dangling symlinks.
    effective_mode = "copy" if mode == "auto" and _is_bundled_kit_data(kit_path) else mode

    for harness in selected:
        spec = HARNESS_SPECS[harness]
        paths = resolve_harness_paths(spec, home=home)
        if spec.global_kind == "plugin":
            actions.append(
                _install_dir_entry(
                    harness,
                    kit_path,
                    paths.global_dir,
                    mode=effective_mode,
                    dry_run=dry_run,
                    allowlist=_ANTIGRAVITY_PLUGIN_ASSETS,
                )
            )
            continue

        skill_roots = [paths.global_dir]
        if paths.global_alt_dir is not None and paths.global_alt_dir.parent.is_dir():
            skill_roots.append(paths.global_alt_dir)

        for sroot in skill_roots:
            for skill_dir in skills:
                actions.append(
                    _install_dir_entry(
                        harness,
                        skill_dir,
                        sroot / skill_dir.name,
                        mode=effective_mode,
                        dry_run=dry_run,
                    )
                )

        if with_global_rules and paths.global_rules_path is not None:
            actions.append(
                _upsert_global_rule_file(
                    harness,
                    paths.global_rules_path,
                    dry_run=dry_run,
                )
            )

    return actions


def _plan_harnesses_backfill(
    root: Path,
) -> tuple[str, str, Path, bytes | None, WorkflowConfig]:
    """Plan legacy `harnesses` backfill to `"all"` without writing to disk."""
    cfg_path = assert_contained_path(root / CONFIG_FILENAME, root, allow_symlinks=False)
    if not cfg_path.exists():
        raise ConfigError(f"config file not found: {cfg_path}")
    if not cfg_path.is_file():
        raise ConfigError(f"config path is not a regular file: {cfg_path}")

    # Validate existing shared config before inspecting or rewriting raw TOML.
    loaded_cfg = load_config(root, include_local=False, include_user=False)

    raw_text = _read_utf8_file(cfg_path)
    data = tomllib.loads(raw_text)
    wk = data.get("stewardkit")
    raw_harnesses = wk.get("harnesses") if isinstance(wk, dict) else None

    if raw_harnesses is None:
        return "unchanged", 'harnesses omitted (defaults to "all")', cfg_path, None, loaded_cfg
    if isinstance(raw_harnesses, str) and raw_harnesses.strip().lower() == HARNESSES_ALL:
        return "unchanged", 'harnesses already set to "all"', cfg_path, None, loaded_cfg
    if (
        isinstance(raw_harnesses, list)
        and raw_harnesses
        and all(isinstance(h, str) and h.strip().lower() == HARNESSES_ALL for h in raw_harnesses)
    ):
        return "unchanged", 'harnesses already set to "all"', cfg_path, None, loaded_cfg

    if is_legacy_default_harnesses(raw_harnesses):
        updated = replace_toml_harnesses_with_all(raw_text)
        return (
            "updated",
            'migrated explicit default harnesses list to "all"',
            cfg_path,
            updated.encode("utf-8"),
            loaded_cfg,
        )

    return (
        "skipped",
        'custom harnesses subset preserved; set harnesses = "all" in .stewardkit.toml to opt in',
        cfg_path,
        None,
        loaded_cfg,
    )


def backfill_harnesses_config(
    repo_root: Path,
    *,
    dry_run: bool = False,
) -> tuple[str, str]:
    """Migrate a legacy default `harnesses` list in `.stewardkit.toml` to `"all"`.

    Returns `(status, detail)` where `status` is `"updated"`, `"unchanged"`, or `"skipped"`.
    Preserves custom harness subsets without modifying `.stewardkit.toml` and refuses symlinks.
    """
    root = resolve_path_strict_cycles(Path(repo_root).expanduser())
    status, detail, cfg_path, updated_bytes, _loaded_cfg = _plan_harnesses_backfill(root)
    if not dry_run and updated_bytes is not None:
        _atomic_write_bytes(cfg_path, updated_bytes)
    return status, detail


def sync_repo(
    repo_root: Path,
    check: bool = False,
    dry_run: bool = False,
    cfg: WorkflowConfig | None = None,
    backfill_harnesses: bool = False,
) -> SyncReport:
    """Idempotently sync managed workflow blocks across all configured repo targets."""
    if backfill_harnesses and check:
        raise ValueError("cannot combine --check with --backfill-harnesses")
    if backfill_harnesses and cfg is not None:
        raise ValueError("cannot combine explicit cfg with backfill_harnesses=True")
    root = resolve_path_strict_cycles(Path(repo_root).expanduser())
    bf_status: str | None = None
    bf_detail = ""
    bf_cfg_path: Path | None = None
    bf_bytes: bytes | None = None
    if backfill_harnesses:
        bf_status, bf_detail, bf_cfg_path, bf_bytes, config = _plan_harnesses_backfill(root)
        if bf_status == "updated":
            config.harnesses = list(VALID_HARNESSES)
    elif cfg is not None:
        config = cfg
    else:
        cfg_candidate = root / CONFIG_FILENAME
        if not (cfg_candidate.is_symlink() or cfg_candidate.exists()):
            raise ConfigError(f"config file not found: {cfg_candidate}")
        config = load_config(root, include_local=False, include_user=False)
    report = SyncReport(
        repo_root=root,
        harnesses_backfill=bf_status,
        harnesses_backfill_detail=bf_detail,
    )
    targets = repo_targets(config)

    # Pre-validate containment, reject symlinks/non-files, and pre-read existing UTF-8 targets
    # before mutating `.stewardkit.toml` or any managed file.
    pre_existing: dict[str, tuple[bool, str | None]] = {}
    if root.exists():
        for target in targets:
            abs_check = assert_contained_path(root / target.rel_path, root, allow_symlinks=False)
            if abs_check.exists() and not abs_check.is_file():
                raise ConfigError(
                    f"managed target path is not a regular file: {target.rel_path}"
                )
            existed_check = abs_check.is_file()
            existing_text = _read_utf8_file(abs_check) if existed_check else None
            pre_existing[target.rel_path] = (existed_check, existing_text)

    if not dry_run and bf_bytes is not None and bf_cfg_path is not None:
        _atomic_write_bytes(bf_cfg_path, bf_bytes)

    for target in targets:
        abs_path = (
            assert_contained_path(root / target.rel_path, root, allow_symlinks=False)
            if root.exists()
            else (root / target.rel_path)
        )
        if abs_path.exists() and not abs_path.is_file():
            raise ConfigError(f"managed target path is not a regular file: {target.rel_path}")
        if target.rel_path in pre_existing:
            existed, existing = pre_existing[target.rel_path]
        else:
            existed = abs_path.is_file()
            existing = _read_utf8_file(abs_path) if existed else None

        try:
            desired = render_target_content(target, existing, config)
        except MarkerError as exc:
            report.errors.append(str(exc))
            report.results.append(
                FileSyncResult(
                    rel_path=target.rel_path,
                    status="error",
                    bytes_size=len(existing.encode("utf-8")) if existing is not None else 0,
                    max_bytes=target.max_bytes,
                )
            )
            continue

        byte_len = len(desired.encode("utf-8"))
        if target.max_bytes is not None and byte_len > target.max_bytes:
            report.errors.append(
                f"{target.rel_path}: {byte_len:,} bytes exceeds max rule size of "
                f"{target.max_bytes:,} bytes"
            )
            report.results.append(
                FileSyncResult(
                    rel_path=target.rel_path,
                    status="error",
                    bytes_size=byte_len,
                    max_bytes=target.max_bytes,
                )
            )
            continue

        if existing == desired:
            report.results.append(
                FileSyncResult(
                    rel_path=target.rel_path,
                    status="unchanged",
                    bytes_size=byte_len,
                    max_bytes=target.max_bytes,
                )
            )
            continue

        if check:
            report.results.append(
                FileSyncResult(
                    rel_path=target.rel_path,
                    status="drift",
                    bytes_size=byte_len,
                    max_bytes=target.max_bytes,
                )
            )
            continue

        status = "updated" if existed else "created"
        if not dry_run:
            root.mkdir(parents=True, exist_ok=True)
            abs_path = assert_contained_path(root / target.rel_path, root, allow_symlinks=False)
            _atomic_write_bytes(abs_path, desired.encode("utf-8"))
        report.results.append(
            FileSyncResult(
                rel_path=target.rel_path,
                status=status,
                bytes_size=byte_len,
                max_bytes=target.max_bytes,
            )
        )

    return report


_EMPTY_FM_ONLY_RE = re.compile(r"\A---\r?\n---[ \t]*(?:\r?\n|\Z)")
_FM_ONLY_RE = re.compile(r"\A---\r?\n.*?\r?\n---[ \t]*(?:\r?\n|\Z)", re.DOTALL)


def _is_frontmatter_only(text: str) -> bool:
    """Return True if `text` consists solely of leading YAML frontmatter with no body content."""
    match = _EMPTY_FM_ONLY_RE.match(text) or _FM_ONLY_RE.match(text)
    return match is not None and text[match.end() :].strip() == ""


def uninstall_repo(
    repo_root: Path,
    *,
    remove_config: bool = False,
    dry_run: bool = False,
) -> list[SyncAction]:
    """Remove stewardkit managed blocks from repo targets (and optionally `.stewardkit.toml`).

    Preserves all unmanaged user content, line endings, and POSIX modes. Deletes files that
    become empty after stripping the managed block (including kit-only Copilot instruction
    files that retain only YAML frontmatter). Never follows or modifies symlinks.
    """
    root = resolve_path_strict_cycles(Path(repo_root).expanduser())
    if not root.exists() or not root.is_dir():
        raise ConfigError(f"repository directory does not exist: {root}")
    cfg_candidate = root / CONFIG_FILENAME
    if cfg_candidate.exists() or cfg_candidate.is_symlink():
        cfg = load_config(root, include_local=False, include_user=False)
    else:
        cfg = WorkflowConfig()

    targets = repo_targets(cfg)

    # Pre-validate containment and reject symlinks across all targets (and config) before any I/O.
    for target in targets:
        assert_contained_path(root / target.rel_path, root, allow_symlinks=False)
    if remove_config:
        assert_contained_path(root / CONFIG_FILENAME, root, allow_symlinks=False)

    planned: list[tuple[SyncAction, str, Path | None, bytes | None]] = []

    for target in targets:
        abs_path = assert_contained_path(root / target.rel_path, root, allow_symlinks=False)
        if not abs_path.exists():
            planned.append((SyncAction(target.rel_path, "skip", 0), "skip", None, None))
            continue
        if not abs_path.is_file():
            raise ConfigError(f"managed target path is not a regular file: {abs_path}")

        existing = _read_utf8_file(abs_path)
        remaining, removed = remove_managed_block(existing, path_label=target.rel_path)
        if not removed:
            planned.append(
                (
                    SyncAction(target.rel_path, "skip", len(existing.encode("utf-8"))),
                    "skip",
                    None,
                    None,
                )
            )
            continue

        if target.kind == "copilot_instructions" and remaining and _is_frontmatter_only(remaining):
            remaining = ""

        if remaining == "":
            planned.append((SyncAction(target.rel_path, "removed", 0), "delete", abs_path, None))
        else:
            encoded = remaining.encode("utf-8")
            planned.append(
                (SyncAction(target.rel_path, "updated", len(encoded)), "write", abs_path, encoded)
            )

    if remove_config:
        cfg_abs = assert_contained_path(root / CONFIG_FILENAME, root, allow_symlinks=False)
        if cfg_abs.exists():
            if not cfg_abs.is_file():
                raise ConfigError(f"config path is not a regular file: {cfg_abs}")
            planned.append((SyncAction(CONFIG_FILENAME, "removed", 0), "delete", cfg_abs, None))
        else:
            planned.append((SyncAction(CONFIG_FILENAME, "skip", 0), "skip", None, None))

    if not dry_run:
        for _action, op, op_path, op_bytes in planned:
            if op == "delete" and op_path is not None:
                op_path.unlink()
            elif op == "write" and op_path is not None and op_bytes is not None:
                _atomic_write_bytes(op_path, op_bytes)

    return [action for action, _op, _p, _b in planned]


def _gitignore_has_entry(text: str, entry: str) -> bool:
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped in {entry, f"/{entry}", f"./{entry}"}:
            return True
    return False


def _update_gitignore_file(root: Path, *, dry_run: bool) -> str:
    """Idempotently append `.stewardkit.local.toml` to `<root>/.gitignore`."""
    gi_path = (
        assert_contained_path(root / ".gitignore", root, allow_symlinks=False)
        if root.exists()
        else (root / ".gitignore")
    )
    if gi_path.exists():
        if not gi_path.is_file():
            raise ConfigError(f".gitignore must be a regular file: {gi_path}")
        existing = _read_utf8_file(gi_path)
        if _gitignore_has_entry(existing, LOCAL_CONFIG_FILENAME):
            return "unchanged"
        eol = "\r\n" if "\r\n" in existing else "\n"
        if existing == "":
            updated = f"{LOCAL_CONFIG_FILENAME}{eol}"
        elif existing.endswith(("\r\n", "\n")):
            updated = f"{existing}{LOCAL_CONFIG_FILENAME}{eol}"
        else:
            updated = f"{existing}{eol}{LOCAL_CONFIG_FILENAME}{eol}"
        if not dry_run:
            gi_path = assert_contained_path(root / ".gitignore", root, allow_symlinks=False)
            _atomic_write_bytes(gi_path, updated.encode("utf-8"))
        return "updated"

    if not dry_run:
        root.mkdir(parents=True, exist_ok=True)
        gi_path = assert_contained_path(root / ".gitignore", root, allow_symlinks=False)
        _atomic_write_bytes(gi_path, f"{LOCAL_CONFIG_FILENAME}\n".encode("utf-8"))
    return "created"


_GITATTRIBUTES_FORBIDDEN_CHARS: frozenset[str] = frozenset(
    ("\r", "\n", "\x00", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")
)
_ASCII_HSPACE_SPLIT_RE = re.compile(r"[ \t]+")


def _format_gitattributes_pattern(pattern: str) -> str:
    """Format a `.gitattributes` path pattern per `gitattributes(5)` rules."""
    if any(ch in _GITATTRIBUTES_FORBIDDEN_CHARS for ch in pattern):
        raise ConfigError(
            f".gitattributes pattern must not contain newline, line-separator, or NUL characters (got {pattern!r})"
        )
    if pattern.startswith("!"):
        # gitattributes(5) forbids unanchored leading `!` even inside double quotes.
        pattern = f"/{pattern}"
    needs_quote = (
        pattern.startswith("#")
        or '"' in pattern
        or "\\" in pattern
        or any(ch.isspace() for ch in pattern)
    )
    if not needs_quote:
        return pattern
    escaped = pattern.replace("\\", "\\\\").replace('"', '\\"').replace("\t", "\\t")
    return f'"{escaped}"'


def _normalize_gitattributes_pattern(pattern: str) -> str:
    if pattern.startswith("./"):
        return pattern[2:]
    if pattern.startswith("/"):
        return pattern[1:]
    return pattern


def _parse_gitattributes_line(raw_line: str) -> tuple[str, list[str]] | None:
    """Parse one non-comment `.gitattributes` line into `(pattern, attributes)`."""
    stripped = raw_line.strip(" \t\r")
    if not stripped or stripped.startswith("#"):
        return None
    if stripped.startswith('"'):
        i = 1
        n = len(stripped)
        buf = bytearray()
        closed = False
        esc_map = {
            "\\": ord("\\"),
            '"': ord('"'),
            "t": ord("\t"),
            "n": ord("\n"),
            "r": ord("\r"),
        }
        while i < n:
            ch = stripped[i]
            if ch == '"':
                closed = True
                i += 1
                break
            if ch == "\\" and i + 1 < n:
                nxt = stripped[i + 1]
                if nxt in "01234567":
                    end = i + 2
                    while end < n and end < i + 4 and stripped[end] in "01234567":
                        end += 1
                    val = int(stripped[i + 1 : end], 8)
                    if val > 255:
                        return None
                    buf.append(val)
                    i = end
                    continue
                if nxt in esc_map:
                    buf.append(esc_map[nxt])
                else:
                    buf.extend(nxt.encode("utf-8"))
                i += 2
                continue
            buf.extend(ch.encode("utf-8"))
            i += 1
        if not closed or i >= n or stripped[i] not in {" ", "\t"}:
            return None
        try:
            decoded = buf.decode("utf-8")
        except UnicodeDecodeError:
            return None
        attrs_part = stripped[i:].strip(" \t")
        if not attrs_part:
            return None
        attrs = _ASCII_HSPACE_SPLIT_RE.split(attrs_part)
        return decoded, attrs

    tokens = _ASCII_HSPACE_SPLIT_RE.split(stripped)
    if len(tokens) < 2:
        return None
    return tokens[0], tokens[1:]


def _gitattributes_has_entry(text: str, pattern: str) -> bool:
    target = _normalize_gitattributes_pattern(pattern)
    for raw_line in text.split("\n"):
        parsed = _parse_gitattributes_line(raw_line.rstrip("\r"))
        if parsed is None:
            continue
        line_pattern, attrs = parsed
        if _normalize_gitattributes_pattern(line_pattern) == target:
            if any(
                tok in {"merge", "-merge", "!merge"} or tok.startswith("merge=")
                for tok in attrs
            ):
                return True
    return False


def _update_gitattributes_file(root: Path, nits_dir: str, *, dry_run: bool) -> str:
    """Idempotently add `<nits_dir>/*.md merge=union` to `<root>/.gitattributes`."""
    if not nits_dir:
        return "skipped"
    pattern = f"{nits_dir}/*.md"
    entry = f"{_format_gitattributes_pattern(pattern)} merge=union"
    ga_path = (
        assert_contained_path(root / ".gitattributes", root, allow_symlinks=False)
        if root.exists()
        else (root / ".gitattributes")
    )
    if ga_path.exists():
        if not ga_path.is_file():
            raise ConfigError(f".gitattributes must be a regular file: {ga_path}")
        existing = _read_utf8_file(ga_path)
        if _gitattributes_has_entry(existing, pattern):
            return "unchanged"
        eol = "\r\n" if "\r\n" in existing else "\n"
        if existing == "":
            updated = f"{entry}{eol}"
        elif existing.endswith(("\r\n", "\n")):
            updated = f"{existing}{entry}{eol}"
        else:
            updated = f"{existing}{eol}{entry}{eol}"
        if not dry_run:
            ga_path = assert_contained_path(root / ".gitattributes", root, allow_symlinks=False)
            _atomic_write_bytes(ga_path, updated.encode("utf-8"))
        return "updated"

    if not dry_run:
        root.mkdir(parents=True, exist_ok=True)
        ga_path = assert_contained_path(root / ".gitattributes", root, allow_symlinks=False)
        _atomic_write_bytes(ga_path, f"{entry}\n".encode("utf-8"))
    return "created"


def _resolve_scaffold_target(root: Path, rel_doc: str) -> str:
    """Resolve a configured doc path to a concrete file path, handling directory docs."""
    if root.exists():
        abs_doc = assert_contained_path(root / rel_doc, root, allow_symlinks=False)
        if abs_doc.is_dir():
            return f"{rel_doc}/README.md"
        if not rel_doc.lower().endswith(".md"):
            if abs_doc.is_file():
                raise ConfigError(
                    f"configured directory doc path exists as a regular file: {rel_doc}"
                )
            return f"{rel_doc}/README.md"
    elif not rel_doc.lower().endswith(".md"):
        return f"{rel_doc}/README.md"
    return rel_doc


def init_repo(
    repo_root: Path,
    harnesses: Sequence[str] | str | None = None,
    antigravity_file: str = "AGENTS.md",
    junie_legacy_guidelines: bool = False,
    copilot_apply_to: str = "**",
    recommended_specialist_catalog: str = DEFAULT_SPECIALIST_CATALOG,
    profile: str = "standard",
    orchestration_mode: str | None = None,
    require_specialist_skills: bool | None = None,
    delivery_mode: str | None = None,
    require_tests_doc_parity: bool | None = None,
    real_cases_only: bool | None = None,
    security_audit: bool = True,
    performance_audit: bool = True,
    default_branch: str = "main",
    merge_strategy: str = "no-ff",
    min_free_disk_gb: float = 5.0,
    disk_check_path: str = "",
    timezone: str = "local",
    clock_format: str = "12h",
    nits_dir: str | None = None,
    test_roots: Sequence[str] | None = None,
    scaffold_docs: bool = False,
    dry_run: bool = False,
    force: bool = False,
    full: bool = False,
    update_gitignore: bool = False,
    update_gitattributes: bool = False,
    team: bool = False,
    docs_intent: str | None = None,
    docs_how_it_works: str | None = None,
    docs_tests: str | None = None,
    docs_findings: str | None = None,
    scaffold_ci: bool = False,
) -> SyncReport:
    """Initialize `.stewardkit.toml`, optional starter docs, and managed harness rule files."""
    root = resolve_path_strict_cycles(Path(repo_root).expanduser())
    base = default_config_for_profile(profile)
    default_intent = "docs/decisions" if team else DocsConfig.intent
    default_how_it_works = "docs/architecture" if team else DocsConfig.how_it_works
    default_tests = "docs/tests" if team else DocsConfig.tests
    default_findings = "" if team else DocsConfig.findings
    default_delivery_mode = "pull-request" if team else base.git.delivery_mode
    docs_cfg = DocsConfig(
        intent=default_intent if docs_intent is None else docs_intent,
        how_it_works=(
            default_how_it_works if docs_how_it_works is None else docs_how_it_works
        ),
        tests=default_tests if docs_tests is None else docs_tests,
        findings=default_findings if docs_findings is None else docs_findings,
        nits_dir=DocsConfig.nits_dir if nits_dir is None else nits_dir,
        timezone=timezone,
        clock_format=clock_format,
    )
    exempt_files: list[str] = []
    if docs_cfg.findings:
        exempt_files.append(docs_cfg.findings)
    if docs_cfg.nits_dir:
        exempt_files.append(docs_cfg.nits_dir)
    cfg = WorkflowConfig(
        profile=base.profile,
        orchestration_mode=(
            base.orchestration_mode if orchestration_mode is None else orchestration_mode
        ),
        require_specialist_skills=(
            base.require_specialist_skills
            if require_specialist_skills is None
            else require_specialist_skills
        ),
        harnesses=_normalize_harnesses(harnesses),
        antigravity_file=antigravity_file,
        junie_legacy_guidelines=junie_legacy_guidelines,
        copilot_apply_to=copilot_apply_to,
        skills_mode="global",
        recommended_specialist_catalog=recommended_specialist_catalog,
        git=GitConfig(
            default_branch=default_branch,
            delivery_mode=(
                default_delivery_mode if delivery_mode is None else delivery_mode
            ),
            merge_strategy=merge_strategy,
        ),
        hygiene=HygieneConfig(
            min_free_disk_gb=min_free_disk_gb,
            disk_check_path=disk_check_path,
            max_followups_before_checkin=base.hygiene.max_followups_before_checkin,
            allow_overnight_loops=base.hygiene.allow_overnight_loops,
        ),
        bar=BarConfig(
            real_cases_only=(
                base.bar.real_cases_only if real_cases_only is None else real_cases_only
            ),
            no_test_figures_in_docs=base.bar.no_test_figures_in_docs,
            require_tests_doc_parity=(
                base.bar.require_tests_doc_parity
                if require_tests_doc_parity is None
                else require_tests_doc_parity
            ),
            security_audit=security_audit,
            performance_audit=performance_audit,
            protected_files=[docs_cfg.intent],
            exempt_review_files=exempt_files,
        ),
        docs=docs_cfg,
        tests=TestsConfig(roots=list(test_roots) if test_roots else ["tests"]),
    )

    scaffolds: list[tuple[str, str]] = []
    if scaffold_docs:
        scaffolds.append((_resolve_scaffold_target(root, cfg.docs.intent), render_intent_scaffold()))
        scaffolds.append(
            (_resolve_scaffold_target(root, cfg.docs.how_it_works), render_how_it_works_scaffold())
        )
        if cfg.bar.require_tests_doc_parity:
            scaffolds.append(
                (_resolve_scaffold_target(root, cfg.docs.tests), render_tests_scaffold(cfg))
            )
        if cfg.profile != "light":
            if cfg.docs.findings:
                findings_target = _resolve_scaffold_target(root, cfg.docs.findings)
                findings_content = (
                    render_findings_dir_readme(cfg)
                    if findings_target != cfg.docs.findings
                    else render_findings_scaffold(cfg)
                )
                scaffolds.append((findings_target, findings_content))
            if cfg.docs.nits_dir:
                scaffolds.append((f"{cfg.docs.nits_dir}/README.md", scaffold_nits_readme(cfg)))

    if scaffold_ci:
        validate_workflow_branch(cfg.git.default_branch)

    if root.exists():
        cfg_file = assert_contained_path(root / CONFIG_FILENAME, root, allow_symlinks=False)
        if (cfg_file.exists() or cfg_file.is_symlink()) and not force:
            raise ConfigError(
                f"{CONFIG_FILENAME} already exists in {root}; "
                "edit it and run `stewardkit sync`, or pass `--force` to overwrite."
            )
        for rel_doc, _content in scaffolds:
            assert_contained_path(root / rel_doc, root, allow_symlinks=False)
        if scaffold_ci:
            run_scaffold_ci(
                root,
                with_check_bar=False,
                with_sync_nits=False,
                force=force,
                dry_run=True,
                cfg=cfg,
            )
        for target in repo_targets(cfg):
            target_abs = assert_contained_path(root / target.rel_path, root, allow_symlinks=False)
            if target_abs.exists() and not target_abs.is_file():
                raise ConfigError(
                    f"managed target path is not a regular file: {target.rel_path}"
                )
        if update_gitignore:
            gi_abs = assert_contained_path(root / ".gitignore", root, allow_symlinks=False)
            if gi_abs.exists():
                if not gi_abs.is_file():
                    raise ConfigError(f".gitignore must be a regular file: {gi_abs}")
                _read_utf8_file(gi_abs)
        if update_gitattributes and cfg.docs.nits_dir:
            ga_abs = assert_contained_path(root / ".gitattributes", root, allow_symlinks=False)
            if ga_abs.exists():
                if not ga_abs.is_file():
                    raise ConfigError(f".gitattributes must be a regular file: {ga_abs}")
                _read_utf8_file(ga_abs)

    if not dry_run:
        root.mkdir(parents=True, exist_ok=True)
        write_config(root, cfg, full=full)

    scaffolded: list[str] = []
    if scaffold_docs:
        for rel_doc, content in scaffolds:
            abs_doc = (
                assert_contained_path(root / rel_doc, root, allow_symlinks=False)
                if root.exists()
                else (root / rel_doc)
            )
            if not abs_doc.exists():
                if not dry_run:
                    abs_doc = assert_contained_path(root / rel_doc, root, allow_symlinks=False)
                    _atomic_write_text(abs_doc, content)
                scaffolded.append(rel_doc)

    if scaffold_ci:
        ci_report = run_scaffold_ci(
            root,
            with_check_bar=False,
            with_sync_nits=False,
            force=force,
            dry_run=dry_run,
            cfg=cfg,
        )
        for action in ci_report.actions:
            if action.status in {"created", "updated"}:
                scaffolded.append(action.rel_path)

    gitignore_status: str | None = None
    if update_gitignore:
        gitignore_status = _update_gitignore_file(root, dry_run=dry_run)

    gitattributes_status: str | None = None
    if update_gitattributes:
        gitattributes_status = _update_gitattributes_file(
            root, cfg.docs.nits_dir, dry_run=dry_run
        )

    report = sync_repo(root, check=False, dry_run=dry_run, cfg=cfg)
    report.scaffolded = scaffolded
    report.gitignore_status = gitignore_status
    report.gitattributes_status = gitattributes_status
    return report


__all__ = [
    "CONFIG_FILENAME",
    "FileSyncResult",
    "InstallAction",
    "MANAGED_SKILL_NAMES",
    "SyncAction",
    "SyncReport",
    "backfill_harnesses_config",
    "find_kit_root",
    "init_repo",
    "install_global",
    "sync_repo",
    "uninstall_repo",
]
