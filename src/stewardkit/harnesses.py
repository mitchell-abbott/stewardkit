"""Declarative specifications for supported AI coding harnesses."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import os
from pathlib import Path
import sys

from stewardkit.config import (
    WorkflowConfig,
    _is_contained_in_home,
    _is_truly_absolute_env_path,
    resolve_path_strict_cycles,
)

KIT_PLUGIN_NAME: str = "stewardkit"

ANTIGRAVITY_PLUGIN_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "description",
        "displayName",
        "version",
        "logo",
        "suggestedPrompts",
        "author",
        "homepage",
        "repository",
        "disabled",
    }
)
ANTIGRAVITY_MAX_RULE_BYTES: int = 24_000
ANTIGRAVITY_MAX_SUGGESTED_PROMPTS: int = 3
CLAUDE_PLUGIN_REQUIRED_KEYS: frozenset[str] = frozenset({"name"})


@dataclass(frozen=True)
class HarnessSpec:
    """Declarative global and repo layout metadata for a coding harness."""

    id: str
    display_name: str
    global_kind: str  # "plugin" or "skills"
    global_dir_rel: str
    global_alt_dir_rel: str | None = None
    global_rules_rel: str | None = None
    max_rule_bytes: int | None = None
    specialist_skills_rel: str | None = None


@dataclass(frozen=True)
class ResolvedHarnessPaths:
    """Resolved OS-aware global directories and rule file path for a harness."""

    global_dir: Path
    global_alt_dir: Path | None = None
    global_rules_path: Path | None = None
    specialist_skill_dirs: tuple[Path, ...] = ()


HARNESS_SPECS: dict[str, HarnessSpec] = {
    "antigravity": HarnessSpec(
        id="antigravity",
        display_name="Antigravity",
        global_kind="plugin",
        global_dir_rel=".gemini/config/plugins/stewardkit",
        global_alt_dir_rel=None,
        global_rules_rel=None,
        max_rule_bytes=ANTIGRAVITY_MAX_RULE_BYTES,
        specialist_skills_rel=".gemini/config/skills",
    ),
    "claude": HarnessSpec(
        id="claude",
        display_name="Claude Code",
        global_kind="skills",
        global_dir_rel=".claude/skills",
        global_alt_dir_rel=None,
        global_rules_rel=".claude/CLAUDE.md",
        max_rule_bytes=None,
    ),
    "codex": HarnessSpec(
        id="codex",
        display_name="OpenAI Codex",
        global_kind="skills",
        global_dir_rel=".agents/skills",
        global_alt_dir_rel=".codex/skills",
        global_rules_rel=".codex/AGENTS.md",
        max_rule_bytes=None,
    ),
    "copilot": HarnessSpec(
        id="copilot",
        display_name="GitHub Copilot",
        global_kind="skills",
        global_dir_rel=".copilot/skills",
        global_alt_dir_rel=None,
        global_rules_rel=None,
        max_rule_bytes=None,
    ),
    "junie": HarnessSpec(
        id="junie",
        display_name="JetBrains Junie",
        global_kind="skills",
        global_dir_rel=".junie/skills",
        global_alt_dir_rel=None,
        global_rules_rel=".junie/AGENTS.md",
        max_rule_bytes=None,
    ),
    "opencode": HarnessSpec(
        id="opencode",
        display_name="OpenCode",
        global_kind="skills",
        global_dir_rel=".config/opencode/skills",
        global_alt_dir_rel=None,
        global_rules_rel=".config/opencode/AGENTS.md",
        max_rule_bytes=None,
    ),
    "pi": HarnessSpec(
        id="pi",
        display_name="Pi Coding Agent",
        global_kind="skills",
        global_dir_rel=".pi/agent/skills",
        global_alt_dir_rel=None,
        global_rules_rel=".pi/agent/AGENTS.md",
        max_rule_bytes=None,
    ),
    "qwen": HarnessSpec(
        id="qwen",
        display_name="Qwen Code",
        global_kind="skills",
        global_dir_rel=".qwen/skills",
        global_alt_dir_rel=None,
        global_rules_rel=".qwen/QWEN.md",
        max_rule_bytes=None,
    ),
    "deepseek": HarnessSpec(
        id="deepseek",
        display_name="DeepSeek Harness",
        global_kind="skills",
        global_dir_rel=".dsh/skills",
        global_alt_dir_rel=None,
        global_rules_rel=".dsh/AGENTS.md",
        max_rule_bytes=None,
    ),
    "goose": HarnessSpec(
        id="goose",
        display_name="Goose",
        global_kind="skills",
        global_dir_rel=".config/goose/skills",
        global_alt_dir_rel=None,
        global_rules_rel=".config/goose/AGENTS.md",
        max_rule_bytes=None,
    ),
    "hermes": HarnessSpec(
        id="hermes",
        display_name="Hermes Agent",
        global_kind="skills",
        global_dir_rel=".hermes/skills",
        global_alt_dir_rel=None,
        global_rules_rel=".hermes/SOUL.md",
        max_rule_bytes=None,
    ),
    "cursor": HarnessSpec(
        id="cursor",
        display_name="Cursor",
        global_kind="skills",
        global_dir_rel=".cursor/skills",
        global_alt_dir_rel=None,
        global_rules_rel=None,
        max_rule_bytes=None,
    ),
    "windsurf": HarnessSpec(
        id="windsurf",
        display_name="Windsurf",
        global_kind="skills",
        global_dir_rel=".codeium/windsurf/skills",
        global_alt_dir_rel=".windsurf/skills",
        global_rules_rel=".codeium/windsurf/memories/global_rules.md",
        max_rule_bytes=None,
    ),
    "gemini": HarnessSpec(
        id="gemini",
        display_name="Gemini CLI",
        global_kind="skills",
        global_dir_rel=".gemini/skills",
        global_alt_dir_rel=None,
        global_rules_rel=".gemini/GEMINI.md",
        max_rule_bytes=None,
    ),
    "cline": HarnessSpec(
        id="cline",
        display_name="Cline",
        global_kind="skills",
        global_dir_rel=".cline/skills",
        global_alt_dir_rel=None,
        global_rules_rel=None,
        max_rule_bytes=None,
    ),
    "roo": HarnessSpec(
        id="roo",
        display_name="Roo Code",
        global_kind="skills",
        global_dir_rel=".roo/skills",
        global_alt_dir_rel=None,
        global_rules_rel=".roo/rules/stewardkit.md",
        max_rule_bytes=None,
    ),
    "amp": HarnessSpec(
        id="amp",
        display_name="Amp",
        global_kind="skills",
        global_dir_rel=".config/amp/skills",
        global_alt_dir_rel=None,
        global_rules_rel=".config/amp/AGENTS.md",
        max_rule_bytes=None,
    ),
    "kiro": HarnessSpec(
        id="kiro",
        display_name="Kiro",
        global_kind="skills",
        global_dir_rel=".kiro/skills",
        global_alt_dir_rel=None,
        global_rules_rel=".kiro/steering/stewardkit.md",
        max_rule_bytes=None,
    ),
    "factory": HarnessSpec(
        id="factory",
        display_name="Factory Droid",
        global_kind="skills",
        global_dir_rel=".factory/skills",
        global_alt_dir_rel=None,
        global_rules_rel=".factory/AGENTS.md",
        max_rule_bytes=None,
    ),
}


def resolve_harness_paths(
    spec: HarnessSpec | str,
    *,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> ResolvedHarnessPaths:
    """Resolve OS-aware global directories and rule path for a harness.

    - For `opencode`, `goose`, and `amp`:
      - On POSIX (`platform != "win32"`): honors `$XDG_CONFIG_HOME` when set and absolute,
        otherwise falls back to `home / ".config" / <harness>`.
      - On Windows (`platform == "win32"`): honors `%APPDATA%` (`%APPDATA%/opencode` for
        OpenCode, `%APPDATA%/Block/goose/config` for Goose, and `%APPDATA%/amp` for Amp),
        falling back to `home / ".config" / <harness>`.
      - When a custom `home` override is passed and `env is None`, ambient host
        `$XDG_CONFIG_HOME` / `%APPDATA%` values outside `home` are ignored so
        sandboxed `--home` installs and checks never escape `home`.
    - For `hermes`:
      - Honors `$HERMES_HOME` when set and truly absolute (POSIX or Windows), otherwise
        falls back to `home / ".hermes"`, resolving `<base>/skills` and `<base>/SOUL.md`.
      - When a custom `home` override is passed and `env is None`, ambient host
        `$HERMES_HOME` values outside `home` are ignored so sandboxed `--home` installs
        and checks never escape `home`.
    - All other harnesses resolve relative to `home`.
    """
    resolved_spec = HARNESS_SPECS[spec] if isinstance(spec, str) else spec
    plat = platform if platform is not None else sys.platform
    real_home = resolve_path_strict_cycles(Path.home().expanduser())
    home_path = (
        resolve_path_strict_cycles(Path(home).expanduser()) if home is not None else real_home
    )
    custom_home = home is not None and home_path != real_home
    environ = env if env is not None else os.environ

    if resolved_spec.id in {"opencode", "goose", "amp"}:
        if plat == "win32":
            appdata = environ.get("APPDATA", "").strip()
            use_appdata = _is_truly_absolute_env_path(appdata)
            if use_appdata and env is None and custom_home:
                if not _is_contained_in_home(appdata, home_path):
                    use_appdata = False
            if use_appdata:
                if resolved_spec.id == "goose":
                    base = Path(appdata) / "Block" / "goose" / "config"
                else:
                    base = Path(appdata) / resolved_spec.id
            else:
                base = home_path / ".config" / resolved_spec.id
        else:
            xdg = environ.get("XDG_CONFIG_HOME", "").strip()
            use_xdg = bool(xdg) and "\x00" not in xdg and Path(xdg).is_absolute()
            if use_xdg and env is None and custom_home:
                if not _is_contained_in_home(xdg, home_path):
                    use_xdg = False
            if use_xdg:
                base = Path(xdg) / resolved_spec.id
            else:
                base = home_path / ".config" / resolved_spec.id

        global_dir = base / "skills"
        global_rules_path = base / "AGENTS.md"
        return ResolvedHarnessPaths(
            global_dir=global_dir,
            global_alt_dir=None,
            global_rules_path=global_rules_path,
            specialist_skill_dirs=(global_dir,),
        )

    if resolved_spec.id == "hermes":
        hermes_home = environ.get("HERMES_HOME", "").strip()
        if plat == "win32":
            use_hermes_home = _is_truly_absolute_env_path(hermes_home)
        else:
            use_hermes_home = (
                bool(hermes_home) and "\x00" not in hermes_home and Path(hermes_home).is_absolute()
            )
        if use_hermes_home and env is None and custom_home:
            if not _is_contained_in_home(hermes_home, home_path):
                use_hermes_home = False
        base = Path(hermes_home) if use_hermes_home else home_path / ".hermes"
        global_dir = base / "skills"
        global_rules_path = base / "SOUL.md"
        return ResolvedHarnessPaths(
            global_dir=global_dir,
            global_alt_dir=None,
            global_rules_path=global_rules_path,
            specialist_skill_dirs=(global_dir,),
        )

    global_dir = home_path / resolved_spec.global_dir_rel
    global_alt_dir = (
        home_path / resolved_spec.global_alt_dir_rel
        if resolved_spec.global_alt_dir_rel is not None
        else None
    )
    global_rules_path = (
        home_path / resolved_spec.global_rules_rel
        if resolved_spec.global_rules_rel is not None
        else None
    )
    if resolved_spec.specialist_skills_rel is not None:
        specialist_dirs: tuple[Path, ...] = (home_path / resolved_spec.specialist_skills_rel,)
    elif global_alt_dir is not None:
        specialist_dirs = (global_dir, global_alt_dir)
    else:
        specialist_dirs = (global_dir,)

    return ResolvedHarnessPaths(
        global_dir=global_dir,
        global_alt_dir=global_alt_dir,
        global_rules_path=global_rules_path,
        specialist_skill_dirs=specialist_dirs,
    )


def _dir_exists_safe(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def _file_exists_safe(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def _harness_root_dirs(
    spec: HarnessSpec,
    paths: ResolvedHarnessPaths,
) -> tuple[Path, ...]:
    """Return the root config directory (or directories) indicating `spec` is installed."""
    if spec.id == "antigravity":
        # global_dir is `<home>/.gemini/config/plugins/stewardkit`; require Antigravity-specific
        # subdirs so bare `~/.gemini` or Gemini-CLI-only files do not trigger Antigravity.
        gemini_root = paths.global_dir.parents[2]
        return (gemini_root / "config", gemini_root / "antigravity")
    if spec.id == "pi":
        # global_dir is `<home>/.pi/agent/skills`
        return (paths.global_dir.parents[1],)
    if paths.global_alt_dir is not None:
        return (paths.global_alt_dir.parent, paths.global_dir.parent)
    return (paths.global_dir.parent,)


def _is_harness_installed(spec: HarnessSpec, paths: ResolvedHarnessPaths) -> bool:
    """Return True if `spec` has on-disk markers indicating it is installed."""
    if spec.id == "gemini":
        gemini_root = paths.global_dir.parent
        return (
            _dir_exists_safe(gemini_root / "skills")
            or _dir_exists_safe(gemini_root / "extensions")
            or _file_exists_safe(gemini_root / "settings.json")
            or _file_exists_safe(gemini_root / "GEMINI.md")
        )
    return any(_dir_exists_safe(root_dir) for root_dir in _harness_root_dirs(spec, paths))


def detect_installed_harnesses(
    *,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
) -> list[str]:
    """Detect harnesses whose root config directory already exists on disk.

    Never creates any directories and returns harness IDs in canonical `HARNESS_SPECS` order.
    """
    detected: list[str] = []
    for harness_id, spec in HARNESS_SPECS.items():
        paths = resolve_harness_paths(spec, home=home, env=env, platform=platform)
        if _is_harness_installed(spec, paths):
            detected.append(harness_id)
    return detected


@dataclass(frozen=True)
class RepoTarget:
    """A managed instruction file inside a target repository."""

    rel_path: str
    kind: str  # "rules" or "copilot_instructions"
    harnesses: tuple[str, ...]
    max_bytes: int | None = None


def repo_targets(cfg: WorkflowConfig) -> list[RepoTarget]:
    """Compute the deduplicated, deterministically ordered repo targets for `cfg.harnesses`."""
    entries: dict[str, tuple[str, list[str], int | None]] = {}

    def _register(rel_path: str, kind: str, harness: str, max_bytes: int | None = None) -> None:
        if rel_path not in entries:
            entries[rel_path] = (kind, [harness], max_bytes)
            return
        existing_kind, harness_list, existing_max = entries[rel_path]
        if harness not in harness_list:
            harness_list.append(harness)
        if existing_max is None:
            merged_max = max_bytes
        elif max_bytes is None:
            merged_max = existing_max
        else:
            merged_max = min(existing_max, max_bytes)
        entries[rel_path] = (existing_kind, harness_list, merged_max)

    for harness in cfg.harnesses:
        if harness == "antigravity":
            _register(
                cfg.antigravity_file,
                "rules",
                "antigravity",
                max_bytes=ANTIGRAVITY_MAX_RULE_BYTES,
            )
        elif harness == "codex":
            _register("AGENTS.md", "rules", "codex")
        elif harness == "junie":
            _register("AGENTS.md", "rules", "junie")
            if cfg.junie_legacy_guidelines:
                _register(".junie/guidelines.md", "rules", "junie")
        elif harness == "claude":
            _register("CLAUDE.md", "rules", "claude")
        elif harness == "copilot":
            _register(".github/copilot-instructions.md", "rules", "copilot")
            _register(
                ".github/instructions/stewardkit.instructions.md",
                "copilot_instructions",
                "copilot",
            )
        elif harness == "gemini":
            _register("GEMINI.md", "rules", "gemini")
        elif harness in {
            "opencode",
            "pi",
            "qwen",
            "deepseek",
            "goose",
            "hermes",
            "cursor",
            "windsurf",
            "cline",
            "roo",
            "amp",
            "kiro",
            "factory",
        }:
            _register("AGENTS.md", "rules", harness)

    return [
        RepoTarget(
            rel_path=rel_path,
            kind=kind,
            harnesses=tuple(harness_list),
            max_bytes=max_bytes,
        )
        for rel_path, (kind, harness_list, max_bytes) in entries.items()
    ]
