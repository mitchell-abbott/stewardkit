"""Structured environment, manifest, sync, git, and test-parity diagnostics."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import fnmatch
import json
import math
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any

from stewardkit.config import (
    CONFIG_FILENAME,
    LOCAL_CONFIG_FILENAME,
    ConfigError,
    WorkflowConfig,
    _is_anchored_path,
    apply_local_overrides,
    assert_contained_path,
    load_config,
    load_user_config_data,
    normalize_blocked_staged_glob_pattern,
    resolve_path_strict_cycles,
    user_config_path,
    validate_local_config,
)
from stewardkit.harnesses import (
    ANTIGRAVITY_MAX_RULE_BYTES,
    ANTIGRAVITY_MAX_SUGGESTED_PROMPTS,
    ANTIGRAVITY_PLUGIN_ALLOWED_KEYS,
    CLAUDE_PLUGIN_REQUIRED_KEYS,
    HARNESS_SPECS,
    resolve_harness_paths,
)
from stewardkit.installer import MANAGED_SKILL_NAMES, _is_kit_root, find_kit_root, sync_repo
from stewardkit.nits import count_nits
from stewardkit.test_parity import (
    SUPPORTED_LANGUAGE_SUMMARY,
    check_tests_parity,
    find_unsupported_language_test_files,
)

NITS_ARCHIVE_WARN_THRESHOLD = 10


@dataclass(frozen=True)
class CheckResult:
    """Single diagnostic result returned by `run_doctor`."""

    name: str
    status: str  # "PASS", "WARN", "FAIL"
    detail: str


def _parse_frontmatter(text: str) -> dict[str, str] | None:
    """Parse simple YAML frontmatter (`---\\n...\\n---`) using pure stdlib."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None
    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return None

    data: dict[str, str] = {}
    current_key: str | None = None
    for raw in lines[1:end_idx]:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if (raw.startswith(" ") or raw.startswith("\t")) and current_key is not None:
            continuation = raw.strip()
            data[current_key] = (
                f"{data[current_key]} {continuation}".strip() if data[current_key] else continuation
            )
            continue
        if ":" not in raw:
            return None
        key, raw_val = raw.split(":", 1)
        key = key.strip()
        if not key:
            return None
        val = raw_val.strip()
        if val in {">", "|", ">-", "|-"}:
            data[key] = ""
            current_key = key
            continue
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {'"', "'"}:
            val = val[1:-1]
        data[key] = val
        current_key = key
    return data


def _check_python_version(version_info: tuple[int, ...] | None = None) -> CheckResult:
    vi = version_info if version_info is not None else tuple(sys.version_info[:3])
    label = ".".join(str(x) for x in vi[:3])
    if vi >= (3, 11):
        return CheckResult("python_version", "PASS", f"Python {label} (>= 3.11)")
    return CheckResult("python_version", "FAIL", f"Python {label} is below required 3.11")


def _check_disk_space(
    repo_root: Path,
    cfg: WorkflowConfig,
    min_free_gb_override: float | None = None,
    disk_usage_fn: Callable[[Path], Any] | None = None,
) -> CheckResult:
    if min_free_gb_override is not None:
        if isinstance(min_free_gb_override, bool) or not isinstance(
            min_free_gb_override, (int, float)
        ):
            return CheckResult(
                "disk_space",
                "FAIL",
                f"invalid min_free_disk_gb override: {min_free_gb_override!r} "
                "(must be a finite number >= 0)",
            )
        threshold = float(min_free_gb_override)
        if not math.isfinite(threshold) or threshold < 0:
            return CheckResult(
                "disk_space",
                "FAIL",
                f"invalid min_free_disk_gb override: {min_free_gb_override!r} "
                "(must be a finite number >= 0)",
            )
    else:
        threshold = cfg.hygiene.min_free_disk_gb
    if threshold == 0:
        return CheckResult(
            "disk_space",
            "PASS",
            "disk space threshold disabled (min_free_disk_gb = 0)",
        )

    configured_path = cfg.hygiene.disk_check_path
    if configured_path:
        is_trusted_override = (
            "hygiene.disk_check_path" in cfg.local_overrides
            or "hygiene.disk_check_path" in cfg.user_overrides
        )
        raw_p = Path(configured_path).expanduser()
        if not is_trusted_override:
            if (
                _is_anchored_path(configured_path)
                or _is_anchored_path(raw_p)
                or configured_path.startswith("~")
            ):
                return CheckResult(
                    "disk_space",
                    "WARN",
                    f"ignoring external hygiene.disk_check_path ({configured_path!r}) from shared "
                    f"{CONFIG_FILENAME}; set external host paths in {LOCAL_CONFIG_FILENAME}",
                )
            try:
                target = assert_contained_path(repo_root / raw_p, repo_root, allow_symlinks=False)
            except ConfigError:
                return CheckResult(
                    "disk_space",
                    "WARN",
                    f"ignoring external hygiene.disk_check_path ({configured_path!r}) from shared "
                    f"{CONFIG_FILENAME}; set external host paths in {LOCAL_CONFIG_FILENAME}",
                )
        else:
            target = raw_p if _is_anchored_path(raw_p) else (repo_root / raw_p)
        if not target.exists():
            return CheckResult(
                "disk_space",
                "FAIL",
                f"configured disk_check_path does not exist: {target}",
            )
    else:
        target = repo_root if repo_root.exists() else Path.cwd()

    usage_fn = disk_usage_fn if disk_usage_fn is not None else shutil.disk_usage
    try:
        usage = usage_fn(target)
    except OSError as exc:
        return CheckResult(
            "disk_space",
            "FAIL",
            f"unable to inspect disk space for {target}: {exc}",
        )
    free_gb = usage.free / (1024**3)
    loc = f" on {target}" if configured_path else ""
    if free_gb >= threshold:
        return CheckResult(
            "disk_space",
            "PASS",
            f"{free_gb:.1f} GB free{loc} (threshold {threshold:g} GB)",
        )
    return CheckResult(
        "disk_space",
        "FAIL",
        f"{free_gb:.1f} GB free{loc} is below required {threshold:g} GB",
    )


def validate_kit_manifests(kit_root: Path) -> list[str]:
    """Return a list of schema/manifest errors for a stewardkit root directory."""
    errors: list[str] = []

    # 1. Antigravity plugin.json
    plugin_json = kit_root / "plugin.json"
    if not plugin_json.is_file():
        errors.append("missing plugin.json")
    else:
        try:
            data = json.loads(plugin_json.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            errors.append(f"invalid plugin.json: {exc}")
            data = None
        if isinstance(data, dict):
            unknown = sorted(set(data) - ANTIGRAVITY_PLUGIN_ALLOWED_KEYS)
            if unknown:
                errors.append(f"plugin.json has disallowed key(s): {', '.join(unknown)}")
            if not isinstance(data.get("name"), str) or not data["name"].strip():
                errors.append("plugin.json missing non-empty 'name'")
            if not isinstance(data.get("description"), str) or not data["description"].strip():
                errors.append("plugin.json missing non-empty 'description'")
            if "suggestedPrompts" in data:
                prompts = data["suggestedPrompts"]
                if not isinstance(prompts, list):
                    errors.append("plugin.json 'suggestedPrompts' must be a list")
                elif len(prompts) > ANTIGRAVITY_MAX_SUGGESTED_PROMPTS:
                    errors.append(
                        f"plugin.json has {len(prompts)} suggestedPrompts "
                        f"(max {ANTIGRAVITY_MAX_SUGGESTED_PROMPTS})"
                    )
        elif data is not None:
            errors.append("plugin.json must be a JSON object")

    # 2. Claude .claude-plugin/plugin.json
    claude_json = kit_root / ".claude-plugin" / "plugin.json"
    if not claude_json.is_file():
        errors.append("missing .claude-plugin/plugin.json")
    else:
        try:
            cdata = json.loads(claude_json.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            errors.append(f"invalid .claude-plugin/plugin.json: {exc}")
            cdata = None
        if isinstance(cdata, dict):
            for key in sorted(CLAUDE_PLUGIN_REQUIRED_KEYS):
                val = cdata.get(key)
                if not isinstance(val, str) or not val.strip():
                    errors.append(f".claude-plugin/plugin.json missing non-empty '{key}'")

            skills_val = cdata.get("skills")
            if skills_val is None:
                errors.append(".claude-plugin/plugin.json missing 'skills'")
            else:
                skill_entries: list[str] = []
                if isinstance(skills_val, str):
                    if not skills_val.strip():
                        errors.append(
                            ".claude-plugin/plugin.json 'skills' must be a non-empty string "
                            "or list of non-empty strings"
                        )
                    else:
                        skill_entries.append(skills_val.strip())
                elif isinstance(skills_val, list):
                    if not skills_val or any(
                        not isinstance(item, str) or not item.strip() for item in skills_val
                    ):
                        errors.append(
                            ".claude-plugin/plugin.json 'skills' must be a non-empty string "
                            "or list of non-empty strings"
                        )
                    else:
                        skill_entries.extend(item.strip() for item in skills_val)
                else:
                    errors.append(
                        ".claude-plugin/plugin.json 'skills' must be a non-empty string "
                        "or list of non-empty strings"
                    )

                resolved_kit = resolve_path_strict_cycles(kit_root)
                for entry in skill_entries:
                    p = Path(entry)
                    if _is_anchored_path(entry) or _is_anchored_path(p):
                        errors.append(
                            f".claude-plugin/plugin.json 'skills' path must be relative: {entry!r}"
                        )
                        continue
                    try:
                        resolved_entry = resolve_path_strict_cycles(resolved_kit / p)
                    except (OSError, RuntimeError) as exc:
                        errors.append(
                            f".claude-plugin/plugin.json 'skills' path cannot be resolved "
                            f"({entry!r}): {exc}"
                        )
                        continue
                    if not resolved_entry.is_relative_to(resolved_kit):
                        errors.append(
                            f".claude-plugin/plugin.json 'skills' path escapes kit root: {entry!r}"
                        )
                    elif not resolved_entry.exists():
                        errors.append(
                            f".claude-plugin/plugin.json 'skills' path does not exist: {entry!r}"
                        )
        elif cdata is not None:
            errors.append(".claude-plugin/plugin.json must be a JSON object")

    # 3. Bundled rules/AGENTS.md (no YAML frontmatter, <= 24,000 bytes)
    rules_file = kit_root / "rules" / "AGENTS.md"
    if not rules_file.is_file():
        errors.append("missing rules/AGENTS.md")
    else:
        try:
            raw_bytes = rules_file.read_bytes()
        except OSError as exc:
            errors.append(f"unreadable rules/AGENTS.md: {exc}")
        else:
            if len(raw_bytes) > ANTIGRAVITY_MAX_RULE_BYTES:
                errors.append(
                    f"rules/AGENTS.md is {len(raw_bytes):,} bytes "
                    f"(exceeds max rule size of {ANTIGRAVITY_MAX_RULE_BYTES:,} bytes)"
                )
            text = raw_bytes.decode("utf-8", errors="replace")
            if text.lstrip().startswith("---"):
                errors.append("rules/AGENTS.md must not start with YAML frontmatter")

    # 4. Skills under skills/<name>/SKILL.md
    skills_dir = kit_root / "skills"
    if not skills_dir.is_dir():
        errors.append("missing skills/ directory")
    else:
        try:
            skill_dirs = [p for p in sorted(skills_dir.iterdir()) if p.is_dir()]
        except OSError as exc:
            errors.append(f"unreadable skills/ directory: {exc}")
            skill_dirs = []
        else:
            if not skill_dirs:
                errors.append("skills/ contains no skill directories")
        for sdir in skill_dirs:
            skill_md = sdir / "SKILL.md"
            if not skill_md.is_file():
                errors.append(f"skills/{sdir.name}: missing SKILL.md")
                continue
            try:
                skill_text = skill_md.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                errors.append(f"skills/{sdir.name}/SKILL.md: unreadable or invalid UTF-8 ({exc})")
                continue
            fm = _parse_frontmatter(skill_text)
            if fm is None:
                errors.append(f"skills/{sdir.name}/SKILL.md: missing or invalid YAML frontmatter")
                continue
            if fm.get("name") != sdir.name:
                errors.append(
                    f"skills/{sdir.name}/SKILL.md: frontmatter name {fm.get('name')!r} "
                    f"!= directory name {sdir.name!r}"
                )
            if not fm.get("description", "").strip():
                errors.append(f"skills/{sdir.name}/SKILL.md: missing non-empty description")

    return errors


def _resolve_kit_root_for_doctor(
    repo_root: Path,
    home_dir: Path,
    kit_root: Path | None,
) -> Path | None:
    if kit_root is not None:
        return resolve_path_strict_cycles(Path(kit_root).expanduser())
    if _is_kit_root(repo_root):
        return repo_root
    installed_plugin = resolve_harness_paths(
        HARNESS_SPECS["antigravity"], home=home_dir
    ).global_dir
    if installed_plugin.is_dir():
        return resolve_path_strict_cycles(installed_plugin)
    try:
        return find_kit_root(repo_root)
    except FileNotFoundError:
        return None


def _check_kit_manifests(
    repo_root: Path,
    home_dir: Path,
    kit_root: Path | None,
) -> CheckResult:
    resolved = _resolve_kit_root_for_doctor(repo_root, home_dir, kit_root)
    if resolved is None:
        return CheckResult(
            "kit_manifests",
            "WARN",
            "kit root not found; pass --kit-root or install globally",
        )
    errors = validate_kit_manifests(resolved)
    if errors:
        return CheckResult("kit_manifests", "FAIL", "; ".join(errors))
    skill_count = len([p for p in (resolved / "skills").iterdir() if p.is_dir()])
    return CheckResult(
        "kit_manifests",
        "PASS",
        f"valid plugin manifests, rules/AGENTS.md, and {skill_count} skill(s) in {resolved}",
    )


def _managed_skill_names(kit_root: Path | None) -> set[str]:
    names = set(MANAGED_SKILL_NAMES)
    if kit_root is not None:
        skills_dir = kit_root / "skills"
        if skills_dir.is_dir():
            for child in skills_dir.iterdir():
                if child.is_dir() and (child / "SKILL.md").is_file():
                    names.add(child.name)
    return names


def _check_global_install(home_dir: Path, kit_root: Path | None = None) -> CheckResult:
    broken: list[str] = []
    complete: list[str] = []
    partial: list[str] = []
    managed = sorted(_managed_skill_names(kit_root))

    plugin_path = resolve_harness_paths(
        HARNESS_SPECS["antigravity"], home=home_dir
    ).global_dir
    if plugin_path.is_symlink() and not plugin_path.exists():
        broken.append(str(plugin_path))
    elif plugin_path.exists():
        missing_ag: list[str] = []
        if not (plugin_path / "plugin.json").is_file():
            missing_ag.append("plugin.json")
        for name in managed:
            skill_dir = plugin_path / "skills" / name
            if skill_dir.is_symlink() and not skill_dir.exists():
                broken.append(str(skill_dir))
            elif not (skill_dir / "SKILL.md").is_file():
                missing_ag.append(name)
        if not missing_ag:
            complete.append("antigravity")
        else:
            partial.append(f"antigravity (missing: {', '.join(missing_ag)})")

    for harness, spec in HARNESS_SPECS.items():
        if spec.global_kind != "skills":
            continue
        paths = resolve_harness_paths(spec, home=home_dir)
        roots = [paths.global_dir]
        if paths.global_alt_dir is not None and paths.global_alt_dir.parent.is_dir():
            roots.append(paths.global_alt_dir)

        root_present_sets: list[set[str]] = []
        any_entry = False
        for sroot in roots:
            if not sroot.exists():
                continue
            present_in_root: set[str] = set()
            root_any = False
            for name in managed:
                sp = sroot / name
                if sp.is_symlink() and not sp.exists():
                    broken.append(str(sp))
                elif sp.is_dir() and (sp / "SKILL.md").is_file():
                    present_in_root.add(name)
                    root_any = True
                elif sp.exists():
                    root_any = True
            if root_any:
                any_entry = True
                root_present_sets.append(present_in_root)

        if not any_entry:
            continue
        if any(all(name in present for name in managed) for present in root_present_sets):
            complete.append(harness)
        else:
            best_present = max(root_present_sets, key=len)
            missing_skills = [name for name in managed if name not in best_present]
            partial.append(f"{harness} (missing: {', '.join(missing_skills)})")

    if broken:
        return CheckResult(
            "global_install",
            "FAIL",
            f"broken symlink(s): {', '.join(broken)}",
        )
    if partial:
        detail = f"partial install for {', '.join(partial)}"
        if complete:
            detail += f" (complete: {', '.join(complete)})"
        return CheckResult("global_install", "WARN", detail)
    if not complete:
        return CheckResult(
            "global_install",
            "WARN",
            "not installed globally yet (run `stewardkit install-global`)",
        )
    return CheckResult(
        "global_install",
        "PASS",
        f"installed for {', '.join(complete)} with zero broken symlinks",
    )


def _check_repo_sync(
    repo_root: Path,
    loaded_cfg: WorkflowConfig | None,
    config_error: str | None,
    *,
    mode: str = "project",
) -> CheckResult:
    if config_error is not None:
        return CheckResult("repo_sync", "FAIL", config_error)
    if mode == "excluded":
        return CheckResult("repo_sync", "PASS", "skipped (excluded by user config)")
    if loaded_cfg is None:
        return CheckResult(
            "repo_sync",
            "PASS",
            f"skipped (global mode — no {CONFIG_FILENAME})",
        )

    try:
        report = sync_repo(repo_root, check=True, cfg=loaded_cfg)
    except ConfigError as exc:
        return CheckResult("repo_sync", "FAIL", str(exc))
    if not report.ok:
        details: list[str] = []
        drifted = [r.rel_path for r in report.results if r.status == "drift"]
        if drifted:
            details.append(f"drift in {', '.join(drifted)}")
        details.extend(report.errors)
        return CheckResult("repo_sync", "FAIL", "; ".join(details))

    max_used = max((r.bytes_size for r in report.results), default=0)
    return CheckResult(
        "repo_sync",
        "PASS",
        f"{len(report.results)} managed file(s) in sync (largest {max_used} bytes)",
    )


def _match_glob_segments(path_segs: tuple[str, ...], pat_segs: tuple[str, ...]) -> bool:
    """Match normalized path segments against glob pattern segments (`O(P * S)` iterative DP)."""
    collapsed: list[str] = []
    for seg in pat_segs:
        if seg == "**" and collapsed and collapsed[-1] == "**":
            continue
        collapsed.append(seg)

    m = len(collapsed)
    n = len(path_segs)
    if m == 0:
        return n == 0

    dp = [False] * (n + 1)
    dp[0] = True

    for i, pat in enumerate(collapsed):
        next_dp = [False] * (n + 1)
        if pat == "**":
            if i == m - 1:
                seen = False
                for j in range(1, n + 1):
                    if dp[j - 1]:
                        seen = True
                    next_dp[j] = seen
            else:
                seen = False
                for j in range(n + 1):
                    if dp[j]:
                        seen = True
                    next_dp[j] = seen
        else:
            for j in range(1, n + 1):
                if dp[j - 1] and fnmatch.fnmatchcase(path_segs[j - 1], pat):
                    next_dp[j] = True
        dp = next_dp

    return dp[n]


def matches_blocked_staged_glob(path_str: str, patterns: Sequence[str]) -> bool:
    """Return True if `path_str` is blocked by ordered `patterns` (with `!` negation, last match wins)."""
    rel_norm = path_str.replace("\\", "/")
    rel_segments = tuple(seg.lower() for seg in rel_norm.split("/") if seg and seg != ".")
    if not rel_segments:
        return False
    name_lower = rel_segments[-1]

    blocked = False
    for pattern in patterns:
        negated, anchored, dir_only, raw_segs = normalize_blocked_staged_glob_pattern(pattern)
        if not raw_segs:
            continue
        pat_segs = tuple(seg.lower() for seg in raw_segs)
        if dir_only:
            if len(rel_segments) < 2:
                matched = False
            else:
                if anchored or len(pat_segs) > 1:
                    effective_segs = (*pat_segs, "**")
                else:
                    effective_segs = ("**", *pat_segs, "**")
                matched = _match_glob_segments(rel_segments, effective_segs)
        elif not anchored and len(pat_segs) == 1:
            if pat_segs[0] == "**":
                matched = True
            else:
                matched = fnmatch.fnmatchcase(name_lower, pat_segs[0])
        else:
            matched = _match_glob_segments(rel_segments, pat_segs)
        if matched:
            blocked = not negated
    return blocked


_matches_blocked_staged_glob = matches_blocked_staged_glob


def _check_git_hygiene(repo_root: Path, cfg: WorkflowConfig) -> CheckResult:
    if cfg.mode == "excluded":
        return CheckResult("git_hygiene", "PASS", "skipped (excluded by user config)")

    def _run_git(*args: str) -> subprocess.CompletedProcess[str] | None:
        try:
            return subprocess.run(
                ["git", "-C", str(repo_root), *args],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
        except OSError:
            return None

    toplevel = _run_git("rev-parse", "--show-toplevel")
    if toplevel is None or toplevel.returncode != 0 or not toplevel.stdout.strip():
        if cfg.mode == "global":
            return CheckResult(
                "git_hygiene",
                "PASS",
                "not a git repository (scratch folder; git steps skipped)",
            )
        return CheckResult("git_hygiene", "WARN", "not a git repository")

    staged = _run_git(
        "-c", "core.quotepath=false", "diff", "--cached", "--name-only", "--diff-filter=ACMR"
    )
    if staged is None or staged.returncode != 0:
        return CheckResult("git_hygiene", "WARN", "unable to inspect git state")

    bad_staged = [
        line.strip()
        for line in staged.stdout.splitlines()
        if line.strip() and matches_blocked_staged_glob(line.strip(), cfg.git.blocked_staged_globs)
    ]
    if bad_staged:
        return CheckResult(
            "git_hygiene",
            "FAIL",
            f"blocked file(s) staged: {', '.join(bad_staged)}",
        )

    tracked_local = _run_git(
        "-c", "core.quotepath=false", "ls-files", "--", LOCAL_CONFIG_FILENAME
    )
    if tracked_local is not None and tracked_local.returncode == 0 and tracked_local.stdout.strip():
        return CheckResult(
            "git_hygiene",
            "FAIL",
            f"{LOCAL_CONFIG_FILENAME} is tracked in git — untrack it with "
            f"`git rm --cached {LOCAL_CONFIG_FILENAME}` and add it to .gitignore",
        )

    branch_proc = _run_git("rev-parse", "--abbrev-ref", "HEAD")
    status_proc = _run_git("status", "--porcelain")
    branch = branch_proc.stdout.strip() if branch_proc and branch_proc.returncode == 0 else ""
    dirty = bool(status_proc and status_proc.stdout.strip())

    warnings: list[str] = []
    local_file = repo_root / LOCAL_CONFIG_FILENAME
    if local_file.exists():
        ignore_proc = _run_git("check-ignore", "-q", LOCAL_CONFIG_FILENAME)
        if ignore_proc is not None and ignore_proc.returncode == 1:
            warnings.append(
                f"{LOCAL_CONFIG_FILENAME} is not gitignored — add {LOCAL_CONFIG_FILENAME} to .gitignore"
            )
    if branch == cfg.git.default_branch and dirty:
        warnings.append(
            f"working tree is dirty on '{branch}' — create a feature branch before coding"
        )
    if warnings:
        return CheckResult("git_hygiene", "WARN", "; ".join(warnings))
    return CheckResult(
        "git_hygiene",
        "PASS",
        f"branch '{branch or 'HEAD'}', no blocked files staged",
    )


def _check_user_config(
    uc_path: Path,
    loaded: bool,
    mode: str,
    user_config_error: str | None,
) -> CheckResult:
    if user_config_error is not None:
        return CheckResult("user_config", "FAIL", user_config_error)
    if loaded:
        return CheckResult("user_config", "PASS", f"loaded {uc_path} (mode: {mode})")
    return CheckResult("user_config", "PASS", f"no user config ({uc_path})")


def _check_local_config(
    local_overrides: list[str],
    local_config_error: str | None,
    *,
    active: bool = True,
) -> CheckResult:
    if local_config_error is not None:
        return CheckResult("local_config", "FAIL", local_config_error)
    if local_overrides:
        if active:
            return CheckResult(
                "local_config",
                "PASS",
                f"active overrides in {LOCAL_CONFIG_FILENAME}: {', '.join(local_overrides)}",
            )
        return CheckResult(
            "local_config",
            "PASS",
            f"valid overrides in {LOCAL_CONFIG_FILENAME} "
            f"(inactive until {CONFIG_FILENAME} is valid): {', '.join(local_overrides)}",
        )
    return CheckResult(
        "local_config",
        "PASS",
        f"no {LOCAL_CONFIG_FILENAME} overrides",
    )


def _check_tests_parity(repo_root: Path, cfg: WorkflowConfig) -> CheckResult:
    if cfg.mode == "excluded":
        return CheckResult("tests_parity", "PASS", "skipped (excluded by user config)")
    if cfg.mode == "global":
        return CheckResult(
            "tests_parity",
            "PASS",
            f"skipped (global mode — no {CONFIG_FILENAME})",
        )
    if not cfg.bar.require_tests_doc_parity:
        return CheckResult(
            "tests_parity",
            "PASS",
            "disabled by config (bar.require_tests_doc_parity = false)",
        )

    docs_tests = cfg.docs.tests
    try:
        doc_file = assert_contained_path(repo_root / docs_tests, repo_root, allow_symlinks=False)
    except ConfigError as exc:
        return CheckResult("tests_parity", "FAIL", str(exc))
    if not (doc_file.is_file() or doc_file.is_dir()):
        unsupported = find_unsupported_language_test_files(
            repo_root,
            test_roots=cfg.tests.roots,
            ignore_globs=cfg.tests.ignore_globs,
        )
        if unsupported:
            sample = ", ".join(unsupported[:3])
            return CheckResult(
                "tests_parity",
                "WARN",
                f"{docs_tests} not found; found {len(unsupported)} unsupported test file(s) "
                f"({sample}); check-tests currently parses {SUPPORTED_LANGUAGE_SUMMARY} "
                "(disable via bar.require_tests_doc_parity = false)",
            )
        return CheckResult("tests_parity", "WARN", f"{docs_tests} not found")

    report = check_tests_parity(
        repo_root,
        docs_tests_path=docs_tests,
        test_roots=cfg.tests.roots,
        check_doc_readers=cfg.tests.check_doc_readers,
        ignore_globs=cfg.tests.ignore_globs,
    )
    if not report.ok:
        parts: list[str] = []
        if report.missing:
            parts.append(f"missing={len(report.missing)}")
        if report.extra:
            parts.append(f"extra={len(report.extra)}")
        if report.wrong_section:
            parts.append(f"wrong_section={len(report.wrong_section)}")
        if report.duplicates:
            parts.append(f"duplicates={len(report.duplicates)}")
        if report.doc_readers:
            parts.append(f"doc_readers={len(report.doc_readers)}")
        if report.parse_errors:
            parts.append(f"parse_errors={len(report.parse_errors)}")
        detail = ", ".join(parts)
        if report.discovered_count == 0 and report.unsupported_test_files:
            sample = ", ".join(report.unsupported_test_files[:3])
            detail += (
                f"; 0 supported tests discovered, but {len(report.unsupported_test_files)} "
                f"unsupported test file(s) found ({sample}); check-tests currently parses "
                f"{SUPPORTED_LANGUAGE_SUMMARY} (disable via bar.require_tests_doc_parity = false)"
            )
        return CheckResult("tests_parity", "FAIL", detail)

    if report.discovered_count == 0 and report.unsupported_test_files:
        sample = ", ".join(report.unsupported_test_files[:3])
        return CheckResult(
            "tests_parity",
            "WARN",
            f"0 supported tests discovered, but {len(report.unsupported_test_files)} "
            f"unsupported test file(s) found ({sample}); check-tests currently parses "
            f"{SUPPORTED_LANGUAGE_SUMMARY} (disable via bar.require_tests_doc_parity = false)",
        )

    return CheckResult(
        "tests_parity",
        "PASS",
        f"{report.discovered_count} test(s) match {docs_tests} 1:1",
    )


def _discover_specialist_skills(sdir: Path, managed: frozenset[str]) -> set[str]:
    """Return non-managed specialist skill names in `sdir` (flat `<skill>/SKILL.md` or 2-level `<category>/<skill>/SKILL.md`)."""
    found: set[str] = set()
    try:
        if not sdir.is_dir():
            return found
        children = sorted(sdir.iterdir(), key=lambda p: p.name)
    except OSError:
        return found

    for child in children:
        if child.name in managed or child.name.startswith("."):
            continue
        try:
            if not child.is_dir():
                continue
            if (child / "SKILL.md").is_file():
                found.add(child.name)
                continue
            grandchildren = sorted(child.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for grandchild in grandchildren:
            if grandchild.name in managed or grandchild.name.startswith("."):
                continue
            try:
                if grandchild.is_dir() and (grandchild / "SKILL.md").is_file():
                    found.add(grandchild.name)
            except OSError:
                continue
    return found


def _check_specialists(
    home_dir: Path,
    cfg: WorkflowConfig,
    kit_root: Path | None = None,
    *,
    allow_missing_specialists: bool = False,
) -> CheckResult:
    """Check user-level specialist skills; fails when `require_specialist_skills = true` and none exist."""
    if cfg.mode == "excluded":
        return CheckResult("specialists", "PASS", "skipped (excluded by user config)")

    managed = _managed_skill_names(kit_root)
    found_by_harness: dict[str, set[str]] = {}

    for harness in cfg.harnesses:
        spec = HARNESS_SPECS.get(harness)
        if spec is None:
            continue
        paths = resolve_harness_paths(spec, home=home_dir)
        for sdir in paths.specialist_skill_dirs:
            skills_in_dir = _discover_specialist_skills(sdir, managed)
            if skills_in_dir:
                found_by_harness.setdefault(harness, set()).update(skills_in_dir)

    if found_by_harness:
        unique_skills = {s for names in found_by_harness.values() for s in names}
        harnesses_label = ", ".join(found_by_harness)
        return CheckResult(
            "specialists",
            "PASS",
            f"found {len(unique_skills)} user-level specialist skill(s) across {harnesses_label}",
        )

    if cfg.require_specialist_skills:
        detail = (
            "no user-level specialist skills found "
            "(required by require_specialist_skills = true)"
        )
        if cfg.recommended_specialist_catalog:
            detail += f"; optional recommended default: {cfg.recommended_specialist_catalog}"
        if allow_missing_specialists:
            return CheckResult(
                "specialists",
                "WARN",
                f"{detail} [allowed via --allow-missing-specialists]",
            )
        return CheckResult("specialists", "FAIL", detail)

    if cfg.recommended_specialist_catalog:
        return CheckResult(
            "specialists",
            "WARN",
            "no user-level specialist skills found; optional recommended default: "
            f"{cfg.recommended_specialist_catalog}",
        )

    return CheckResult(
        "specialists",
        "PASS",
        "no user-level specialist skills found (specialist catalog recommendation disabled)",
    )


def _check_nits_hygiene(repo_root: Path, cfg: WorkflowConfig) -> CheckResult:
    nits_dir = cfg.docs.nits_dir
    try:
        abs_dir = assert_contained_path(repo_root / nits_dir, repo_root, allow_symlinks=False)
        if not abs_dir.exists():
            return CheckResult("nits_hygiene", "PASS", f"no nits directory yet ({nits_dir})")
        open_count, archivable_count = count_nits(repo_root, nits_dir)
    except (ConfigError, OSError, UnicodeDecodeError) as exc:
        return CheckResult("nits_hygiene", "FAIL", str(exc))

    if archivable_count >= NITS_ARCHIVE_WARN_THRESHOLD:
        return CheckResult(
            "nits_hygiene",
            "WARN",
            f"{archivable_count} resolved/closed nit(s) in {nits_dir} ({open_count} open); "
            f"run `stewardkit nits archive` to move them to {nits_dir}/archive/",
        )
    return CheckResult(
        "nits_hygiene",
        "PASS",
        f"{open_count} open, {archivable_count} resolved/closed nit(s) in {nits_dir}",
    )


def run_doctor(
    repo_root: Path,
    home_dir: Path | None = None,
    kit_root: Path | None = None,
    min_free_gb: float | None = None,
    disk_usage_fn: Callable[[Path], Any] | None = None,
    python_version_info: tuple[int, ...] | None = None,
    allow_missing_specialists: bool = False,
) -> list[CheckResult]:
    """Run all stewardkit diagnostics and return ordered `CheckResult` entries."""
    raw_repo = Path(repo_root).expanduser()
    try:
        root = resolve_path_strict_cycles(raw_repo)
    except (OSError, RuntimeError) as exc:
        raise ConfigError(f"unable to resolve repository directory {repo_root}: {exc}") from exc
    if not root.exists():
        raise ConfigError(f"repository directory does not exist: {repo_root}")
    if not root.is_dir():
        raise ConfigError(f"repository path is not a directory: {root}")
    home = resolve_path_strict_cycles(
        (Path(home_dir) if home_dir is not None else Path.home()).expanduser()
    )
    resolved_kit = _resolve_kit_root_for_doctor(root, home_dir=home, kit_root=kit_root)
    uc_path = user_config_path(home=home)

    user_config_error: str | None = None
    user_config_loaded = False
    user_warnings: list[str] = []
    try:
        user_data = load_user_config_data(home_dir=home)
    except ConfigError as exc:
        user_config_error = str(exc)
        user_data = None
    else:
        if user_data is not None:
            user_config_loaded = True
            user_warnings = list(user_data.warnings)

    shared_cfg: WorkflowConfig | None = None
    shared_config_error: str | None = None
    loaded_cfg: WorkflowConfig | None = None
    local_config_error: str | None = None
    local_overrides: list[str] = []
    local_overrides_active = True

    shared_path = root / CONFIG_FILENAME
    shared_present = shared_path.exists() or shared_path.is_symlink()
    if shared_present:
        try:
            shared_cfg = load_config(root, include_local=False, include_user=False)
        except ConfigError as exc:
            shared_config_error = str(exc)

    if shared_cfg is not None:
        loaded_cfg = shared_cfg
        base_cfg = (
            load_config(root, include_local=False, include_user=True, home_dir=home)
            if user_config_loaded
            else shared_cfg
        )
        try:
            effective_cfg = apply_local_overrides(base_cfg, root)
            local_overrides = list(effective_cfg.local_overrides)
        except ConfigError as exc:
            local_config_error = str(exc)
            effective_cfg = base_cfg
    elif shared_config_error is None:
        # Global / Excluded Mode: .stewardkit.toml is absent.
        base_cfg = load_config(
            root,
            include_local=False,
            include_user=user_config_loaded,
            home_dir=home,
        )
        try:
            effective_cfg = apply_local_overrides(base_cfg, root)
            local_overrides = list(effective_cfg.local_overrides)
        except ConfigError as exc:
            local_config_error = str(exc)
            effective_cfg = base_cfg
    else:
        # Broken .stewardkit.toml: validate local overrides without applying them.
        local_overrides_active = False
        try:
            local_overrides = validate_local_config(root)
        except ConfigError as exc:
            local_config_error = str(exc)
        effective_cfg = WorkflowConfig(mode="project", config_warnings=user_warnings)

    checks: list[CheckResult] = [
        _check_python_version(version_info=python_version_info),
        _check_disk_space(
            root,
            effective_cfg,
            min_free_gb_override=min_free_gb,
            disk_usage_fn=disk_usage_fn,
        ),
        _check_kit_manifests(root, home_dir=home, kit_root=resolved_kit),
        _check_global_install(home_dir=home, kit_root=resolved_kit),
        _check_specialists(
            home_dir=home,
            cfg=effective_cfg,
            kit_root=resolved_kit,
            allow_missing_specialists=allow_missing_specialists,
        ),
        _check_user_config(
            uc_path,
            loaded=user_config_loaded,
            mode=effective_cfg.mode,
            user_config_error=user_config_error,
        ),
        _check_local_config(
            local_overrides,
            local_config_error,
            active=local_overrides_active,
        ),
    ]
    if effective_cfg.config_warnings:
        checks.append(
            CheckResult(
                "schema_version",
                "WARN",
                "; ".join(effective_cfg.config_warnings),
            )
        )
    checks.extend(
        [
            _check_repo_sync(
                root,
                loaded_cfg=loaded_cfg,
                config_error=shared_config_error,
                mode=effective_cfg.mode,
            ),
            _check_git_hygiene(root, effective_cfg),
            _check_tests_parity(root, effective_cfg),
        ]
    )
    if effective_cfg.mode == "project" and shared_config_error is None and effective_cfg.docs.nits_dir:
        checks.append(_check_nits_hygiene(root, effective_cfg))
    return checks


def has_failures(results: list[CheckResult]) -> bool:
    """Return True if any diagnostic check failed."""
    return any(r.status == "FAIL" for r in results)
