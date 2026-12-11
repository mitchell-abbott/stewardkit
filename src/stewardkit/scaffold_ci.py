"""Hardened GitHub Actions CI workflow scaffolder (`stewardkit scaffold-ci`).

Generates SHA-pinned, least-privilege, `persist-credentials: false`,
expression-injection-free GitHub Actions workflow files for Project Mode repos.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import errno
import json
import os
from pathlib import Path
import re
import stat

from stewardkit.config import (
    CONFIG_FILENAME,
    ConfigError,
    WorkflowConfig,
    _atomic_write_text,
    _is_anchored_path,
    _is_symlink_or_junction,
    assert_contained_path,
    load_config,
    resolve_path_strict_cycles,
)

PINNED_CHECKOUT_ACTION = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
PINNED_SETUP_UV_ACTION = "astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951 # v10.4.2"

CI_WORKFLOW_REL = ".github/workflows/stewardkit-ci.yml"
SYNC_NITS_WORKFLOW_REL = ".github/workflows/stewardkit-sync-nits.yml"

_WORKFLOW_BRANCH_RE = re.compile(r"[A-Za-z0-9._/-]+", re.ASCII)
_NITS_DIR_FORBIDDEN_CHARS = frozenset("*?+![]${}")
_MAX_WORKFLOW_READ_BYTES = 1024 * 1024


class ScaffoldCIError(RuntimeError):
    """Raised when CI workflow scaffolding inputs, mode, or containment checks fail."""


@dataclass(frozen=True)
class ScaffoldAction:
    """One workflow file action taken (or planned under dry-run) by `scaffold_ci`."""

    rel_path: str
    status: str  # "created", "updated", "unchanged", "skipped"
    byte_size: int
    detail: str = ""


@dataclass(frozen=True)
class ScaffoldCIReport:
    """Structured result from `scaffold_ci`."""

    ok: bool
    repo_root: Path
    base_branch: str
    dry_run: bool
    force: bool
    actions: list[ScaffoldAction]


def validate_workflow_branch(branch: str) -> str:
    """Strictly validate a git branch name before embedding it in GitHub Actions YAML.

    Rejects empty/whitespace strings, leading `-`, `..`, `@{`, leading/trailing `/` or `.`,
    `//`, `.lock` suffixes, dot-prefixed path components, and any character outside
    `[A-Za-z0-9._/-]` so branch names can never inject YAML syntax, quotes, GitHub Actions
    expressions, or shell metacharacters.
    """
    if not isinstance(branch, str) or not branch:
        raise ScaffoldCIError("workflow base branch must be a non-empty string")
    if _WORKFLOW_BRANCH_RE.fullmatch(branch) is None:
        raise ScaffoldCIError(
            f"invalid workflow base branch {branch!r}: only [A-Za-z0-9._/-] characters are allowed"
        )
    if (
        branch.startswith("-")
        or ".." in branch
        or "@{" in branch
        or branch.startswith(("/", "."))
        or branch.endswith(("/", "."))
        or "//" in branch
        or branch.endswith(".lock")
    ):
        raise ScaffoldCIError(f"invalid workflow base branch {branch!r}")
    for segment in branch.split("/"):
        if not segment or segment.startswith(".") or segment.endswith(".lock"):
            raise ScaffoldCIError(f"invalid workflow base branch {branch!r}")
    return branch


def _validate_nits_dir_for_workflow(cfg: WorkflowConfig) -> str:
    raw = cfg.docs.nits_dir
    if not isinstance(raw, str) or not raw.strip():
        raise ScaffoldCIError(
            'cannot scaffold sync-nits workflow when docs.nits_dir is disabled ("")'
        )
    if any(
        ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or ch in ("\u2028", "\u2029")
        for ch in raw
    ):
        raise ScaffoldCIError(f"invalid docs.nits_dir value for workflow: {raw!r}")
    stripped = raw.strip()
    if _is_anchored_path(stripped):
        raise ScaffoldCIError(f"invalid docs.nits_dir value for workflow: {raw!r}")
    normalized = stripped.replace("\\", "/")
    if "//" in normalized:
        raise ScaffoldCIError(f"invalid docs.nits_dir value for workflow: {raw!r}")
    normalized = normalized.rstrip("/")
    if not normalized:
        raise ScaffoldCIError(f"invalid docs.nits_dir value for workflow: {raw!r}")
    for seg in normalized.split("/"):
        if (
            not seg
            or seg in {".", ".."}
            or ":" in seg
            or any(ch in _NITS_DIR_FORBIDDEN_CHARS for ch in seg)
        ):
            raise ScaffoldCIError(f"invalid docs.nits_dir value for workflow: {raw!r}")
    return normalized


def _read_regular_bytes_bounded(
    path: Path,
    *,
    max_bytes: int | None = None,
    nofollow: bool = True,
) -> bytes:
    """Read a regular file up to `max_bytes` via non-blocking `O_NOFOLLOW` descriptor I/O."""
    limit = _MAX_WORKFLOW_READ_BYTES if max_bytes is None else max_bytes
    if limit < 0:
        raise ValueError(f"max_bytes must be non-negative (got {limit})")

    nofollow_flag = getattr(os, "O_NOFOLLOW", 0) if nofollow else 0
    if nofollow and nofollow_flag == 0 and _is_symlink_or_junction(path):
        raise OSError(errno.ELOOP, "Refusing to follow symlink or junction", os.fspath(path))

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
        | nofollow_flag
    )
    fd = os.open(os.fspath(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "Refusing to read non-regular file", os.fspath(path))
        if st.st_size > limit:
            raise OSError(
                errno.EFBIG,
                f"File exceeds maximum allowed size ({limit} bytes)",
                os.fspath(path),
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, limit - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise OSError(
                    errno.EFBIG,
                    f"File exceeds maximum allowed size ({limit} bytes)",
                    os.fspath(path),
                )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def validate_scaffold_ci_paths(repo_root: Path, rel_paths: Sequence[str]) -> list[Path]:
    """Pre-validate `.github`, `.github/workflows`, and workflow target paths fail-closed.

    Rejects symlinks at any component (`.github`, `.github/workflows`, or workflow leaf)
    and rejects non-directory parent components or non-regular-file workflow targets.
    """
    try:
        github_dir = assert_contained_path(repo_root / ".github", repo_root, allow_symlinks=False)
    except ConfigError as exc:
        raise ScaffoldCIError(str(exc)) from exc
    if github_dir.exists() and not github_dir.is_dir():
        raise ScaffoldCIError(f".github exists and is not a directory: {github_dir}")

    try:
        workflows_dir = assert_contained_path(
            repo_root / ".github" / "workflows", repo_root, allow_symlinks=False
        )
    except ConfigError as exc:
        raise ScaffoldCIError(str(exc)) from exc
    if workflows_dir.exists() and not workflows_dir.is_dir():
        raise ScaffoldCIError(f".github/workflows exists and is not a directory: {workflows_dir}")

    resolved_targets: list[Path] = []
    for rel_path in rel_paths:
        try:
            target = assert_contained_path(repo_root / rel_path, repo_root, allow_symlinks=False)
        except ConfigError as exc:
            raise ScaffoldCIError(str(exc)) from exc
        if target.exists() and not target.is_file():
            raise ScaffoldCIError(f"workflow target path is not a regular file: {rel_path}")
        resolved_targets.append(target)
    return resolved_targets


def render_ci_workflow(
    cfg: WorkflowConfig,
    *,
    base_branch: str,
    with_check_bar: bool = False,
) -> str:
    """Render `.github/workflows/stewardkit-ci.yml` for a Project Mode repository."""
    branch = validate_workflow_branch(base_branch)
    branch_json = json.dumps(branch)

    lines: list[str] = [
        "name: StewardKit Checks",
        "",
        "on:",
        "  push:",
        f"    branches: [{branch_json}]",
        "  pull_request:",
        f"    branches: [{branch_json}]",
        "  workflow_dispatch:",
        "",
        "permissions:",
        "  contents: read",
        "",
        "concurrency:",
        "  group: stewardkit-ci-${{ github.event.pull_request.number || github.ref }}",
        f"  cancel-in-progress: ${{{{ github.ref != 'refs/heads/{branch}' }}}}",
        "",
        "jobs:",
        "  stewardkit:",
        "    runs-on: ubuntu-latest",
        "    timeout-minutes: 10",
        "    steps:",
        "      - name: Checkout repository",
        f"        uses: {PINNED_CHECKOUT_ACTION}",
        "        with:",
    ]
    if with_check_bar:
        lines.append("          fetch-depth: 0")
    lines.extend(
        [
            "          persist-credentials: false",
            "",
            "      - name: Set up uv",
            f"        uses: {PINNED_SETUP_UV_ACTION}",
            "        with:",
            "          enable-cache: true",
            "",
            "      - name: Check managed harness sync",
            "        run: uvx stewardkit sync --check --json",
            "",
            "      - name: Run doctor diagnostics",
            "        run: uvx stewardkit doctor --allow-missing-specialists --json",
        ]
    )

    if cfg.bar.require_tests_doc_parity:
        lines.extend(
            [
                "",
                "      - name: Check test-doc parity",
                "        run: uvx stewardkit check-tests --json",
            ]
        )
    elif cfg.tests.check_doc_readers and not with_check_bar:
        lines.extend(
            [
                "",
                "      - name: Check doc-reading tests",
                "        run: uvx stewardkit check-tests --doc-readers-only --json",
            ]
        )

    if with_check_bar:
        lines.extend(
            [
                "",
                "      - name: Check automated Bar gates",
                "        shell: bash",
                "        env:",
                "          PR_BASE_REF: ${{ github.event.pull_request.base.ref }}",
                f"          DEFAULT_BASE_REF: {branch_json}",
                "        run: |",
                "          set -euo pipefail",
                '          BASE_BRANCH="${PR_BASE_REF:-$DEFAULT_BASE_REF}"',
                '          uvx stewardkit check-bar --base "origin/${BASE_BRANCH}" --json',
            ]
        )

    return "\n".join(lines) + "\n"


def render_sync_nits_workflow(
    cfg: WorkflowConfig,
    *,
    base_branch: str,
) -> str:
    """Render `.github/workflows/stewardkit-sync-nits.yml` for one-way nits-to-Issues sync."""
    branch = validate_workflow_branch(base_branch)
    nits_dir = _validate_nits_dir_for_workflow(cfg)
    branch_json = json.dumps(branch)
    nits_glob_json = json.dumps(f"{nits_dir}/**")

    lines: list[str] = [
        "name: Sync Nits to Issues",
        "",
        "on:",
        "  pull_request:",
        "    types: [closed]",
        f"    branches: [{branch_json}]",
        f"    paths: [{nits_glob_json}]",
        "  workflow_dispatch:",
        "    inputs:",
        "      backfill_closed:",
        '        description: "Backfill GitHub issues for archived/closed nits"',
        "        required: false",
        "        type: boolean",
        "        default: false",
        "      dry_run:",
        '        description: "Preview sync actions without creating or updating GitHub issues"',
        "        required: false",
        "        type: boolean",
        "        default: false",
        "",
        "permissions:",
        "  contents: read",
        "  issues: write",
        "",
        "concurrency:",
        "  group: stewardkit-sync-nits",
        "  cancel-in-progress: false",
        "",
        "jobs:",
        "  sync-nits:",
        "    # Merged fork PRs receive a read-only GITHUB_TOKEN on pull_request; sync them via workflow_dispatch.",
        "    if: >-",
        f"      (github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/{branch}') ||",
        "      (github.event.pull_request.merged == true && github.event.pull_request.head.repo.full_name == github.repository)",
        "    runs-on: ubuntu-latest",
        "    timeout-minutes: 10",
        "    steps:",
        "      - name: Checkout repository",
        f"        uses: {PINNED_CHECKOUT_ACTION}",
        "        with:",
        "          ref: ${{ github.event.pull_request.merge_commit_sha || github.sha }}",
        "          persist-credentials: false",
        "",
        "      - name: Set up uv",
        f"        uses: {PINNED_SETUP_UV_ACTION}",
        "        with:",
        "          enable-cache: true",
        "",
        "      - name: Sync nits to GitHub Issues",
        "        shell: bash",
        "        env:",
        "          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
        "          INPUT_BACKFILL_CLOSED: ${{ inputs.backfill_closed }}",
        "          INPUT_DRY_RUN: ${{ inputs.dry_run }}",
        "        run: |",
        "          set -euo pipefail",
        '          args=(nits sync-github --repo "$GITHUB_REPOSITORY" --include-archive --no-write)',
        '          if [ "${INPUT_BACKFILL_CLOSED:-false}" = "true" ]; then',
        "            args+=(--backfill-closed)",
        "          fi",
        '          if [ "${INPUT_DRY_RUN:-false}" = "true" ]; then',
        "            args+=(--dry-run)",
        "          fi",
        '          uvx stewardkit "${args[@]}"',
    ]

    return "\n".join(lines) + "\n"


def scaffold_ci(
    repo_root: Path,
    *,
    with_check_bar: bool = False,
    with_sync_nits: bool = False,
    base_branch: str | None = None,
    force: bool = False,
    dry_run: bool = False,
    cfg: WorkflowConfig | None = None,
) -> ScaffoldCIReport:
    """Generate hardened GitHub Actions workflows for a Project Mode repository."""
    try:
        root = resolve_path_strict_cycles(Path(repo_root).expanduser())
    except (OSError, RuntimeError) as exc:
        raise ScaffoldCIError(f"unable to resolve repository root {repo_root}: {exc}") from exc

    if root.exists():
        if not root.is_dir():
            raise ScaffoldCIError(f"repository path is not a directory: {root}")
    elif cfg is None or not dry_run:
        raise ScaffoldCIError(f"repository directory does not exist: {root}")

    if cfg is None:
        cfg_candidate = root / CONFIG_FILENAME
        if not (cfg_candidate.exists() or _is_symlink_or_junction(cfg_candidate)):
            raise ScaffoldCIError(
                f"missing {CONFIG_FILENAME}; scaffold-ci requires Project Mode — "
                "run `stewardkit init` first"
            )
        config = load_config(root, include_local=False, include_user=False)
    else:
        if not isinstance(cfg, WorkflowConfig):
            raise ScaffoldCIError(
                f"cfg must be a WorkflowConfig instance (got {type(cfg).__name__})"
            )
        config = cfg

    if config.mode != "project":
        raise ScaffoldCIError(
            f"scaffold-ci requires Project Mode (got mode={config.mode!r}); "
            "run `stewardkit init` first"
        )

    raw_branch = base_branch if base_branch is not None else config.git.default_branch
    effective_branch = validate_workflow_branch(raw_branch)

    planned: list[tuple[str, str]] = [
        (
            CI_WORKFLOW_REL,
            render_ci_workflow(
                config,
                base_branch=effective_branch,
                with_check_bar=with_check_bar,
            ),
        )
    ]
    if with_sync_nits:
        planned.append(
            (
                SYNC_NITS_WORKFLOW_REL,
                render_sync_nits_workflow(
                    config,
                    base_branch=effective_branch,
                ),
            )
        )

    rel_paths = [rel for rel, _content in planned]
    resolved_targets: list[Path]
    if root.exists():
        resolved_targets = validate_scaffold_ci_paths(root, rel_paths)
    else:
        resolved_targets = [root / rel for rel in rel_paths]

    actions: list[ScaffoldAction] = []
    writes: list[tuple[Path, str]] = []

    for (rel_path, content), target in zip(planned, resolved_targets, strict=True):
        desired_bytes = content.encode("utf-8")
        try:
            existing_bytes: bytes | None = _read_regular_bytes_bounded(target, nofollow=True)
        except FileNotFoundError:
            existing_bytes = None
        except OSError as exc:
            raise ScaffoldCIError(f"unable to read existing workflow {rel_path}: {exc}") from exc

        if existing_bytes is not None:
            if existing_bytes == desired_bytes:
                actions.append(
                    ScaffoldAction(
                        rel_path=rel_path,
                        status="unchanged",
                        byte_size=len(desired_bytes),
                        detail="up to date",
                    )
                )
            elif not force:
                actions.append(
                    ScaffoldAction(
                        rel_path=rel_path,
                        status="skipped",
                        byte_size=len(existing_bytes),
                        detail="exists (pass --force to overwrite)",
                    )
                )
            else:
                actions.append(
                    ScaffoldAction(
                        rel_path=rel_path,
                        status="updated",
                        byte_size=len(desired_bytes),
                        detail="overwritten via --force",
                    )
                )
                writes.append((target, content))
        else:
            actions.append(
                ScaffoldAction(
                    rel_path=rel_path,
                    status="created",
                    byte_size=len(desired_bytes),
                    detail="generated",
                )
            )
            writes.append((target, content))

    if not dry_run:
        for target, content in writes:
            _atomic_write_text(target, content)

    return ScaffoldCIReport(
        ok=True,
        repo_root=root,
        base_branch=effective_branch,
        dry_run=dry_run,
        force=force,
        actions=actions,
    )


__all__ = [
    "CI_WORKFLOW_REL",
    "PINNED_CHECKOUT_ACTION",
    "PINNED_SETUP_UV_ACTION",
    "SYNC_NITS_WORKFLOW_REL",
    "ScaffoldAction",
    "ScaffoldCIError",
    "ScaffoldCIReport",
    "render_ci_workflow",
    "render_sync_nits_workflow",
    "scaffold_ci",
    "validate_scaffold_ci_paths",
    "validate_workflow_branch",
]
