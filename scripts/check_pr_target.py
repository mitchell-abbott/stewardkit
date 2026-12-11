#!/usr/bin/env python3
"""Pull request target-branch guard for stewardkit's rolling release workflow.

Pure Python >=3.11 stdlib-only script that classifies changed PR paths as
releasable vs. non-releasable (main-only) and enforces target branch policy
for `main` and `release/next`.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
import json
from pathlib import Path
import sys
from typing import Any

NON_RELEASABLE_ROOT_FILES = frozenset(
    {
        "CONTRIBUTING.md",
        "SECURITY.md",
        "LICENSE",
        ".gitignore",
        ".gitattributes",
    }
)
RELEASABLE_GITHUB_EXACT = frozenset({".github/copilot-instructions.md"})
RELEASABLE_GITHUB_PREFIXES = (".github/instructions/",)
NON_RELEASABLE_PREFIXES = (
    "scripts/",
    "docs/nits/",
    "docs/findings/",
)
NON_RELEASABLE_EXACT = frozenset({"docs/findings.md"})

MAIN_OVERRIDE_LABELS = frozenset({"allow-main", "hotfix"})
RELEASE_OVERRIDE_LABELS = frozenset({"allow-release"})


class CheckError(Exception):
    """Raised when CLI inputs or JSON payloads are invalid."""


def normalize_repo_path(path: str) -> str:
    """Normalize a repository path to forward-slash relative form, dropping empty and `.` segments."""
    parts = [seg for seg in path.replace("\\", "/").split("/") if seg and seg != "."]
    return "/".join(parts)


def is_non_releasable_path(path: str) -> bool:
    """Return True iff `path` is strictly main-only (non-releasable).

    Defaults fail-safe to False (releasable) for all unknown/new paths,
    all product/doc/test/manifest files, and Copilot instruction files under `.github/`.
    """
    norm = normalize_repo_path(path)
    if not norm or ".." in norm.split("/"):
        return False

    if norm in RELEASABLE_GITHUB_EXACT or norm.startswith(RELEASABLE_GITHUB_PREFIXES):
        return False
    if norm.startswith(".github/"):
        return True

    if norm in NON_RELEASABLE_EXACT or norm.startswith(NON_RELEASABLE_PREFIXES):
        return True

    if norm in NON_RELEASABLE_ROOT_FILES:
        return True

    return False


def parse_bool_flag(raw: str, flag_name: str) -> bool:
    """Parse a strict boolean CLI flag value ('true' or 'false', case-insensitive)."""
    cleaned = raw.strip().lower()
    if cleaned == "true":
        return True
    if cleaned == "false":
        return False
    raise CheckError(f"Invalid {flag_name}: expected 'true' or 'false', got {raw!r}")


def parse_labels_json(raw: str) -> list[str]:
    """Parse a JSON array of label strings or GitHub label objects `{"name": "..."}`."""
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CheckError(f"Invalid --labels-json: {exc}") from exc
    if not isinstance(payload, list):
        raise CheckError("--labels-json must decode to a JSON array")

    labels: list[str] = []
    for idx, item in enumerate(payload):
        if isinstance(item, str):
            val = item.strip()
            if val:
                labels.append(val)
        elif isinstance(item, dict) and isinstance(item.get("name"), str):
            val = item["name"].strip()
            if val:
                labels.append(val)
        else:
            raise CheckError(
                f"Invalid label entry at index {idx}: expected string or object with string 'name'"
            )
    return labels


def extract_paths_from_files_payload(payload: Any) -> list[str]:
    """Extract file paths from strings, GitHub PR file objects, or paginated nested arrays.

    Extracts BOTH `filename` and `previous_filename` (when present) from file objects
    so renaming a releasable file cannot bypass the guard.
    """
    if not isinstance(payload, list):
        raise CheckError("PR files JSON payload must be a JSON array")

    paths: list[str] = []

    def _walk(items: list[Any]) -> None:
        for idx, entry in enumerate(items):
            if isinstance(entry, list):
                _walk(entry)
            elif isinstance(entry, str):
                if entry:
                    paths.append(entry)
            elif isinstance(entry, dict):
                filename = entry.get("filename")
                if not isinstance(filename, str) or not filename:
                    raise CheckError(
                        f"PR file object at index {idx} is missing non-empty string 'filename'"
                    )
                paths.append(filename)
                prev = entry.get("previous_filename")
                if prev is not None:
                    if not isinstance(prev, str):
                        raise CheckError(
                            f"PR file object at index {idx} has non-string 'previous_filename'"
                        )
                    if prev:
                        paths.append(prev)
            else:
                raise CheckError(
                    f"Invalid PR file entry at index {idx}: expected string, object, or array"
                )

    _walk(payload)
    return paths


def load_files_json_file(path: Path) -> list[str]:
    """Read and parse a JSON file containing PR changed file entries."""
    if not path.is_file():
        raise CheckError(f"Missing --files-json-file: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CheckError(f"Failed to read {path}: {exc}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CheckError(f"Invalid JSON in {path}: {exc}") from exc
    return extract_paths_from_files_payload(payload)


@dataclass(frozen=True)
class TargetCheckResult:
    """Structured result of evaluating a PR's target branch policy."""

    ok: bool
    base_ref: str
    head_ref: str
    reason: str
    releasable_files: list[str]
    non_releasable_files: list[str]
    remediation: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "base_ref": self.base_ref,
            "head_ref": self.head_ref,
            "reason": self.reason,
            "releasable_files": self.releasable_files,
            "non_releasable_files": self.non_releasable_files,
            "remediation": self.remediation,
        }


def evaluate_pr_target(
    *,
    base_ref: str,
    head_ref: str,
    base_repo: str,
    head_repo: str = "",
    labels: Iterable[str] = (),
    files: Iterable[str] = (),
    is_draft: bool = False,
) -> TargetCheckResult:
    """Evaluate whether a PR targeting `base_ref` conforms to rolling release branch rules."""
    normalized_unique = sorted(
        {normalize_repo_path(p) for p in files if p and normalize_repo_path(p)}
    )
    releasable = [p for p in normalized_unique if not is_non_releasable_path(p)]
    non_releasable = [p for p in normalized_unique if is_non_releasable_path(p)]

    label_set = {lbl.strip().lower() for lbl in labels if isinstance(lbl, str) and lbl.strip()}
    base_repo_clean = base_repo.strip()
    head_repo_clean = head_repo.strip()
    same_repo_release_pr = (
        head_ref == "release/next"
        and bool(base_repo_clean)
        and bool(head_repo_clean)
        and head_repo_clean.lower() == base_repo_clean.lower()
    )

    if base_ref == "main":
        if same_repo_release_pr:
            if is_draft:
                return TargetCheckResult(
                    ok=True,
                    base_ref=base_ref,
                    head_ref=head_ref,
                    reason=(
                        "Allowed: Draft preview PR from same-repo 'release/next' to 'main' "
                        "(cut releases via .github/workflows/release.yml rather than merging manually)."
                    ),
                    releasable_files=releasable,
                    non_releasable_files=non_releasable,
                    remediation=[],
                )
            return TargetCheckResult(
                ok=False,
                base_ref=base_ref,
                head_ref=head_ref,
                reason=(
                    "Blocked: non-draft PR from 'release/next' to 'main' cannot be merged manually "
                    "(even with override labels)."
                ),
                releasable_files=releasable,
                non_releasable_files=non_releasable,
                remediation=[
                    "Convert this preview PR back to Draft (`gh pr ready --undo <number>`).",
                    "Cut releases exclusively via the Release workflow (.github/workflows/release.yml, workflow_dispatch on 'release/next'), which bumps versions, publishes PyPI/Homebrew, promotes 'main' cleanly via fast-forward/--no-ff, and creates the release tag.",
                ],
            )
        matched_main = sorted(MAIN_OVERRIDE_LABELS & label_set)
        if matched_main:
            return TargetCheckResult(
                ok=True,
                base_ref=base_ref,
                head_ref=head_ref,
                reason=f"Allowed: override label present ({', '.join(matched_main)}).",
                releasable_files=releasable,
                non_releasable_files=non_releasable,
                remediation=[],
            )
        if not releasable:
            return TargetCheckResult(
                ok=True,
                base_ref=base_ref,
                head_ref=head_ref,
                reason="Allowed: PR modifies no releasable files (main-only changes).",
                releasable_files=releasable,
                non_releasable_files=non_releasable,
                remediation=[],
            )
        return TargetCheckResult(
            ok=False,
            base_ref=base_ref,
            head_ref=head_ref,
            reason=(
                f"Blocked: PR targeting 'main' modifies {len(releasable)} releasable file(s) "
                "without an override label."
            ),
            releasable_files=releasable,
            non_releasable_files=non_releasable,
            remediation=[
                "Retarget this PR's base branch from 'main' to 'release/next'.",
                "Or apply the 'allow-main' or 'hotfix' label if this change must land directly on 'main'.",
            ],
        )

    if base_ref == "release/next":
        matched_release = sorted(RELEASE_OVERRIDE_LABELS & label_set)
        if matched_release:
            return TargetCheckResult(
                ok=True,
                base_ref=base_ref,
                head_ref=head_ref,
                reason=f"Allowed: override label present ({', '.join(matched_release)}).",
                releasable_files=releasable,
                non_releasable_files=non_releasable,
                remediation=[],
            )
        if releasable or not non_releasable:
            reason = (
                "Allowed: PR modifies releasable file(s) targeting 'release/next'."
                if releasable
                else "Allowed: PR has no changed files."
            )
            return TargetCheckResult(
                ok=True,
                base_ref=base_ref,
                head_ref=head_ref,
                reason=reason,
                releasable_files=releasable,
                non_releasable_files=non_releasable,
                remediation=[],
            )
        return TargetCheckResult(
            ok=False,
            base_ref=base_ref,
            head_ref=head_ref,
            reason=(
                f"Blocked: PR targeting 'release/next' modifies only non-releasable file(s) "
                f"({len(non_releasable)} file(s))."
            ),
            releasable_files=releasable,
            non_releasable_files=non_releasable,
            remediation=[
                "Retarget this PR's base branch from 'release/next' to 'main' "
                "(sync-release.yml automatically rebases 'release/next' onto 'main' after merge).",
                "Or apply the 'allow-release' label if this change must land on 'release/next'.",
            ],
        )

    return TargetCheckResult(
        ok=True,
        base_ref=base_ref,
        head_ref=head_ref,
        reason=f"Allowed: base branch '{base_ref}' is not guarded by PR target policy.",
        releasable_files=releasable,
        non_releasable_files=non_releasable,
        remediation=[],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify that a PR targets the correct branch (main vs. release/next)."
    )
    parser.add_argument("--base-ref", required=True, help="PR target/base branch name.")
    parser.add_argument("--head-ref", required=True, help="PR source/head branch name.")
    parser.add_argument(
        "--base-repo",
        required=True,
        help="Base repository full name (owner/repo).",
    )
    parser.add_argument(
        "--head-repo",
        default="",
        help="Head repository full name (owner/repo), or empty if fork was deleted.",
    )
    parser.add_argument(
        "--is-draft",
        default="false",
        help="Whether the pull request is a draft ('true' or 'false').",
    )
    parser.add_argument(
        "--labels-json",
        default="[]",
        help="JSON array of PR label strings or GitHub label objects.",
    )
    parser.add_argument(
        "--files-json-file",
        default=None,
        help="Path to a JSON file listing PR files (strings, objects, or paginated arrays).",
    )
    parser.add_argument(
        "--file",
        action="append",
        default=[],
        dest="files",
        help="Changed file path (repeatable).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured JSON output on stdout.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        is_draft = parse_bool_flag(args.is_draft, "--is-draft")
        labels = parse_labels_json(args.labels_json)
        all_files: list[str] = list(args.files)
        if args.files_json_file is not None:
            all_files.extend(load_files_json_file(Path(args.files_json_file)))

        result = evaluate_pr_target(
            base_ref=args.base_ref,
            head_ref=args.head_ref,
            base_repo=args.base_repo,
            head_repo=args.head_repo,
            labels=labels,
            files=all_files,
            is_draft=is_draft,
        )
    except CheckError as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        stream = sys.stdout if result.ok else sys.stderr
        print(result.reason, file=stream)
        if not result.ok:
            if result.base_ref == "main" and result.releasable_files:
                print("Releasable files:", file=stream)
                for path in result.releasable_files:
                    print(f"  - {path}", file=stream)
            elif result.base_ref == "release/next" and result.non_releasable_files:
                print("Non-releasable files:", file=stream)
                for path in result.non_releasable_files:
                    print(f"  - {path}", file=stream)
            if result.remediation:
                print("How to fix:", file=stream)
                for step in result.remediation:
                    print(f"  - {step}", file=stream)

    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
