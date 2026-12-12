"""Shared pure-stdlib git execution, path normalization, and security-surface helpers."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import re
import subprocess

_OID_HEX_RE = re.compile(r"[0-9a-f]{40,64}")
_INDEX_SYMLINK_MODE_RE = re.compile(r"^index [0-9a-f]++\.\.[0-9a-f]++ 120000$")
_ACRONYM_BOUNDARY_RE = re.compile(r"(?<=[A-Z])(?=[A-Z][a-z])")
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_ALPHA_NUM_TOKEN_RE = re.compile(r"[a-z0-9]+")

_AUTH_CRYPTO_TOKENS: frozenset[str] = frozenset(
    {
        "auth",
        "authn",
        "authz",
        "oauth",
        "oauth2",
        "security",
        "appsec",
        "crypto",
        "cryptography",
        "secret",
        "secrets",
        "token",
        "tokens",
        "session",
        "sessions",
        "permission",
        "permissions",
        "rbac",
        "acl",
        "jwt",
        "key",
        "keys",
        "apikey",
        "cert",
        "certs",
        "certificate",
        "certificates",
    }
)

_DEPENDENCY_FILENAMES: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "uv.lock",
        "package.json",
        "package-lock.json",
        "cargo.toml",
        "cargo.lock",
        "go.mod",
        "go.sum",
        "poetry.lock",
    }
)

# Strictly linear-time hunk added-line detectors (no nested quantifiers / ReDoS).
_HUNK_SECURITY_RULES: tuple[tuple[str, tuple[tuple[str, re.Pattern[str]], ...]], ...] = (
    (
        "shell_exec",
        (
            ("subprocess", re.compile(r"\bsubprocess\b")),
            ("os.system", re.compile(r"\bos\.system\b")),
            ("os.popen", re.compile(r"\bos\.popen\b")),
            ("shell=True", re.compile(r"\bshell\s*+=\s*+True\b")),
            ("eval(", re.compile(r"\beval\s*+\(")),
            ("exec(", re.compile(r"\bexec\s*+\(")),
            ("shutil.which", re.compile(r"\bshutil\.which\b")),
        ),
    ),
    (
        "filesystem_symlink",
        (
            ("O_NOFOLLOW", re.compile(r"\bO_NOFOLLOW\b")),
            ("symlink", re.compile(r"\bsymlink(?:_to)?\b")),
            ("isjunction", re.compile(r"\bisjunction\b")),
            ("assert_contained_path", re.compile(r"\bassert_contained_path\b")),
            ("chmod", re.compile(r"\bchmod\b")),
            ("chown", re.compile(r"\bchown\b")),
            ("os.open", re.compile(r"\bos\.open\b")),
            ("tempfile", re.compile(r"\btempfile\b")),
        ),
    ),
    (
        "network_api",
        (
            ("urllib", re.compile(r"\burllib\b")),
            ("http.client", re.compile(r"\bhttp\.client\b")),
            ("requests.", re.compile(r"\brequests\.")),
            ("httpx.", re.compile(r"\bhttpx\.")),
            ("aiohttp", re.compile(r"\baiohttp\b")),
            ("fetch(", re.compile(r"\bfetch\s*+\(")),
            ("gh api", re.compile(r"\bgh\s++api\b")),
        ),
    ),
    (
        "ci_permissions_secrets",
        (
            ("create-github-app-token", re.compile(r"create-github-app-token")),
            ("permissions:", re.compile(r"\bpermissions\s*+:")),
            ("secrets.", re.compile(r"\bsecrets\.")),
            ("GITHUB_TOKEN", re.compile(r"\bGITHUB_TOKEN\b")),
            ("id-token:", re.compile(r"\bid-token\s*+:")),
        ),
    ),
    (
        "crypto_deserialization",
        (
            ("pickle", re.compile(r"\bpickle\b")),
            ("yaml.load", re.compile(r"\byaml\.load\b")),
            ("hashlib", re.compile(r"\bhashlib\b")),
            ("hmac", re.compile(r"\bhmac\b")),
            ("ssl.", re.compile(r"\bssl\.")),
            ("jwt", re.compile(r"\bjwt\b")),
        ),
    ),
)


@dataclass(frozen=True)
class SecurityTrigger:
    """Deterministic security-sensitive surface trigger detected from diff paths or hunks."""

    category: str
    path: str
    reasons: tuple[str, ...]


def _run_git(
    cwd: Path,
    *args: str,
    timeout: float | None = 30.0,
) -> subprocess.CompletedProcess[bytes] | None:
    """Run a git command with raw UTF-8 bytes captured (never invokes a shell)."""
    try:
        return subprocess.run(
            ["git", "-C", str(cwd), *args],
            capture_output=True,
            check=False,
            shell=False,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def _decode_utf8(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace")


def _validate_git_ref(
    ref: str,
    *,
    label: str = "base ref",
    error_cls: type[Exception] = ValueError,
) -> str:
    """Reject empty, option-like, whitespace, or control-char git refs."""
    if not isinstance(ref, str) or not ref:
        raise error_cls(f"{label} must be a non-empty git ref")
    if ref.startswith("-"):
        raise error_cls(f"invalid {label} {ref!r}: must not start with '-'")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in ref):
        raise error_cls(
            f"invalid {label} {ref!r}: must not contain whitespace or control characters"
        )
    return ref


def _to_repo_rel(git_path: str, repo_subpath: str) -> tuple[str, bool]:
    """Convert a git-toplevel-relative POSIX path to a `repo_root`-relative POSIX path.

    Returns `(rel_path, inside_repo_subpath)`.
    """
    norm = git_path.lstrip("/")
    if not repo_subpath:
        return norm, True
    prefix = f"{repo_subpath}/"
    if norm.startswith(prefix):
        return norm[len(prefix) :], True
    if norm == repo_subpath:
        return ".", True
    return norm, False


def _normalize_exempt_patterns(patterns: Sequence[str]) -> tuple[str, ...]:
    out: list[str] = []
    for raw in patterns:
        norm = raw.replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        norm = norm.strip("/")
        if norm:
            out.append(norm)
    return tuple(out)


_NON_EXEMPT_POLICY_FILENAMES: frozenset[str] = frozenset(
    {".stewardkit.toml", ".stewardkit.local.toml"}
)


def _is_path_exempt(rel_path: str, exempt_patterns: tuple[str, ...]) -> bool:
    norm = rel_path
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.strip("/")
    if not norm:
        return False
    if PurePosixPath(norm).name.lower() in _NON_EXEMPT_POLICY_FILENAMES:
        return False
    for ex in exempt_patterns:
        if norm == ex or norm.startswith(ex + "/"):
            return True
    return False


def _parse_porcelain_z(raw: str, repo_subpath: str) -> list[str]:
    """Parse `git status --porcelain -z` output into deduplicated repo-relative paths."""
    tokens = raw.split("\0")
    dirty: list[str] = []
    seen: set[str] = set()
    idx = 0
    total = len(tokens)
    while idx < total:
        entry = tokens[idx]
        idx += 1
        if not entry or len(entry) < 4:
            continue
        xy = entry[:2]
        path_str = entry[3:]
        rel, _inside = _to_repo_rel(path_str, repo_subpath)
        if rel and rel not in seen:
            seen.add(rel)
            dirty.append(rel)
        # In porcelain v1 -z, rename/copy entries append an extra NUL-terminated source path.
        if "R" in xy or "C" in xy:
            if idx < total:
                idx += 1
    return dirty


def _normalize_match_path(rel_path: str) -> str:
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _detect_path_security_categories(rel_path: str) -> list[tuple[str, str]]:
    """Inspect a single repo-relative path for security-sensitive categories."""
    norm = _normalize_match_path(rel_path)
    if not norm:
        return []
    posix = PurePosixPath(norm)
    name = posix.name
    lower_name = name.lower()
    lower_norm = norm.lower()

    hits: list[tuple[str, str]] = []

    if lower_norm.startswith(".github/workflows/") or lower_norm.startswith(".github/actions/"):
        hits.append(("ci_workflow", "path under .github/workflows or .github/actions"))

    if (
        lower_norm.startswith("scripts/")
        or lower_name.startswith("dockerfile")
        or lower_name.startswith("docker-compose")
        or lower_name.endswith(".tf")
        or lower_name.endswith(".tfvars")
        or lower_name == "makefile"
        or lower_name.startswith("makefile.")
    ):
        hits.append(("build_release_script", "build, container, IaC, or release script path"))

    if lower_name in _DEPENDENCY_FILENAMES or (
        lower_name.startswith("requirements") and lower_name.endswith(".txt")
    ):
        hits.append(("dependencies_packaging", f"dependency or packaging manifest ({name})"))

    if lower_name == ".stewardkit.toml":
        hits.append(("workflow_policy_config", "workflow policy/tests.command config"))

    matched_tokens: list[str] = []
    seen_tok: set[str] = set()
    for part in posix.parts:
        split_acronym = _ACRONYM_BOUNDARY_RE.sub("_", part)
        candidates = (split_acronym, part) if split_acronym != part else (part,)
        for cand in candidates:
            split_camel = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", cand).lower()
            for tok in _ALPHA_NUM_TOKEN_RE.findall(split_camel):
                if tok in _AUTH_CRYPTO_TOKENS and tok not in seen_tok:
                    seen_tok.add(tok)
                    matched_tokens.append(tok)
    if matched_tokens:
        hits.append(
            (
                "auth_crypto_secrets",
                f"path matches auth/crypto/secrets token(s): {', '.join(matched_tokens)}",
            )
        )

    return hits


def _extract_diff_header_dst_path(raw_line: str, repo_subpath: str) -> str:
    """Extract the destination repo-relative path from a `diff --git ...` header."""
    rest = raw_line[len("diff --git ") :]
    if not rest:
        return ""
    git_path = ""
    if len(rest) >= 5 and len(rest) % 2 == 1 and rest.startswith("a/"):
        mid = len(rest) // 2
        if rest[mid] == " " and rest[mid + 1 : mid + 3] == "b/" and rest[2:mid] == rest[mid + 3 :]:
            git_path = rest[mid + 3 :]
    if not git_path:
        if rest.endswith('"') and ' "b/' in rest:
            git_path = rest.rsplit(' "b/', 1)[1][:-1]
        elif " b/" in rest:
            git_path = rest.rsplit(" b/", 1)[1]
        elif " " in rest:
            candidate = rest.rsplit(" ", 1)[1]
            if candidate.startswith('"') and candidate.endswith('"') and len(candidate) >= 2:
                candidate = candidate[1:-1]
            git_path = candidate[2:] if candidate.startswith("b/") else candidate
    if not git_path:
        return ""
    rel, inside = _to_repo_rel(git_path, repo_subpath)
    return rel if inside else git_path


def detect_security_surfaces(
    paths: Sequence[str],
    diff_text: str = "",
    *,
    repo_subpath: str = "",
) -> list[SecurityTrigger]:
    """Deterministically detect security-sensitive surfaces from paths and added diff lines.

    Uses strictly linear-time pattern checks across file paths, git symlink mode
    headers (`120000`), and added (`+`) hunk lines (ignoring `+++` diff headers).
    """
    grouped: dict[tuple[str, str], list[str]] = {}

    def _add(category: str, path: str, reason: str) -> None:
        key = (category, path)
        bucket = grouped.setdefault(key, [])
        if reason not in bucket:
            bucket.append(reason)

    for rel_path in paths:
        if not rel_path:
            continue
        for category, reason in _detect_path_security_categories(rel_path):
            _add(category, rel_path, reason)

    if diff_text:
        current_path = ""
        header_fallback_path = ""
        in_hunk = False
        pending_symlink_mode = False

        def _flush_pending_symlink() -> None:
            nonlocal pending_symlink_mode
            if not pending_symlink_mode:
                return
            target_path = current_path or header_fallback_path
            if target_path:
                _add(
                    "filesystem_symlink",
                    target_path,
                    "git diff introduces symlink mode 120000",
                )
            pending_symlink_mode = False

        for raw_line in diff_text.split("\n"):
            if raw_line.endswith("\r"):
                raw_line = raw_line[:-1]
            if raw_line.startswith("diff --git "):
                _flush_pending_symlink()
                in_hunk = False
                current_path = ""
                pending_symlink_mode = False
                header_fallback_path = _extract_diff_header_dst_path(raw_line, repo_subpath)
                continue
            if not in_hunk and (
                raw_line in {"new file mode 120000", "new mode 120000"}
                or _INDEX_SYMLINK_MODE_RE.fullmatch(raw_line) is not None
            ):
                pending_symlink_mode = True
                continue
            if not in_hunk and raw_line.startswith(("rename to ", "copy to ")):
                dest = raw_line.split(" ", 2)[2]
                if dest.startswith('"') and dest.endswith('"') and len(dest) >= 2:
                    dest = dest[1:-1]
                rel, inside = _to_repo_rel(dest, repo_subpath)
                header_fallback_path = rel if inside else dest
                continue
            if not in_hunk and raw_line.startswith("+++ "):
                target = raw_line[4:]
                if "\t" in target:
                    target = target.split("\t", 1)[0]
                if target == "/dev/null":
                    current_path = ""
                else:
                    git_path = target[2:] if target.startswith("b/") else target
                    rel, inside = _to_repo_rel(git_path, repo_subpath)
                    current_path = rel if inside else git_path
                if pending_symlink_mode and current_path:
                    _add(
                        "filesystem_symlink",
                        current_path,
                        "git diff introduces symlink mode 120000",
                    )
                    pending_symlink_mode = False
                continue
            if raw_line.startswith("@@ "):
                in_hunk = True
                continue
            if not in_hunk or not current_path or not raw_line.startswith("+"):
                continue
            added = raw_line[1:]
            for category, rules in _HUNK_SECURITY_RULES:
                for label, pattern in rules:
                    if pattern.search(added) is not None:
                        _add(category, current_path, f"added line matches {label}")

        _flush_pending_symlink()

    triggers = [
        SecurityTrigger(category=cat, path=path, reasons=tuple(reasons))
        for (cat, path), reasons in sorted(grouped.items(), key=lambda kv: (kv[0][0], kv[0][1]))
    ]
    return triggers
