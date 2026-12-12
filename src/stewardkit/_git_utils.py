"""Shared pure-stdlib git execution, path normalization, and audit-surface helpers."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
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


@dataclass(frozen=True)
class PerformanceTrigger:
    """Deterministic performance-sensitive surface trigger detected from diff paths or hunks."""

    category: str
    path: str
    reasons: tuple[str, ...]


_PERF_SKIPPED_DIRS: frozenset[str] = frozenset({"tests", "test", "__tests__", "docs"})
_PERF_DB_QUERY_TOKENS: frozenset[str] = frozenset(
    {
        "query",
        "queries",
        "repo",
        "repository",
        "store",
        "cache",
        "index",
        "migration",
        "schema",
    }
)
_PERF_PARSER_PIPELINE_TOKENS: frozenset[str] = frozenset(
    {
        "parser",
        "lexer",
        "scanner",
        "tokenizer",
        "worker",
        "pipeline",
        "codec",
        "serializer",
        "renderer",
    }
)
_PERF_UI_SHADER_EXTS: frozenset[str] = frozenset(
    {".tsx", ".jsx", ".vue", ".svelte", ".wgsl", ".glsl", ".hlsl", ".gdshader"}
)
_PERF_BUILD_CONFIG_PREFIXES: tuple[str, ...] = (
    "webpack",
    "vite.config",
    "next.config",
    "rollup.config",
    "esbuild",
)

# Strictly linear-time hunk added-line performance detectors (zero ReDoS risk).
_LOOP_HEADER_RE = re.compile(r"^(?:async\s++)?(?:for|while)\b")
_SORT_CALL_RE = re.compile(r"(?:\.sort|\bsorted)\s*+\(")

_HUNK_PERFORMANCE_RULES: tuple[tuple[str, tuple[tuple[str, re.Pattern[str]], ...]], ...] = (
    (
        "nested_loops_complexity",
        (("itertools.product(", re.compile(r"\bitertools\.product\s*+\(")),),
    ),
    (
        "regex_scanning",
        (
            ("re.compile(", re.compile(r"\bre\.compile\s*+\(")),
            ("re.search(", re.compile(r"\bre\.search\s*+\(")),
            ("re.match(", re.compile(r"\bre\.match\s*+\(")),
            ("re.findall(", re.compile(r"\bre\.findall\s*+\(")),
            ("re.finditer(", re.compile(r"\bre\.finditer\s*+\(")),
            ("re.sub(", re.compile(r"\bre\.sub\s*+\(")),
            ("Regex::new(", re.compile(r"\bRegex::new\s*+\(")),
            ("regexp.MustCompile(", re.compile(r"\bregexp\.MustCompile\s*+\(")),
        ),
    ),
    (
        "filesystem_io",
        (
            ("os.walk", re.compile(r"\bos\.walk\s*+\(")),
            ("rglob", re.compile(r"\brglob\s*+\(")),
            ("glob", re.compile(r"\.glob\s*+\(")),
            ("os.scandir", re.compile(r"\bos\.scandir\s*+\(")),
            ("read_text", re.compile(r"\.read_text\s*+\(")),
            ("read_bytes", re.compile(r"\.read_bytes\s*+\(")),
            ("fs.readFileSync", re.compile(r"\bfs\.readFileSync\s*+\(")),
            ("os.ReadFile", re.compile(r"\bos\.ReadFile\s*+\(")),
        ),
    ),
    (
        "db_orm_query",
        (
            ("SELECT ", re.compile(r"\bSELECT\s++")),
            ("JOIN ", re.compile(r"\bJOIN\s++")),
            (".execute(", re.compile(r"\.execute\s*+\(")),
            (".executemany(", re.compile(r"\.executemany\s*+\(")),
            (".fetchall(", re.compile(r"\.fetchall\s*+\(")),
            (".objects.", re.compile(r"\.objects\.")),
            (".query(", re.compile(r"\.query\s*+\(")),
        ),
    ),
    (
        "network_subprocess",
        (
            ("subprocess.run(", re.compile(r"\bsubprocess\.run\s*+\(")),
            ("subprocess.Popen(", re.compile(r"\bsubprocess\.Popen\s*+\(")),
            ("requests.", re.compile(r"\brequests\.")),
            ("httpx.", re.compile(r"\bhttpx\.")),
            ("urllib.", re.compile(r"\burllib\.")),
            ("fetch(", re.compile(r"\bfetch\s*+\(")),
        ),
    ),
    (
        "serialization_compression",
        (
            ("json.loads(", re.compile(r"\bjson\.loads\s*+\(")),
            ("json.dumps(", re.compile(r"\bjson\.dumps\s*+\(")),
            ("csv.reader(", re.compile(r"\bcsv\.reader\s*+\(")),
            ("gzip.", re.compile(r"\bgzip\.")),
            ("zlib.", re.compile(r"\bzlib\.")),
            ("tarfile.", re.compile(r"\btarfile\.")),
            ("zipfile.", re.compile(r"\bzipfile\.")),
        ),
    ),
    (
        "concurrency_locks",
        (
            ("threading.", re.compile(r"\bthreading\.")),
            ("asyncio.", re.compile(r"\basyncio\.")),
            ("multiprocessing.", re.compile(r"\bmultiprocessing\.")),
            ("Lock(", re.compile(r"\bLock\s*+\(")),
            ("RLock(", re.compile(r"\bRLock\s*+\(")),
            ("Semaphore(", re.compile(r"\bSemaphore\s*+\(")),
        ),
    ),
)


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


def _extract_path_tokens(posix: PurePosixPath) -> list[str]:
    """Extract deduplicated lowercase alphanumeric tokens from POSIX path components."""
    tokens: list[str] = []
    seen: set[str] = set()
    for part in posix.parts:
        split_acronym = _ACRONYM_BOUNDARY_RE.sub("_", part)
        candidates = (split_acronym, part) if split_acronym != part else (part,)
        for cand in candidates:
            split_camel = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", cand).lower()
            for tok in _ALPHA_NUM_TOKEN_RE.findall(split_camel):
                if tok not in seen:
                    seen.add(tok)
                    tokens.append(tok)
    return tokens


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

    matched_tokens = [tok for tok in _extract_path_tokens(posix) if tok in _AUTH_CRYPTO_TOKENS]
    if matched_tokens:
        hits.append(
            (
                "auth_crypto_secrets",
                f"path matches auth/crypto/secrets token(s): {', '.join(matched_tokens)}",
            )
        )

    return hits


def _is_perf_skipped_path(rel_path: str) -> bool:
    """Return True for test or documentation paths excluded from performance audit triggers."""
    norm = _normalize_match_path(rel_path)
    if not norm:
        return True
    posix = PurePosixPath(norm.lower())
    parts = posix.parts
    if not parts:
        return True
    if any(part in _PERF_SKIPPED_DIRS for part in parts[:-1]):
        return True
    name = posix.name
    if name.endswith((".md", ".markdown", ".rst")):
        return True
    if name.startswith("test_"):
        return True
    if "_test." in name or ".test." in name or ".spec." in name:
        return True
    return False


def _detect_path_performance_categories(rel_path: str) -> list[tuple[str, str]]:
    """Inspect a single non-test/non-doc repo-relative path for performance-sensitive categories."""
    if _is_perf_skipped_path(rel_path):
        return []
    norm = _normalize_match_path(rel_path)
    if not norm:
        return []
    posix = PurePosixPath(norm)
    name = posix.name
    lower_name = name.lower()
    lower_norm = norm.lower()
    parts_lower = tuple(p.lower() for p in posix.parts)
    suffix = posix.suffix.lower()

    hits: list[tuple[str, str]] = []
    tokens = _extract_path_tokens(posix)

    if lower_name.endswith(".sql"):
        hits.append(("database_query", f"SQL file ({name})"))
    if lower_norm.startswith("migrations/") or "migrations" in parts_lower[:-1]:
        hits.append(("database_query", "database migration path"))
    db_tokens = [tok for tok in tokens if tok in _PERF_DB_QUERY_TOKENS]
    if db_tokens:
        hits.append(
            (
                "database_query",
                f"path matches database/cache/query token(s): {', '.join(db_tokens)}",
            )
        )

    parser_tokens = [tok for tok in tokens if tok in _PERF_PARSER_PIPELINE_TOKENS]
    if parser_tokens:
        hits.append(
            (
                "parser_pipeline",
                f"path matches parser/pipeline/worker token(s): {', '.join(parser_tokens)}",
            )
        )

    if suffix in _PERF_UI_SHADER_EXTS:
        hits.append(("ui_shader_render", f"UI/shader render file ({suffix})"))

    if lower_name.startswith(_PERF_BUILD_CONFIG_PREFIXES) or (
        lower_name.startswith("tsconfig") and lower_name.endswith(".json")
    ):
        hits.append(("build_bundle_config", f"build/bundle configuration ({name})"))

    return hits


def _parse_diff_plus_path(raw_line: str, repo_subpath: str) -> str:
    """Extract normalized destination path from a `+++ ` diff header outside hunks."""
    target = raw_line[4:]
    if "\t" in target:
        target = target.split("\t", 1)[0]
    if target == "/dev/null":
        return ""
    if target.startswith('"') and target.endswith('"') and len(target) >= 2:
        target = target[1:-1]
    git_path = target[2:] if target.startswith("b/") else target
    rel, inside = _to_repo_rel(git_path, repo_subpath)
    return rel if inside else git_path


def _iter_diff_records(
    diff_text: str,
    *,
    repo_subpath: str = "",
) -> Iterator[tuple[str, str, int, str]]:
    """Yield hardened `(kind, path, hunk_index, text)` records from unified diff text.

    Splits strictly on LF (`"\\n"`, stripping at most one trailing `"\\r"`), never
    calling `.splitlines()`, and tracks explicit `in_hunk` state so lines inside a
    hunk cannot spoof `+++ ` or symlink-mode headers.
    """
    if not diff_text:
        return

    current_path = ""
    header_fallback_path = ""
    in_hunk = False
    hunk_index = 0
    pending_symlink_mode = False

    for raw_line in diff_text.split("\n"):
        if raw_line.endswith("\r"):
            raw_line = raw_line[:-1]
        if raw_line.startswith("diff --git "):
            if pending_symlink_mode:
                target_path = current_path or header_fallback_path
                if target_path:
                    yield ("symlink", target_path, hunk_index, "")
                pending_symlink_mode = False
            in_hunk = False
            current_path = ""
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
            current_path = _parse_diff_plus_path(raw_line, repo_subpath)
            if pending_symlink_mode and current_path:
                yield ("symlink", current_path, hunk_index, "")
                pending_symlink_mode = False
            continue
        if raw_line.startswith("@@ "):
            in_hunk = True
            hunk_index += 1
            continue
        if not in_hunk or not current_path or not raw_line.startswith("+"):
            continue
        yield ("added", current_path, hunk_index, raw_line[1:])

    if pending_symlink_mode:
        target_path = current_path or header_fallback_path
        if target_path:
            yield ("symlink", target_path, hunk_index, "")


def _iter_diff_added_lines(
    diff_text: str,
    *,
    repo_subpath: str = "",
) -> Iterator[tuple[str, int, str]]:
    """Yield `(path, hunk_index, added_line)` from unified diff text in linear time."""
    for kind, path, hunk_index, text in _iter_diff_records(
        diff_text, repo_subpath=repo_subpath
    ):
        if kind == "added":
            yield path, hunk_index, text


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
        for kind, current_path, _hunk_idx, added in _iter_diff_records(
            diff_text, repo_subpath=repo_subpath
        ):
            if kind == "symlink":
                _add(
                    "filesystem_symlink",
                    current_path,
                    "git diff introduces symlink mode 120000",
                )
                continue
            for category, rules in _HUNK_SECURITY_RULES:
                for label, pattern in rules:
                    if pattern.search(added) is not None:
                        _add(category, current_path, f"added line matches {label}")

    triggers = [
        SecurityTrigger(category=cat, path=path, reasons=tuple(reasons))
        for (cat, path), reasons in sorted(grouped.items(), key=lambda kv: (kv[0][0], kv[0][1]))
    ]
    return triggers


def detect_performance_surfaces(
    paths: Sequence[str],
    diff_text: str = "",
    *,
    repo_subpath: str = "",
) -> list[PerformanceTrigger]:
    """Deterministically detect performance-sensitive surfaces from paths and added diff lines.

    Skips test and documentation paths and uses strictly linear-time pattern checks
    across file paths and added (`+`) hunk lines (with per-hunk loop indentation tracking).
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
        for category, reason in _detect_path_performance_categories(rel_path):
            _add(category, rel_path, reason)

    if diff_text:
        last_hunk_key: tuple[str, int] | None = None
        loop_indent_stack: list[int] = []

        for current_path, hunk_idx, added in _iter_diff_added_lines(
            diff_text, repo_subpath=repo_subpath
        ):
            if _is_perf_skipped_path(current_path):
                continue
            hunk_key = (current_path, hunk_idx)
            if hunk_key != last_hunk_key:
                last_hunk_key = hunk_key
                loop_indent_stack.clear()

            stripped = added.strip()
            if stripped and not stripped.startswith(("#", "//", "/*", "*")):
                expanded = added.expandtabs(4)
                indent = len(expanded) - len(expanded.lstrip(" "))
                while loop_indent_stack and indent <= loop_indent_stack[-1]:
                    loop_indent_stack.pop()
                if _LOOP_HEADER_RE.match(stripped) is not None:
                    if loop_indent_stack:
                        _add(
                            "nested_loops_complexity",
                            current_path,
                            "added nested loop inside hunk",
                        )
                    loop_indent_stack.append(indent)
                elif loop_indent_stack and _SORT_CALL_RE.search(added) is not None:
                    _add(
                        "nested_loops_complexity",
                        current_path,
                        "added line sorts inside loop",
                    )

            for category, rules in _HUNK_PERFORMANCE_RULES:
                for label, pattern in rules:
                    if pattern.search(added) is not None:
                        _add(category, current_path, f"added line matches {label}")

    return [
        PerformanceTrigger(category=cat, path=path, reasons=tuple(reasons))
        for (cat, path), reasons in sorted(grouped.items(), key=lambda kv: (kv[0][0], kv[0][1]))
    ]
