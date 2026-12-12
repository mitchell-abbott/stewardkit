"""Registry-enforced 27-language and 8-domain performance audit specifications.

Every language in `stewardkit.test_parsers.registry.ALL_LANGUAGE_ADAPTERS` MUST
have an explicit `LanguagePerfSpec` entry in `LANGUAGE_PERF_SPECS`. Additional
UI, game-engine, mobile-layout, desktop, notebook, container, serverless, and
bundler surfaces are defined in `EXTRA_SURFACE_PERF_SPECS`.

All regexes in this module are strictly linear-time (possessive quantifiers or
fixed bounds; zero nested quantifiers / ReDoS risk), and every hunk/prescreen
rule carries a non-empty case-sensitive literal `needle` that is a required
substring of its regex so non-matching lines exit via a C-level substring check.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from typing import Any


@dataclass(frozen=True)
class PerfHunkRule:
    """Extension/path-scoped unified-diff added-line performance trigger rule."""

    category: str
    reason: str
    needle: str
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class PerfPrescreenRule:
    """Extension/path-scoped advisory WARN static performance pre-screen rule."""

    rule_id: str
    summary: str
    needle: str
    pattern: re.Pattern[str]
    exclude_pattern: re.Pattern[str] | None = None


@dataclass(frozen=True)
class LanguagePerfSpec:
    """Performance audit surface specification for one language or file family."""

    name: str
    extensions: tuple[str, ...]
    path_globs: tuple[str, ...]
    skills_domain: str
    perf_domains: tuple[str, ...]
    path_category: str | None
    hunk_rules: tuple[PerfHunkRule, ...]
    prescreen_rules: tuple[PerfPrescreenRule, ...]
    glob_extensions: tuple[str, ...] = ()


PERFORMANCE_DOMAIN_GUIDANCE: dict[str, tuple[str, str]] = {
    "web_core_web_vitals": (
        "Web & Core Web Vitals",
        "Audit LCP (<=2.5s: render-blocking JS/CSS, hero preload/fetchpriority, SSR waterfalls, "
        "image sizing), INP (<=200ms: long tasks >50ms, forced reflow/layout thrashing, "
        "unvirtualized lists, unthrottled scroll/input handlers, storage thrashing), CLS (<=0.1: "
        "missing img/video width/height/aspect-ratio, font-display, layout-animating keyframes), "
        "and bundle/hydration weight (barrel imports, oversized client boundaries).",
    ),
    "mobile_ui_runtime": (
        "Mobile UI & Runtime",
        "Audit 60/120Hz frame pacing and jank, main-thread blocking (runBlocking, "
        "DispatchQueue.main.sync, sync disk/network I/O), cold-start latency (TTID/TTFD), "
        "list virtualization and recomposition/rebuild storms, bitmap/memory leaks and retain "
        "cycles, and battery/sensor polling.",
    ),
    "game_engine_realtime": (
        "Game Engines & Real-Time Graphics",
        "Audit frame budget (16.6ms @ 60fps / 8.3ms @ 120fps), per-frame GC/heap allocations "
        "(LINQ, boxing, WaitForSeconds, string concat, unreserved containers), per-frame "
        "scene/actor lookups, synchronous asset/scene loading hitches, physics/raycast hotspots, "
        "draw calls/material instancing/LOD/pooling, shader overdraw/branching/discard, and "
        "per-tick netcode/RPC floods.",
    ),
    "desktop_ipc_runtime": (
        "Desktop & Cross-Platform IPC",
        "Audit synchronous IPC (sendSync) blocking renderer/UI threads, blocking main-process or "
        "async command threads with sync I/O, oversized IPC serialization payloads, "
        "window/resource leaks, and app bundle weight.",
    ),
    "ai_ml_data_pipeline": (
        "AI / LLM & ML / Data Pipelines",
        "Audit sequential LLM/embedding API calls inside loops vs. batching/concurrency, missing "
        "response streaming (TTFT), unbounded prompt/context growth, Pandas iterrows()/loop "
        "concat() O(N^2) copies, missing torch.inference_mode() or GPU-CPU sync inside loops, "
        "and unchunked dataset/parser streaming.",
    ),
    "database_cache_search": (
        "Database, Cache & Search",
        "Audit N+1 ORM/GraphQL queries and missing eager loading/DataLoader, full table/DynamoDB "
        "scans or leading-wildcard LIKE '%', missing indexes or unbounded result sets (missing "
        "LIMIT/cursor pagination), Redis KEYS * / missing pipelines or TTLs, and cache stampedes.",
    ),
    "api_network_realtime": (
        "API, Realtime, Async & Serverless",
        "Audit async event-loop starvation (sync blocking I/O inside async functions), "
        "per-request HTTP/DB client creation without connection pooling, missing "
        "timeouts/backpressure, unbounded WebSocket/queue fan-out, missing API pagination, and "
        "serverless cold-start bloat.",
    ),
    "systems_memory_build": (
        "Systems, Memory, Concurrency & Containers",
        "Audit algorithmic complexity (O(N^2) loops/sorts, ReDoS), unbounded file/memory loads, "
        "lock contention or locks held across I/O/.await, hot-loop allocations/copies "
        "(clone/Sprintf/endl/+= array or string concat/defer in loops), Dockerfile/build "
        "layer-cache busting, and unbounded log/metric cardinality.",
    ),
}

CATEGORY_TO_PERF_DOMAIN: dict[str, str] = {
    # Universal & existing categories
    "nested_loops_complexity": "systems_memory_build",
    "regex_scanning": "systems_memory_build",
    "filesystem_io": "systems_memory_build",
    "serialization_compression": "systems_memory_build",
    "concurrency_locks": "systems_memory_build",
    "parser_pipeline": "systems_memory_build",
    "db_orm_query": "database_cache_search",
    "database_query": "database_cache_search",
    "network_subprocess": "api_network_realtime",
    "ui_shader_render": "web_core_web_vitals",
    "build_bundle_config": "web_core_web_vitals",
    "perf_prescreen": "systems_memory_build",
    # Domain-specific categories
    "web_core_web_vitals": "web_core_web_vitals",
    "mobile_ui_render": "mobile_ui_runtime",
    "mobile_ui_lifecycle": "mobile_ui_runtime",
    "game_engine_render": "game_engine_realtime",
    "game_frame_loop_gc": "game_engine_realtime",
    "desktop_ipc_runtime": "desktop_ipc_runtime",
    "ai_ml_data_pipeline": "ai_ml_data_pipeline",
    "iac_policy_cloud": "systems_memory_build",
    "systems_memory_runtime": "systems_memory_build",
}

_PRESCREEN_RULE_TO_PERF_DOMAIN: dict[str, str] = {
    "perf_web_render_blocking": "web_core_web_vitals",
    "perf_web_img_dimensions": "web_core_web_vitals",
    "perf_web_layout_thrash": "web_core_web_vitals",
    "perf_mobile_main_thread_block": "mobile_ui_runtime",
    "perf_game_frame_hotspot": "game_engine_realtime",
    "perf_desktop_sync_ipc": "desktop_ipc_runtime",
    "perf_async_blocking_io": "api_network_realtime",
    "perf_data_antipattern": "database_cache_search",
    "perf_lang_antipattern": "systems_memory_build",
    "perf_nested_quantifier_regex": "systems_memory_build",
    "perf_unbounded_file_read": "systems_memory_build",
    "perf_hot_loop_call": "systems_memory_build",
}

_SHADER_GAME_EXTS: frozenset[str] = frozenset(
    {
        ".gd",
        ".gdshader",
        ".tscn",
        ".tres",
        ".shader",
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
        ".uproject",
        ".uplugin",
    }
)

_PRESCREEN_RULE_ID_RE = re.compile(r"perf_prescreen\s++\[([a-z0-9_]++)\]")


def _hr(category: str, reason: str, needle: str, pattern: str) -> PerfHunkRule:
    return PerfHunkRule(
        category=category,
        reason=reason,
        needle=needle,
        pattern=re.compile(pattern),
    )


def _pr(
    rule_id: str,
    summary: str,
    needle: str,
    pattern: str,
    *,
    exclude: str | None = None,
) -> PerfPrescreenRule:
    return PerfPrescreenRule(
        rule_id=rule_id,
        summary=summary,
        needle=needle,
        pattern=re.compile(pattern),
        exclude_pattern=re.compile(exclude) if exclude is not None else None,
    )


# Explicit performance specifications for ALL 27 languages in `ALL_LANGUAGE_ADAPTERS`.
LANGUAGE_PERF_SPECS: dict[str, LanguagePerfSpec] = {
    "Python": LanguagePerfSpec(
        name="Python",
        extensions=(".py", ".pyi"),
        path_globs=(),
        skills_domain="backend",
        perf_domains=(
            "ai_ml_data_pipeline",
            "database_cache_search",
            "api_network_realtime",
            "systems_memory_build",
        ),
        path_category=None,
        hunk_rules=(
            _hr(
                "ai_ml_data_pipeline",
                "added line matches Pandas iterrows()",
                ".iterrows",
                r"\.iterrows\s*+\(",
            ),
            _hr(
                "ai_ml_data_pipeline",
                "added line matches pd.concat()",
                "pd.concat",
                r"\bpd\.concat\s*+\(",
            ),
            _hr(
                "ai_ml_data_pipeline",
                "added line matches LLM chat.completions.create()",
                "chat.completions.create",
                r"\bchat\.completions\.create\s*+\(",
            ),
            _hr(
                "ai_ml_data_pipeline",
                "added line matches LLM embeddings.create()",
                "embeddings.create",
                r"\bembeddings\.create\s*+\(",
            ),
            _hr(
                "ai_ml_data_pipeline",
                "added line matches LLM messages.create()",
                "messages.create",
                r"\bmessages\.create\s*+\(",
            ),
            _hr(
                "ai_ml_data_pipeline",
                "added line matches model.generate()",
                "model.generate",
                r"\bmodel\.generate\s*+\(",
            ),
            _hr(
                "ai_ml_data_pipeline",
                "added line matches PyTorch DataLoader()",
                "DataLoader",
                r"\bDataLoader\s*+\(",
            ),
            _hr(
                "db_orm_query",
                "added line matches Redis KEYS * wildcard scan",
                ".keys",
                r"\.keys\s*+\(\s*+[\"']\*[\"']\s*+\)",
            ),
            _hr(
                "network_subprocess",
                "added line matches aiohttp.ClientSession()",
                "aiohttp.ClientSession",
                r"\baiohttp\.ClientSession\s*+\(",
            ),
            _hr(
                "network_subprocess",
                "added line matches httpx.AsyncClient()",
                "httpx.AsyncClient",
                r"\bhttpx\.AsyncClient\s*+\(",
            ),
            _hr(
                "network_subprocess",
                "added line matches websockets usage",
                "websockets.",
                r"\bwebsockets\.",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_data_antipattern",
                "Pandas iterrows() iterates row-by-row in Python; prefer vectorized ops or itertuples()",
                ".iterrows",
                r"\.iterrows\s*+\(",
            ),
            _pr(
                "perf_data_antipattern",
                "Redis KEYS * blocks the event loop across the entire keyspace; use SCAN instead",
                ".keys",
                r"\.keys\s*+\(\s*+[\"']\*[\"']\s*+\)",
            ),
            _pr(
                "perf_data_antipattern",
                "Spark DataFrame/RDD .collect() pulls the full distributed dataset into driver memory",
                ".collect",
                r"\b(?:df|rdd|spark|frame|dataset)[A-Za-z0-9_]*+\.collect\s*+\(\s*+\)",
            ),
        ),
    ),
    "JS/TS/TSX": LanguagePerfSpec(
        name="JS/TS/TSX",
        extensions=(".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"),
        path_globs=(),
        skills_domain="backend",
        perf_domains=(
            "web_core_web_vitals",
            "desktop_ipc_runtime",
            "api_network_realtime",
            "database_cache_search",
            "systems_memory_build",
        ),
        path_category=None,
        hunk_rules=(
            _hr(
                "web_core_web_vitals",
                "added line matches getBoundingClientRect() layout read",
                "getBoundingClientRect",
                r"\bgetBoundingClientRect\s*+\(",
            ),
            _hr(
                "web_core_web_vitals",
                "added line matches DOM offset layout geometry read",
                ".offset",
                r"\.offset(?:Height|Width|Top|Left)\b",
            ),
            _hr(
                "web_core_web_vitals",
                "added line matches DOM scroll layout geometry read",
                ".scroll",
                r"\.scroll(?:Height|Width|Top|Left)\b",
            ),
            _hr(
                "web_core_web_vitals",
                "added line matches getComputedStyle() style recalculation",
                "getComputedStyle",
                r"\bgetComputedStyle\s*+\(",
            ),
            _hr(
                "web_core_web_vitals",
                "added line matches synchronous localStorage access",
                "localStorage.",
                r"\blocalStorage\.",
            ),
            _hr(
                "web_core_web_vitals",
                "added line matches React useEffect() lifecycle hook",
                "useEffect",
                r"\buseEffect\s*+\(",
            ),
            _hr(
                "desktop_ipc_runtime",
                "added line matches Electron synchronous ipcRenderer.sendSync()",
                "ipcRenderer.sendSync",
                r"\bipcRenderer\.sendSync\s*+\(",
            ),
            _hr(
                "desktop_ipc_runtime",
                "added line matches Electron ipcMain handler",
                "ipcMain.",
                r"\bipcMain\.(?:handle|on)\s*+\(",
            ),
            _hr(
                "desktop_ipc_runtime",
                "added line matches Electron BrowserWindow creation",
                "BrowserWindow",
                r"\bnew\s++BrowserWindow\s*+\(",
            ),
            _hr(
                "network_subprocess",
                "added line matches synchronous child_process execSync()",
                "execSync",
                r"\bexecSync\s*+\(",
            ),
            _hr(
                "network_subprocess",
                "added line matches axios HTTP client call",
                "axios.",
                r"\baxios\.",
            ),
            _hr(
                "network_subprocess",
                "added line matches WebSocket client",
                "WebSocket",
                r"\bnew\s++WebSocket\s*+\(",
            ),
            _hr(
                "ai_ml_data_pipeline",
                "added line matches LLM chat.completions.create()",
                "chat.completions.create",
                r"\bchat\.completions\.create\s*+\(",
            ),
            _hr(
                "ai_ml_data_pipeline",
                "added line matches LLM embeddings.create()",
                "embeddings.create",
                r"\bembeddings\.create\s*+\(",
            ),
            _hr(
                "db_orm_query",
                "added line matches Prisma ORM query",
                "prisma.",
                r"\bprisma\.[A-Za-z_][A-Za-z0-9_]*+\.(?:findMany|findFirst|findUnique|queryRaw)\s*+\(",
            ),
            _hr(
                "db_orm_query",
                "added line matches ORM .findMany() query",
                ".findMany",
                r"\.findMany\s*+\(",
            ),
            _hr(
                "regex_scanning",
                "added line matches new RegExp()",
                "RegExp",
                r"\bnew\s++RegExp\s*+\(",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_desktop_sync_ipc",
                "Electron ipcRenderer.sendSync() blocks the renderer UI thread until the main process responds",
                "ipcRenderer.sendSync",
                r"\bipcRenderer\.sendSync\s*+\(",
            ),
            _pr(
                "perf_async_blocking_io",
                "Synchronous Node fs.readFileSync blocks the event loop; prefer async fs.promises",
                "fs.readFileSync",
                r"\bfs\.readFileSync\s*+\(",
            ),
            _pr(
                "perf_async_blocking_io",
                "Synchronous execSync() blocks the Node.js event loop; prefer async execFile/spawn",
                "execSync",
                r"\bexecSync\s*+\(",
            ),
            _pr(
                "perf_data_antipattern",
                "Redis keys('*') blocks the server across the entire keyspace; use SCAN instead",
                ".keys",
                r"\.keys\s*+\(\s*+[\"']\*[\"']\s*+\)",
            ),
        ),
    ),
    "Go": LanguagePerfSpec(
        name="Go",
        extensions=(".go",),
        path_globs=(),
        skills_domain="backend",
        perf_domains=(
            "api_network_realtime",
            "database_cache_search",
            "systems_memory_build",
        ),
        path_category=None,
        hunk_rules=(
            _hr(
                "systems_memory_runtime",
                "added line matches Go fmt.Sprintf() allocation",
                "fmt.Sprintf",
                r"\bfmt\.Sprintf\s*+\(",
            ),
            _hr(
                "systems_memory_runtime",
                "added line matches Go sync.Mutex/RWMutex lock",
                "sync.",
                r"\bsync\.(?:RW)?Mutex\b",
            ),
            _hr(
                "systems_memory_runtime",
                "added line matches Go io.ReadAll() unbounded stream read",
                "io.ReadAll",
                r"\bio\.ReadAll\s*+\(",
            ),
            _hr(
                "network_subprocess",
                "added line matches Go http.Client creation",
                "http.Client",
                r"\bhttp\.Client\s*+\{",
            ),
            _hr(
                "network_subprocess",
                "added line matches Go http.Get/Post/Do call",
                "http.",
                r"\bhttp\.(?:Get|Post|Do)\s*+\(",
            ),
            _hr(
                "network_subprocess",
                "added line matches Go exec.Command()",
                "exec.Command",
                r"\bexec\.Command(?:Context)?\s*+\(",
            ),
            _hr(
                "db_orm_query",
                "added line matches Go SQL .Query/.QueryRow()",
                ".Query",
                r"\.Query(?:Row)?(?:Context)?\s*+\(",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_lang_antipattern",
                "Go io.ReadAll() buffers the entire stream in memory; wrap with io.LimitReader when input is untrusted/large",
                "io.ReadAll",
                r"\bio\.ReadAll\s*+\(",
                exclude=r"\bLimitReader\b",
            ),
        ),
    ),
    "Rust": LanguagePerfSpec(
        name="Rust",
        extensions=(".rs",),
        path_globs=(),
        skills_domain="backend",
        perf_domains=(
            "systems_memory_build",
            "desktop_ipc_runtime",
            "api_network_realtime",
            "game_engine_realtime",
        ),
        path_category=None,
        hunk_rules=(
            _hr(
                "systems_memory_runtime",
                "added line matches Rust .clone() allocation",
                ".clone",
                r"\.clone\s*+\(\s*+\)",
            ),
            _hr(
                "systems_memory_runtime",
                "added line matches Rust std::fs::read() whole-file read",
                "std::fs::read",
                r"\bstd::fs::read(?:_to_string)?\s*+\(",
            ),
            _hr(
                "systems_memory_runtime",
                "added line matches Rust Mutex/RwLock lock creation",
                "::new",
                r"\b(?:Mutex|RwLock)::new\s*+\(",
            ),
            _hr(
                "systems_memory_runtime",
                "added line matches Rust tokio::spawn task creation",
                "tokio::spawn",
                r"\btokio::spawn\s*+\(",
            ),
            _hr(
                "desktop_ipc_runtime",
                "added line matches Tauri #[tauri::command] IPC handler",
                "tauri::command",
                r"#\[tauri::command\]",
            ),
            _hr(
                "network_subprocess",
                "added line matches Rust reqwest::Client::new() creation",
                "reqwest::Client::new",
                r"\breqwest::Client::new\s*+\(",
            ),
            _hr(
                "game_frame_loop_gc",
                "added line matches Bevy ECS Query<> system",
                "Query<",
                r"\bQuery<",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_lang_antipattern",
                "Rust std::thread::sleep() blocks the OS/executor thread; prefer tokio::time::sleep() in async contexts",
                "std::thread::sleep",
                r"\bstd::thread::sleep\s*+\(",
            ),
        ),
    ),
    "Java": LanguagePerfSpec(
        name="Java",
        extensions=(".java",),
        path_globs=(),
        skills_domain="backend",
        perf_domains=(
            "api_network_realtime",
            "database_cache_search",
            "mobile_ui_runtime",
            "systems_memory_build",
        ),
        path_category=None,
        hunk_rules=(
            _hr(
                "regex_scanning",
                "added line matches Java Pattern.compile()",
                "Pattern.compile",
                r"\bPattern\.compile\s*+\(",
            ),
            _hr(
                "filesystem_io",
                "added line matches Java Files.read*() whole-file load",
                "Files.read",
                r"\bFiles\.read(?:AllBytes|String|AllLines)\s*+\(",
            ),
            _hr(
                "concurrency_locks",
                "added line matches Java synchronized block",
                "synchronized",
                r"\bsynchronized\s*+[\(\{]",
            ),
            _hr(
                "concurrency_locks",
                "added line matches Java .parallelStream()",
                ".parallelStream",
                r"\.parallelStream\s*+\(",
            ),
            _hr(
                "db_orm_query",
                "added line matches JPA createQuery/createNativeQuery()",
                "Query",
                r"\bcreate(?:Native)?Query\s*+\(",
            ),
            _hr(
                "db_orm_query",
                "added line matches JPA @OneToMany/@ManyToMany relation",
                "ToMany",
                r"@(?:OneToMany|ManyToMany)\b",
            ),
            _hr(
                "network_subprocess",
                "added line matches Java HttpClient.newHttpClient()",
                "newHttpClient",
                r"\bHttpClient\.newHttpClient\s*+\(",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_data_antipattern",
                "JPA FetchType.EAGER can trigger unbounded joins or cascading N+1 queries; prefer LAZY with explicit fetch graphs",
                "FetchType.EAGER",
                r"\bFetchType\.EAGER\b",
            ),
        ),
    ),
    "Kotlin": LanguagePerfSpec(
        name="Kotlin",
        extensions=(".kt", ".kts"),
        path_globs=(),
        skills_domain="mobile",
        perf_domains=(
            "mobile_ui_runtime",
            "api_network_realtime",
            "database_cache_search",
            "systems_memory_build",
        ),
        path_category=None,
        hunk_rules=(
            _hr(
                "mobile_ui_lifecycle",
                "added line matches Kotlin runBlocking",
                "runBlocking",
                r"\brunBlocking\s*+[\(\{]",
            ),
            _hr(
                "mobile_ui_render",
                "added line matches Jetpack Compose @Composable",
                "@Composable",
                r"@Composable\b",
            ),
            _hr(
                "mobile_ui_render",
                "added line matches Compose Lazy list/grid",
                "Lazy",
                r"\bLazy(?:Column|Row|VerticalGrid)\s*+\(",
            ),
            _hr(
                "mobile_ui_lifecycle",
                "added line matches Dispatchers.Main dispatch",
                "Dispatchers.Main",
                r"\bDispatchers\.Main\b",
            ),
            _hr(
                "mobile_ui_render",
                "added line matches Android BitmapFactory.decode*",
                "BitmapFactory.decode",
                r"\bBitmapFactory\.decode",
            ),
            _hr(
                "regex_scanning",
                "added line matches Kotlin Regex()",
                "Regex",
                r"\bRegex\s*+\(",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_mobile_main_thread_block",
                "Kotlin runBlocking blocks the calling thread and risks UI frame drops or ANRs on main threads",
                "runBlocking",
                r"\brunBlocking\s*+[\(\{]",
            ),
        ),
    ),
    "C#": LanguagePerfSpec(
        name="C#",
        extensions=(".cs",),
        path_globs=(),
        skills_domain="backend",
        perf_domains=(
            "game_engine_realtime",
            "api_network_realtime",
            "database_cache_search",
            "desktop_ipc_runtime",
            "systems_memory_build",
        ),
        path_category=None,
        hunk_rules=(
            _hr(
                "game_frame_loop_gc",
                "added line matches Unity Update/FixedUpdate/LateUpdate frame loop",
                "Update",
                r"\bvoid\s++(?:Fixed|Late)?Update\s*+\(",
            ),
            _hr(
                "game_frame_loop_gc",
                "added line matches Unity GameObject.Find*",
                "GameObject.Find",
                r"\bGameObject\.Find",
            ),
            _hr(
                "game_frame_loop_gc",
                "added line matches Unity FindObject*Type()",
                "FindObject",
                r"\bFindObjects?(?:Of|By)Type",
            ),
            _hr(
                "game_frame_loop_gc",
                "added line matches Unity Camera.main lookup",
                "Camera.main",
                r"\bCamera\.main\b",
            ),
            _hr(
                "game_frame_loop_gc",
                "added line matches Unity Resources.Load* synchronous load",
                "Resources.Load",
                r"\bResources\.Load",
            ),
            _hr(
                "game_frame_loop_gc",
                "added line matches Unity new WaitForSeconds() allocation",
                "WaitForSeconds",
                r"\bnew\s++WaitForSeconds\s*+\(",
            ),
            _hr(
                "game_frame_loop_gc",
                "added line matches Unity Instantiate() runtime spawn",
                "Instantiate",
                r"\bInstantiate\s*+\(",
            ),
            _hr(
                "network_subprocess",
                "added line matches C# new HttpClient() socket creation",
                "HttpClient",
                r"\bnew\s++HttpClient\s*+\(",
            ),
            _hr(
                "network_subprocess",
                "added line matches C# blocking .Result access",
                ".Result",
                r"\.Result\b",
            ),
            _hr(
                "network_subprocess",
                "added line matches C# blocking .Wait() call",
                ".Wait",
                r"\.Wait\s*+\(",
            ),
            _hr(
                "db_orm_query",
                "added line matches EF/LINQ .ToList/.ToListAsync() materialization",
                ".ToList",
                r"\.ToList(?:Async)?\s*+\(",
            ),
            _hr(
                "regex_scanning",
                "added line matches C# new Regex()",
                "Regex",
                r"\bnew\s++Regex\s*+\(",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_game_frame_hotspot",
                "Unity GameObject.Find*() performs full-scene traversal; cache references outside frame loops",
                "GameObject.Find",
                r"\bGameObject\.Find",
            ),
            _pr(
                "perf_game_frame_hotspot",
                "Unity FindObject*Type() performs full-scene scan; cache references outside frame loops",
                "FindObject",
                r"\bFindObjects?(?:Of|By)Type",
            ),
            _pr(
                "perf_game_frame_hotspot",
                "Unity Camera.main performs tag lookup; cache the Camera reference outside Update()",
                "Camera.main",
                r"\bCamera\.main\b",
            ),
            _pr(
                "perf_game_frame_hotspot",
                "Synchronous Unity Resources.Load() can hitch frame pacing; prefer Addressables or async loading",
                "Resources.Load",
                r"\bResources\.Load",
            ),
            _pr(
                "perf_game_frame_hotspot",
                "Allocating new WaitForSeconds() repeatedly adds per-frame GC pressure; cache the yield object",
                "WaitForSeconds",
                r"\bnew\s++WaitForSeconds\s*+\(",
            ),
            _pr(
                "perf_async_blocking_io",
                "Blocking Task.Result access can cause thread-pool starvation or deadlocks; prefer await",
                ".Result",
                r"\.Result\b",
            ),
            _pr(
                "perf_async_blocking_io",
                "Blocking Task.Wait() call can cause thread-pool starvation or deadlocks; prefer await",
                ".Wait",
                r"\.Wait\s*+\(",
            ),
        ),
    ),
    "Swift": LanguagePerfSpec(
        name="Swift",
        extensions=(".swift",),
        path_globs=(),
        skills_domain="mobile",
        perf_domains=(
            "mobile_ui_runtime",
            "desktop_ipc_runtime",
            "systems_memory_build",
        ),
        path_category=None,
        hunk_rules=(
            _hr(
                "mobile_ui_lifecycle",
                "added line matches Swift DispatchQueue.main.sync",
                "DispatchQueue.main.sync",
                r"\bDispatchQueue\.main\.sync\b",
            ),
            _hr(
                "mobile_ui_lifecycle",
                "added line matches synchronous Swift Data(contentsOf:)",
                "contentsOf:",
                r"\bData\s*+\(\s*+contentsOf:",
            ),
            _hr(
                "mobile_ui_render",
                "added line matches SwiftUI body View hierarchy",
                "View",
                r"\bvar\s++body\s*+:\s*+some\s++View\b",
            ),
            _hr(
                "mobile_ui_render",
                "added line matches UIImage loading",
                "UIImage",
                r"\bUIImage\s*+\(",
            ),
            _hr(
                "mobile_ui_render",
                "added line matches SwiftUI ForEach list",
                "ForEach",
                r"\bForEach\s*+\(",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_mobile_main_thread_block",
                "DispatchQueue.main.sync risks main-thread deadlock and UI frame drops; use async dispatch or @MainActor",
                "DispatchQueue.main.sync",
                r"\bDispatchQueue\.main\.sync\b",
            ),
            _pr(
                "perf_mobile_main_thread_block",
                "Synchronous Data(contentsOf:) performs blocking disk/network I/O; use async URLSession or background I/O",
                "contentsOf:",
                r"\bData\s*+\(\s*+contentsOf:",
            ),
        ),
    ),
    "PHP": LanguagePerfSpec(
        name="PHP",
        extensions=(".php", ".phtml"),
        path_globs=(),
        skills_domain="backend",
        perf_domains=(
            "database_cache_search",
            "api_network_realtime",
            "web_core_web_vitals",
            "systems_memory_build",
        ),
        path_category=None,
        hunk_rules=(
            _hr(
                "filesystem_io",
                "added line matches PHP file_get_contents()",
                "file_get_contents",
                r"\bfile_get_contents\s*+\(",
            ),
            _hr(
                "regex_scanning",
                "added line matches PHP preg_* regex call",
                "preg_",
                r"\bpreg_(?:match|match_all|replace)\s*+\(",
            ),
            _hr(
                "network_subprocess",
                "added line matches PHP curl_exec()",
                "curl_exec",
                r"\bcurl_exec\s*+\(",
            ),
            _hr(
                "db_orm_query",
                "added line matches PHP ORM ::all() unbounded fetch",
                "::all",
                r"::all\s*+\(\s*+\)",
            ),
            _hr(
                "db_orm_query",
                "added line matches PHP ->query() database query",
                "->query",
                r"->query\s*+\(",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_lang_antipattern",
                "PHP file_get_contents() buffers an entire file or remote URL in memory without streaming bounds",
                "file_get_contents",
                r"\bfile_get_contents\s*+\(",
            ),
        ),
    ),
    "Zig": LanguagePerfSpec(
        name="Zig",
        extensions=(".zig",),
        path_globs=(),
        skills_domain="backend",
        perf_domains=("systems_memory_build", "game_engine_realtime"),
        path_category=None,
        hunk_rules=(
            _hr(
                "systems_memory_runtime",
                "added line matches Zig .readToEndAlloc()",
                "readToEndAlloc",
                r"\.readToEndAlloc\s*+\(",
            ),
            _hr(
                "systems_memory_runtime",
                "added line matches Zig ArrayList container",
                "ArrayList",
                r"\bArrayList\s*+\(",
            ),
            _hr(
                "concurrency_locks",
                "added line matches Zig std.Thread.Mutex",
                "std.Thread.Mutex",
                r"\bstd\.Thread\.Mutex\b",
            ),
            _hr(
                "systems_memory_runtime",
                "added line matches Zig page_allocator usage",
                "page_allocator",
                r"\bpage_allocator\b",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_lang_antipattern",
                "Direct std.heap.page_allocator allocates full OS pages per call; wrap in ArenaAllocator/GeneralPurposeAllocator",
                "page_allocator",
                r"\bstd\.heap\.page_allocator\b",
            ),
        ),
    ),
    "C/C++": LanguagePerfSpec(
        name="C/C++",
        extensions=(".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"),
        path_globs=(),
        skills_domain="backend",
        perf_domains=("systems_memory_build", "game_engine_realtime"),
        path_category=None,
        hunk_rules=(
            _hr(
                "game_frame_loop_gc",
                "added line matches Unreal Tick(float) per-frame hook",
                "Tick",
                r"\bTick\s*+\(\s*+float\b",
            ),
            _hr(
                "game_frame_loop_gc",
                "added line matches Unreal GetAllActorsOfClass()",
                "GetAllActorsOfClass",
                r"\bGetAllActorsOfClass\s*+\(",
            ),
            _hr(
                "game_frame_loop_gc",
                "added line matches Unreal TActorIterator<> world scan",
                "TActorIterator",
                r"\bTActorIterator\s*+<",
            ),
            _hr(
                "game_frame_loop_gc",
                "added line matches Unreal StaticLoadObject() sync asset load",
                "StaticLoadObject",
                r"\bStaticLoadObject\s*+\(",
            ),
            _hr(
                "systems_memory_runtime",
                "added line matches C++ std::endl flush",
                "std::endl",
                r"\bstd::endl\b",
            ),
            _hr(
                "regex_scanning",
                "added line matches C++ std::regex",
                "std::regex",
                r"\bstd::regex\b",
            ),
            _hr(
                "concurrency_locks",
                "added line matches C++ std::mutex/shared_mutex",
                "std::",
                r"\bstd::(?:shared_)?mutex\b",
            ),
            _hr(
                "systems_memory_runtime",
                "added line matches C heap allocation (malloc/calloc/realloc)",
                "alloc",
                r"\b(?:malloc|calloc|realloc)\s*+\(",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_game_frame_hotspot",
                "Unreal GetAllActorsOfClass() scans all world actors; avoid calling inside Tick() or hot loops",
                "GetAllActorsOfClass",
                r"\bGetAllActorsOfClass\s*+\(",
            ),
            _pr(
                "perf_game_frame_hotspot",
                "Unreal TActorIterator<> scans all world actors; avoid per-frame iteration",
                "TActorIterator",
                r"\bTActorIterator\s*+<",
            ),
            _pr(
                "perf_game_frame_hotspot",
                "Synchronous Unreal StaticLoadObject() causes frame hitches; prefer async asset streaming",
                "StaticLoadObject",
                r"\bStaticLoadObject\s*+\(",
            ),
            _pr(
                "perf_lang_antipattern",
                "C++ std::endl flushes the output stream on every call; prefer '\\n' in loops and logging",
                "std::endl",
                r"\bstd::endl\b",
            ),
        ),
    ),
    "Dart": LanguagePerfSpec(
        name="Dart",
        extensions=(".dart",),
        path_globs=(),
        skills_domain="mobile",
        perf_domains=(
            "mobile_ui_runtime",
            "web_core_web_vitals",
            "desktop_ipc_runtime",
        ),
        path_category=None,
        hunk_rules=(
            _hr(
                "mobile_ui_lifecycle",
                "added line matches synchronous Dart file readAs*Sync()",
                ".readAs",
                r"\.readAs(?:String|Bytes|Lines)Sync\s*+\(",
            ),
            _hr(
                "mobile_ui_lifecycle",
                "added line matches synchronous Dart file writeAs*Sync()",
                ".writeAs",
                r"\.writeAs(?:String|Bytes)Sync\s*+\(",
            ),
            _hr(
                "mobile_ui_render",
                "added line matches Flutter setState() rebuild trigger",
                "setState",
                r"\bsetState\s*+\(",
            ),
            _hr(
                "mobile_ui_render",
                "added line matches Flutter ListView() (audit virtualization vs ListView.builder)",
                "ListView",
                r"\bListView\s*+\(",
            ),
            _hr(
                "mobile_ui_render",
                "added line matches Flutter SingleChildScrollView()",
                "SingleChildScrollView",
                r"\bSingleChildScrollView\s*+\(",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_mobile_main_thread_block",
                "Synchronous Dart file I/O (readAs*Sync) blocks the UI isolate and causes frame jank",
                ".readAs",
                r"\.readAs(?:String|Bytes|Lines)Sync\s*+\(",
            ),
        ),
    ),
    "Gleam": LanguagePerfSpec(
        name="Gleam",
        extensions=(".gleam",),
        path_globs=(),
        skills_domain="backend",
        perf_domains=("systems_memory_build", "api_network_realtime"),
        path_category=None,
        hunk_rules=(
            _hr(
                "systems_memory_runtime",
                "added line matches Gleam list.append() O(N) list traversal",
                "list.append",
                r"\blist\.append\s*+\(",
            ),
            _hr(
                "systems_memory_runtime",
                "added line matches Gleam list.fold()",
                "list.fold",
                r"\blist\.fold\s*+\(",
            ),
            _hr(
                "systems_memory_runtime",
                "added line matches Gleam string.concat()",
                "string.concat",
                r"\bstring\.concat\s*+\(",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_lang_antipattern",
                "Gleam list.append() traverses the full left list (O(N)); prefer prepending and list.reverse() in loops",
                "list.append",
                r"\blist\.append\s*+\(",
            ),
        ),
    ),
    "Elixir": LanguagePerfSpec(
        name="Elixir",
        extensions=(".ex", ".exs"),
        path_globs=(),
        skills_domain="backend",
        perf_domains=(
            "systems_memory_build",
            "api_network_realtime",
            "database_cache_search",
        ),
        path_category=None,
        hunk_rules=(
            _hr(
                "systems_memory_runtime",
                "added line matches Elixir :ets table scan",
                ":ets.",
                r":ets\.(?:match|select|tab2list)\s*+\(",
            ),
            _hr(
                "systems_memory_runtime",
                "added line matches Elixir Enum eager pipeline",
                "Enum.",
                r"\bEnum\.(?:map|filter|reduce|sort)\s*+\(",
            ),
            _hr(
                "db_orm_query",
                "added line matches Ecto Repo query",
                "Repo.",
                r"\bRepo\.(?:all|one|preload)\s*+\(",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_lang_antipattern",
                "Elixir :ets.match() performs a full ETS table scan; prefer indexed :ets.lookup() or select with match_limit",
                ":ets.match",
                r":ets\.match\s*+\(",
            ),
        ),
    ),
    "Scala": LanguagePerfSpec(
        name="Scala",
        extensions=(".scala", ".sc"),
        path_globs=(),
        skills_domain="backend",
        perf_domains=(
            "api_network_realtime",
            "ai_ml_data_pipeline",
            "database_cache_search",
            "systems_memory_build",
        ),
        path_category=None,
        hunk_rules=(
            _hr(
                "network_subprocess",
                "added line matches Scala blocking Await.result/ready()",
                "Await.",
                r"\bAwait\.(?:result|ready)\s*+\(",
            ),
            _hr(
                "ai_ml_data_pipeline",
                "added line matches Spark/Scala .collect() driver materialization",
                ".collect",
                r"\.collect\s*+\(\s*+\)",
            ),
            _hr(
                "ai_ml_data_pipeline",
                "added line matches Spark .repartition() shuffle",
                ".repartition",
                r"\.repartition\s*+\(",
            ),
            _hr(
                "concurrency_locks",
                "added line matches Scala .par. parallel collection",
                ".par.",
                r"\.par\.",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_async_blocking_io",
                "Scala Await.result() blocks an execution-context thread; compose Futures asynchronously",
                "Await.result",
                r"\bAwait\.result\s*+\(",
            ),
            _pr(
                "perf_data_antipattern",
                "Spark .collect() pulls the full distributed dataset into driver memory (OOM risk)",
                ".collect",
                r"\.collect\s*+\(\s*+\)",
            ),
        ),
    ),
    "Ruby": LanguagePerfSpec(
        name="Ruby",
        extensions=(".rb", ".rake", ".gemspec"),
        path_globs=(),
        skills_domain="backend",
        perf_domains=(
            "database_cache_search",
            "api_network_realtime",
            "systems_memory_build",
        ),
        path_category=None,
        hunk_rules=(
            _hr(
                "db_orm_query",
                "added line matches ActiveRecord .where() query",
                ".where",
                r"\.where\s*+\(",
            ),
            _hr(
                "db_orm_query",
                "added line matches ActiveRecord .find_by() query",
                ".find_by",
                r"\.find_by\s*+\(",
            ),
            _hr(
                "db_orm_query",
                "added line matches ActiveRecord .all.each unbounded load",
                ".all.each",
                r"\.all\.each\b",
            ),
            _hr(
                "filesystem_io",
                "added line matches Ruby File.read/readlines()",
                "File.read",
                r"\bFile\.read(?:lines)?\s*+\(",
            ),
            _hr(
                "network_subprocess",
                "added line matches Ruby Net::HTTP call",
                "Net::HTTP.",
                r"\bNet::HTTP\.",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_data_antipattern",
                "Ruby .all.each loads all ActiveRecord rows into memory at once; prefer .find_each() batching",
                ".all.each",
                r"\.all\.each\b",
            ),
        ),
    ),
    "Lua": LanguagePerfSpec(
        name="Lua",
        extensions=(".lua",),
        path_globs=(),
        skills_domain="backend",
        perf_domains=("game_engine_realtime", "systems_memory_build"),
        path_category=None,
        hunk_rules=(
            _hr(
                "systems_memory_runtime",
                "added line matches Lua table.insert()",
                "table.insert",
                r"\btable\.insert\s*+\(",
            ),
            _hr(
                "regex_scanning",
                "added line matches Lua string pattern scanning",
                "string.",
                r"\bstring\.(?:gsub|gmatch|find|match)\s*+\(",
            ),
            _hr(
                "game_frame_loop_gc",
                "added line matches LOVE2D love.update() frame loop",
                "love.update",
                r"\blove\.update\s*+\(",
            ),
            _hr(
                "game_frame_loop_gc",
                "added line matches Roblox Heartbeat:Connect() per-frame loop",
                "Heartbeat:Connect",
                r"\bHeartbeat:Connect\s*+\(",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_lang_antipattern",
                "Manual full Lua collectgarbage('collect') triggers a stop-the-world GC pause",
                "collectgarbage",
                r"\bcollectgarbage\s*+\(\s*+[\"']collect[\"']\s*+\)",
            ),
        ),
    ),
    "Perl": LanguagePerfSpec(
        name="Perl",
        extensions=(".pl", ".pm", ".t"),
        path_globs=(),
        skills_domain="backend",
        perf_domains=("systems_memory_build", "database_cache_search"),
        path_category=None,
        hunk_rules=(
            _hr(
                "regex_scanning",
                "added line matches Perl regex binding (=~)",
                "=~",
                r"=~\s*+(?:m|s)?/",
            ),
            _hr(
                "db_orm_query",
                "added line matches Perl DBI->connect()",
                "DBI->connect",
                r"\bDBI->connect\s*+\(",
            ),
            _hr(
                "db_orm_query",
                "added line matches Perl DBI ->prepare()",
                "->prepare",
                r"->prepare\s*+\(",
            ),
            _hr(
                "db_orm_query",
                "added line matches Perl DBI ->selectall_arrayref",
                "->selectall_arrayref",
                r"->selectall_arrayref\b",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_lang_antipattern",
                "Perl file slurp (local $/;) buffers the entire input into memory without size bounds",
                "$/",
                r"\blocal\s++\$/\s*+;",
            ),
        ),
    ),
    "Bats": LanguagePerfSpec(
        name="Bats",
        extensions=(".bats", ".sh", ".bash"),
        path_globs=(),
        skills_domain="backend",
        perf_domains=("systems_memory_build",),
        path_category=None,
        hunk_rules=(
            _hr(
                "systems_memory_runtime",
                "added line matches shell while read loop",
                "read",
                r"\bwhile\s++(?:IFS=[^\s]*+\s++)?read\b",
            ),
            _hr(
                "filesystem_io",
                "added line matches shell recursive find traversal",
                "find",
                r"\bfind\s++(?:\.|/|\$)",
            ),
            _hr(
                "systems_memory_runtime",
                "added line matches shell xargs process batching",
                "xargs",
                r"\bxargs\b",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_lang_antipattern",
                "Subshell $(cat ...) spawns an extra process and buffers full file contents in shell memory",
                "cat",
                r"\$\(\s*+cat\s++",
            ),
        ),
    ),
    "PowerShell": LanguagePerfSpec(
        name="PowerShell",
        extensions=(".ps1", ".psm1", ".psd1"),
        path_globs=(),
        skills_domain="backend",
        perf_domains=("systems_memory_build", "api_network_realtime"),
        path_category=None,
        hunk_rules=(
            _hr(
                "systems_memory_runtime",
                "added line matches PowerShell += array/string reallocation",
                "+=",
                r"\$[A-Za-z_][A-Za-z0-9_]*+\s*+\+=",
            ),
            _hr(
                "filesystem_io",
                "added line matches PowerShell Get-Content file read",
                "Get-Content",
                r"\bGet-Content\b",
            ),
            _hr(
                "systems_memory_runtime",
                "added line matches PowerShell Where-Object pipeline filter",
                "Where-Object",
                r"\bWhere-Object\b",
            ),
            _hr(
                "network_subprocess",
                "added line matches PowerShell Invoke-RestMethod/Invoke-WebRequest",
                "Invoke-",
                r"\bInvoke-(?:RestMethod|WebRequest)\b",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_lang_antipattern",
                "PowerShell += on arrays copies the full array each iteration (O(N^2)); prefer List[T] or pipeline output",
                "+=",
                r"\$[A-Za-z_][A-Za-z0-9_]*+\s*+\+=",
                exclude=r"\+=\s*+-?\d++(?:\.\d++)?+\s*+(?:$|#)",
            ),
        ),
    ),
    "R": LanguagePerfSpec(
        name="R",
        extensions=(".r", ".R", ".Rmd"),
        path_globs=(),
        skills_domain="backend",
        perf_domains=("ai_ml_data_pipeline", "systems_memory_build"),
        path_category=None,
        hunk_rules=(
            _hr(
                "ai_ml_data_pipeline",
                "added line matches R rbind() row-bind copy",
                "rbind",
                r"\brbind\s*+\(",
            ),
            _hr(
                "ai_ml_data_pipeline",
                "added line matches R cbind() column-bind copy",
                "cbind",
                r"\bcbind\s*+\(",
            ),
            _hr(
                "ai_ml_data_pipeline",
                "added line matches R read.csv/read.table() dataset load",
                "read.",
                r"\bread\.(?:csv|table)\s*+\(",
            ),
            _hr(
                "ai_ml_data_pipeline",
                "added line matches R apply/lapply/sapply()",
                "apply",
                r"\b[ls]?apply\s*+\(",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_lang_antipattern",
                "R rbind() in loops copies the full data.frame/matrix every iteration (O(N^2)); collect into a list and bind once",
                "rbind",
                r"\brbind\s*+\(",
            ),
            _pr(
                "perf_lang_antipattern",
                "R cbind() in loops copies the full data.frame/matrix every iteration (O(N^2)); pre-allocate or bind once",
                "cbind",
                r"\bcbind\s*+\(",
            ),
        ),
    ),
    "VB.NET": LanguagePerfSpec(
        name="VB.NET",
        extensions=(".vb",),
        path_globs=(),
        skills_domain="backend",
        perf_domains=(
            "api_network_realtime",
            "database_cache_search",
            "desktop_ipc_runtime",
            "systems_memory_build",
        ),
        path_category=None,
        hunk_rules=(
            _hr(
                "network_subprocess",
                "added line matches VB.NET New HttpClient() socket creation",
                "HttpClient",
                r"\bNew\s++HttpClient\s*+\(",
            ),
            _hr(
                "network_subprocess",
                "added line matches VB.NET blocking .Result access",
                ".Result",
                r"\.Result\b",
            ),
            _hr(
                "network_subprocess",
                "added line matches VB.NET blocking .Wait() call",
                ".Wait",
                r"\.Wait\s*+\(",
            ),
            _hr(
                "db_orm_query",
                "added line matches VB.NET .ToList/.ToListAsync() materialization",
                ".ToList",
                r"\.ToList(?:Async)?\s*+\(",
            ),
            _hr(
                "regex_scanning",
                "added line matches VB.NET New Regex()",
                "Regex",
                r"\bNew\s++Regex\s*+\(",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_async_blocking_io",
                "Blocking Task.Result in VB.NET can cause thread-pool starvation or deadlocks; prefer Await",
                ".Result",
                r"\.Result\b",
            ),
            _pr(
                "perf_async_blocking_io",
                "Blocking Task.Wait() in VB.NET can cause thread-pool starvation or deadlocks; prefer Await",
                ".Wait",
                r"\.Wait\s*+\(",
            ),
        ),
    ),
    "SQL": LanguagePerfSpec(
        name="SQL",
        extensions=(".sql",),
        path_globs=(),
        skills_domain="database",
        perf_domains=("database_cache_search",),
        path_category="database_query",
        hunk_rules=(
            _hr(
                "db_orm_query",
                "added line matches SQL SELECT *",
                "SELECT",
                r"\bSELECT\s++\*",
            ),
            _hr(
                "db_orm_query",
                "added line matches SQL leading-wildcard LIKE '%'",
                "LIKE",
                r"\bLIKE\s++'%",
            ),
            _hr(
                "db_orm_query",
                "added line matches SQL ORDER BY RANDOM()/RAND()",
                "ORDER",
                r"\bORDER\s++BY\s++(?:RANDOM|RAND)\s*+\(\s*+\)",
            ),
            _hr(
                "db_orm_query",
                "added line matches SQL CROSS JOIN cartesian product",
                "CROSS",
                r"\bCROSS\s++JOIN\b",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_data_antipattern",
                "SQL SELECT * prevents covering-index optimization and over-fetches columns",
                "SELECT",
                r"\bSELECT\s++\*",
            ),
            _pr(
                "perf_data_antipattern",
                "SQL leading-wildcard LIKE '%...' prevents B-tree index usage and forces full scans",
                "LIKE",
                r"\bLIKE\s++'%",
            ),
            _pr(
                "perf_data_antipattern",
                "SQL ORDER BY RANDOM()/RAND() forces a full table sort across all rows",
                "ORDER",
                r"\bORDER\s++BY\s++(?:RANDOM|RAND)\s*+\(\s*+\)",
            ),
        ),
    ),
    "COBOL": LanguagePerfSpec(
        name="COBOL",
        extensions=(".cbl", ".cob", ".cpy"),
        path_globs=(),
        skills_domain="backend",
        perf_domains=("systems_memory_build", "database_cache_search"),
        path_category=None,
        hunk_rules=(
            _hr(
                "systems_memory_runtime",
                "added line matches COBOL PERFORM VARYING loop",
                "PERFORM",
                r"\bPERFORM\s++VARYING\b",
            ),
            _hr(
                "systems_memory_runtime",
                "added line matches COBOL SEARCH table scan",
                "SEARCH",
                r"\bSEARCH\s++[A-Z0-9-]",
            ),
            _hr(
                "systems_memory_runtime",
                "added line matches COBOL SORT statement",
                "SORT",
                r"\bSORT\s++[A-Z0-9-]",
            ),
            _hr(
                "db_orm_query",
                "added line matches COBOL embedded EXEC SQL",
                "EXEC",
                r"\bEXEC\s++SQL\b",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_lang_antipattern",
                "COBOL linear SEARCH scans table sequentially (O(N)); consider SEARCH ALL binary search on sorted tables",
                "SEARCH",
                r"\bSEARCH\s++(?!ALL\b)[A-Z0-9-]",
            ),
        ),
    ),
    "Terraform/OpenTofu": LanguagePerfSpec(
        name="Terraform/OpenTofu",
        extensions=(".tf", ".tfvars", ".tofu"),
        path_globs=(),
        skills_domain="devops",
        perf_domains=("systems_memory_build", "api_network_realtime"),
        path_category="iac_policy_cloud",
        hunk_rules=(
            _hr(
                "iac_policy_cloud",
                "added line matches Terraform/OpenTofu for_each resource expansion",
                "for_each",
                r"\bfor_each\s*+=",
            ),
            _hr(
                "iac_policy_cloud",
                "added line matches Terraform/OpenTofu remote data source lookup",
                "data",
                r"\bdata\s++\"",
            ),
            _hr(
                "iac_policy_cloud",
                "added line matches Terraform/OpenTofu local-exec provisioner",
                "local-exec",
                r"local-exec",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_lang_antipattern",
                "Terraform/OpenTofu local-exec provisioner serializes apply latency and breaks declarative convergence",
                "local-exec",
                r"\bprovisioner\s++\"local-exec\"",
            ),
        ),
    ),
    "OPA/Rego": LanguagePerfSpec(
        name="OPA/Rego",
        extensions=(".rego",),
        path_globs=(),
        skills_domain="devops",
        perf_domains=("systems_memory_build", "api_network_realtime"),
        path_category="iac_policy_cloud",
        hunk_rules=(
            _hr(
                "iac_policy_cloud",
                "added line matches OPA/Rego synchronous http.send()",
                "http.send",
                r"\bhttp\.send\s*+\(",
            ),
            _hr(
                "regex_scanning",
                "added line matches OPA/Rego regex.* evaluation",
                "regex.",
                r"\bregex\.(?:match|find_n|globs_match)\s*+\(",
            ),
            _hr(
                "iac_policy_cloud",
                "added line matches OPA/Rego recursive walk()",
                "walk",
                r"\bwalk\s*+\(",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_lang_antipattern",
                "OPA/Rego http.send() performs synchronous network I/O during policy evaluation; enable response caching or push data",
                "http.send",
                r"\bhttp\.send\s*+\(",
            ),
        ),
    ),
    "Helm": LanguagePerfSpec(
        name="Helm",
        extensions=(".tpl",),
        path_globs=(
            "charts/**/*.yaml",
            "charts/**/*.yml",
            "**/charts/**/*.yaml",
            "**/charts/**/*.yml",
            "templates/**/*.yaml",
            "templates/**/*.yml",
            "**/templates/**/*.yaml",
            "**/templates/**/*.yml",
            "Chart.yaml",
        ),
        skills_domain="devops",
        perf_domains=("systems_memory_build",),
        path_category="iac_policy_cloud",
        hunk_rules=(
            _hr(
                "iac_policy_cloud",
                "added line matches Helm lookup() cluster API query",
                "lookup",
                r"\blookup\s++[\"'\$\.\(]",
            ),
            _hr(
                "iac_policy_cloud",
                "added line matches Helm template range loop",
                "range",
                r"\{\{-?\s*+range\b",
            ),
            _hr(
                "iac_policy_cloud",
                "added line matches Helm include template expansion",
                "include",
                r"\binclude\s++\"",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_lang_antipattern",
                "Helm lookup() queries the Kubernetes API server during template rendering; avoid inside range loops",
                "lookup",
                r"\blookup\s++[\"'\$\.\(]",
            ),
        ),
    ),
}


# Non-27-registry UI, Game, Mobile, Desktop, Notebook, Container, and Bundler surfaces.
EXTRA_SURFACE_PERF_SPECS: tuple[LanguagePerfSpec, ...] = (
    LanguagePerfSpec(
        name="Web Markup & Components",
        extensions=(".html", ".htm", ".vue", ".svelte", ".astro", ".mdx", ".jsx", ".tsx"),
        path_globs=(),
        skills_domain="frontend",
        perf_domains=("web_core_web_vitals",),
        path_category="web_core_web_vitals",
        hunk_rules=(
            _hr(
                "web_core_web_vitals",
                "added line matches <script> tag",
                "<script",
                r"<script\b",
            ),
            _hr(
                "web_core_web_vitals",
                "added line matches <img> tag",
                "<img",
                r"<img\b",
            ),
            _hr(
                "web_core_web_vitals",
                "added line matches <video> tag",
                "<video",
                r"<video\b",
            ),
            _hr(
                "web_core_web_vitals",
                "added line matches <iframe> embed",
                "<iframe",
                r"<iframe\b",
            ),
            _hr(
                "web_core_web_vitals",
                "added line matches <link> resource tag",
                "<link",
                r"<link\b",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_web_render_blocking",
                "Render-blocking <script src=...> without defer, async, or type='module' delays LCP",
                "<script",
                r"<script\b\s++(?:(?!src\s*+=)[^<>\s]++\s++){0,32}+src\s*+=\s*+[\"']",
                exclude=r"(?:^|(?<=\s))(?:defer|async)(?:\s*+=|\s|>|$)|\btype\s*+=\s*+[\"']module[\"']",
            ),
            _pr(
                "perf_web_img_dimensions",
                "<img> tag missing explicit width and height attributes risks Cumulative Layout Shift (CLS)",
                "<img",
                r"<img\b[^<>]{0,256}+>",
                exclude=r"<img\b(?=[^<>]{0,256}\bwidth\s*+=)(?=[^<>]{0,256}\bheight\s*+=)[^<>]{0,256}+>|\baspect-",
            ),
        ),
    ),
    LanguagePerfSpec(
        name="Web Stylesheets",
        extensions=(".css", ".scss", ".sass", ".less"),
        path_globs=(),
        skills_domain="frontend",
        perf_domains=("web_core_web_vitals",),
        path_category="web_core_web_vitals",
        hunk_rules=(
            _hr(
                "web_core_web_vitals",
                "added line matches CSS @import waterfall",
                "@import",
                r"@import\s++(?:url\s*+\(|[\"'])",
            ),
            _hr(
                "web_core_web_vitals",
                "added line matches CSS transition: all",
                "transition",
                r"\btransition\s*+:\s*+all\b",
            ),
            _hr(
                "web_core_web_vitals",
                "added line matches CSS @font-face rule",
                "@font-face",
                r"@font-face\b",
            ),
            _hr(
                "web_core_web_vitals",
                "added line matches CSS will-change layer promotion",
                "will-change",
                r"\bwill-change\s*+:",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_web_render_blocking",
                "CSS @import url(...) creates serial render-blocking stylesheet waterfalls",
                "@import",
                r"@import\s++url\s*+\(",
            ),
            _pr(
                "perf_web_layout_thrash",
                "CSS 'transition: all' animates layout-triggering properties; animate explicit transform/opacity instead",
                "transition",
                r"\btransition\s*+:\s*+all\b",
            ),
        ),
    ),
    LanguagePerfSpec(
        name="GDScript",
        extensions=(".gd",),
        path_globs=(),
        skills_domain="game-dev",
        perf_domains=("game_engine_realtime",),
        path_category=None,
        hunk_rules=(
            _hr(
                "game_frame_loop_gc",
                "added line matches Godot _process/_physics_process frame loop",
                "_process",
                r"\bfunc\s++(?:_physics)?_process\s*+\(",
            ),
            _hr(
                "game_frame_loop_gc",
                "added line matches synchronous Godot ResourceLoader.load()",
                "ResourceLoader.load",
                r"\bResourceLoader\.load\s*+\(",
            ),
            _hr(
                "game_frame_loop_gc",
                "added line matches Godot get_tree() scene traversal",
                "get_tree",
                r"\bget_tree\s*+\(\s*+\)",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_game_frame_hotspot",
                "Synchronous Godot ResourceLoader.load() stalls frame pacing; prefer load_threaded_request()",
                "ResourceLoader.load",
                r"\bResourceLoader\.load\s*+\(",
            ),
        ),
    ),
    LanguagePerfSpec(
        name="Game Engine & Shaders",
        extensions=(
            ".gdshader",
            ".tscn",
            ".tres",
            ".shader",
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
            ".uproject",
            ".uplugin",
        ),
        path_globs=("project.godot",),
        skills_domain="game-dev",
        perf_domains=("game_engine_realtime",),
        path_category="game_engine_render",
        hunk_rules=(
            _hr(
                "game_frame_loop_gc",
                "added line matches shader discard (breaks early-Z rejection)",
                "discard",
                r"\bdiscard\s*+;",
            ),
            _hr(
                "game_frame_loop_gc",
                "added line matches shader tex2D() texture sample",
                "tex2D",
                r"\btex2D\s*+\(",
            ),
        ),
        prescreen_rules=(),
    ),
    LanguagePerfSpec(
        name="Mobile Layout & Apple UI",
        extensions=(".m", ".mm", ".storyboard", ".xib"),
        path_globs=(
            "res/layout/**/*.xml",
            "**/res/layout/**/*.xml",
            "res/layout-*/*.xml",
            "**/res/layout-*/*.xml",
        ),
        skills_domain="mobile",
        perf_domains=("mobile_ui_runtime",),
        path_category="mobile_ui_render",
        hunk_rules=(
            _hr(
                "mobile_ui_lifecycle",
                "added line matches Objective-C dispatch_sync(dispatch_get_main_queue)",
                "dispatch_sync",
                r"\bdispatch_sync\s*+\(\s*+dispatch_get_main_queue",
            ),
            _hr(
                "mobile_ui_lifecycle",
                "added line matches synchronous Objective-C dataWithContentsOfURL:",
                "dataWithContentsOfURL:",
                r"\bdataWithContentsOfURL:",
            ),
            _hr(
                "mobile_ui_render",
                "added line matches Android LinearLayout XML hierarchy",
                "LinearLayout",
                r"<LinearLayout\b",
            ),
            _hr(
                "mobile_ui_render",
                "added line matches Android layout_weight double-measure pass",
                "layout_weight",
                r"\blayout_weight\s*+=",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_mobile_main_thread_block",
                "Objective-C dispatch_sync(dispatch_get_main_queue(), ...) risks main-thread deadlock and UI jank",
                "dispatch_sync",
                r"\bdispatch_sync\s*+\(\s*+dispatch_get_main_queue",
            ),
        ),
    ),
    LanguagePerfSpec(
        name="Desktop UI",
        extensions=(".qml", ".xaml", ".ui"),
        path_globs=("tauri.conf.json",),
        skills_domain="frontend",
        perf_domains=("desktop_ipc_runtime",),
        path_category="desktop_ipc_runtime",
        hunk_rules=(
            _hr(
                "desktop_ipc_runtime",
                "added line matches Desktop UI ListView",
                "ListView",
                r"\bListView\b",
            ),
            _hr(
                "desktop_ipc_runtime",
                "added line matches QML Repeater unvirtualized instantiation",
                "Repeater",
                r"\bRepeater\b",
            ),
            _hr(
                "desktop_ipc_runtime",
                "added line matches XAML DataGrid control",
                "DataGrid",
                r"\bDataGrid\b",
            ),
        ),
        prescreen_rules=(),
    ),
    LanguagePerfSpec(
        name="Notebooks",
        extensions=(".ipynb",),
        path_globs=(),
        skills_domain="backend",
        perf_domains=("ai_ml_data_pipeline",),
        path_category="ai_ml_data_pipeline",
        hunk_rules=(
            _hr(
                "ai_ml_data_pipeline",
                "added line matches notebook Pandas iterrows()",
                ".iterrows",
                r"\.iterrows\s*+\(",
            ),
            _hr(
                "ai_ml_data_pipeline",
                "added line matches notebook pd.concat()",
                "pd.concat",
                r"\bpd\.concat\s*+\(",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_data_antipattern",
                "Pandas iterrows() iterates row-by-row in Python; prefer vectorized ops or itertuples()",
                ".iterrows",
                r"\.iterrows\s*+\(",
            ),
        ),
    ),
    LanguagePerfSpec(
        name="Web & App Bundlers",
        extensions=(),
        path_globs=(
            "webpack.config.*",
            "webpack.*",
            "esbuild.config.*",
            "esbuild.*",
            "rspack.config.*",
            "rspack.*",
            "vite.config.*",
            "next.config.*",
            "nuxt.config.*",
            "astro.config.*",
            "svelte.config.*",
            "remix.config.*",
            "rollup.config.*",
            "postcss.config.*",
            "tailwind.config.*",
            "angular.json",
            "metro.config.*",
            "babel.config.*",
            "tsconfig*.json",
        ),
        glob_extensions=(
            ".js",
            ".cjs",
            ".mjs",
            ".ts",
            ".cts",
            ".mts",
            ".json",
            ".yaml",
            ".yml",
            ".toml",
        ),
        skills_domain="frontend",
        perf_domains=("web_core_web_vitals",),
        path_category="build_bundle_config",
        hunk_rules=(),
        prescreen_rules=(),
    ),
    LanguagePerfSpec(
        name="Containers & Serverless",
        extensions=(),
        path_globs=(
            "Dockerfile*",
            "wrangler.toml",
            "serverless.yml",
            "serverless.yaml",
        ),
        skills_domain="devops",
        perf_domains=("systems_memory_build", "api_network_realtime"),
        path_category="iac_policy_cloud",
        hunk_rules=(
            _hr(
                "iac_policy_cloud",
                "added line matches Dockerfile COPY . . layer-cache bust",
                "COPY",
                r"^\s*+COPY\s++\.\s++\.",
            ),
            _hr(
                "iac_policy_cloud",
                "added line matches Dockerfile ADD instruction",
                "ADD",
                r"^\s*+ADD\s++",
            ),
        ),
        prescreen_rules=(
            _pr(
                "perf_lang_antipattern",
                "Dockerfile 'COPY . .' busts build layer caching if placed before dependency installation; verify dependency manifests and install layers precede it",
                "COPY",
                r"^\s*+COPY\s++\.\s++\.",
            ),
        ),
    ),
)

COMPANION_FORMAT_NAMES: tuple[str, ...] = tuple(
    spec.name for spec in EXTRA_SURFACE_PERF_SPECS
)

ALL_PERF_SPECS: tuple[LanguagePerfSpec, ...] = (
    *LANGUAGE_PERF_SPECS.values(),
    *EXTRA_SURFACE_PERF_SPECS,
)


def _match_segment_wildcard(text: str, pattern: str) -> bool:
    """Match a single path segment against a `*`-wildcard pattern in linear time."""
    if "*" not in pattern:
        return text == pattern
    parts = pattern.split("*")
    if len(parts) == 2:
        prefix, suffix = parts
        return (
            len(text) >= len(prefix) + len(suffix)
            and text.startswith(prefix)
            and text.endswith(suffix)
        )
    prefix = parts[0]
    suffix = parts[-1]
    if not text.startswith(prefix) or not text.endswith(suffix):
        return False
    pos = len(prefix)
    limit = len(text) - len(suffix)
    if pos > limit:
        return False
    for mid in parts[1:-1]:
        if not mid:
            continue
        found = text.find(mid, pos, limit)
        if found == -1:
            return False
        pos = found + len(mid)
    return True


def _match_path_segments(path_parts: tuple[str, ...], glob_parts: tuple[str, ...]) -> bool:
    """Match POSIX path segments against glob segments (supporting `**` and `*`) linearly."""
    pi = 0
    gi = 0
    pn = len(path_parts)
    gn = len(glob_parts)
    star_gi = -1
    star_pi = -1

    while pi < pn:
        if gi < gn and glob_parts[gi] == "**":
            star_gi = gi
            star_pi = pi
            gi += 1
        elif gi < gn and _match_segment_wildcard(path_parts[pi], glob_parts[gi]):
            pi += 1
            gi += 1
        elif star_gi != -1:
            star_pi += 1
            pi = star_pi
            gi = star_gi + 1
        else:
            return False

    while gi < gn and glob_parts[gi] == "**":
        gi += 1
    return gi == gn


def _prepare_glob_matcher(glob: str) -> tuple[bool, tuple[str, ...]]:
    """Preprocess a POSIX path glob into `(basename_only, lower_segments)`."""
    lower_glob = glob.lower().strip("/")
    if "/" not in lower_glob:
        return True, (lower_glob,)
    return False, tuple(seg for seg in lower_glob.split("/") if seg)


def _build_lookup_tables() -> tuple[
    dict[str, tuple[PerfHunkRule, ...]],
    dict[str, tuple[PerfPrescreenRule, ...]],
    dict[str, tuple[tuple[str, str], ...]],
    tuple[
        tuple[tuple[tuple[bool, tuple[str, ...]], ...], frozenset[str], LanguagePerfSpec],
        ...,
    ],
]:
    ext_hunk: dict[str, list[PerfHunkRule]] = {}
    ext_hunk_seen: dict[str, set[tuple[str, str]]] = {}
    ext_pre: dict[str, list[PerfPrescreenRule]] = {}
    ext_pre_seen: dict[str, set[tuple[str, str]]] = {}
    ext_path_cat: dict[str, list[tuple[str, str]]] = {}
    ext_path_seen: dict[str, set[str]] = {}
    glob_specs: list[
        tuple[tuple[tuple[bool, tuple[str, ...]], ...], frozenset[str], LanguagePerfSpec]
    ] = []

    for spec in ALL_PERF_SPECS:
        for raw_ext in spec.extensions:
            ext = raw_ext.lower()
            h_list = ext_hunk.setdefault(ext, [])
            h_seen = ext_hunk_seen.setdefault(ext, set())
            for hr in spec.hunk_rules:
                key = (hr.category, hr.reason)
                if key not in h_seen:
                    h_seen.add(key)
                    h_list.append(hr)

            p_list = ext_pre.setdefault(ext, [])
            p_seen = ext_pre_seen.setdefault(ext, set())
            for pr in spec.prescreen_rules:
                pkey = (pr.rule_id, pr.summary)
                if pkey not in p_seen:
                    p_seen.add(pkey)
                    p_list.append(pr)

            if spec.path_category is not None:
                c_list = ext_path_cat.setdefault(ext, [])
                c_seen = ext_path_seen.setdefault(ext, set())
                if spec.path_category not in c_seen:
                    c_seen.add(spec.path_category)
                    c_list.append((spec.path_category, f"{spec.name} file ({ext})"))

        if spec.path_globs:
            compiled = tuple(_prepare_glob_matcher(g) for g in spec.path_globs)
            allowed_exts = frozenset(raw_ext.lower() for raw_ext in spec.glob_extensions)
            glob_specs.append((compiled, allowed_exts, spec))

    return (
        {ext: tuple(rules) for ext, rules in ext_hunk.items() if rules},
        {ext: tuple(rules) for ext, rules in ext_pre.items() if rules},
        {ext: tuple(cats) for ext, cats in ext_path_cat.items() if cats},
        tuple(glob_specs),
    )


(
    EXT_TO_HUNK_RULES,
    EXT_TO_PRESCREEN_RULES,
    EXT_TO_PATH_CATEGORIES,
    _GLOB_SPECS,
) = _build_lookup_tables()


def _build_companion_lookup_tables() -> tuple[
    dict[str, tuple[str, ...]],
    tuple[tuple[tuple[tuple[bool, tuple[str, ...]], ...], frozenset[str], str], ...],
]:
    ext_names: dict[str, list[str]] = {}
    glob_entries: list[
        tuple[tuple[tuple[bool, tuple[str, ...]], ...], frozenset[str], str]
    ] = []
    for spec in EXTRA_SURFACE_PERF_SPECS:
        for raw_ext in spec.extensions:
            ext = raw_ext.lower()
            bucket = ext_names.setdefault(ext, [])
            if spec.name not in bucket:
                bucket.append(spec.name)
        if spec.path_globs:
            compiled = tuple(_prepare_glob_matcher(g) for g in spec.path_globs)
            allowed_exts = frozenset(raw_ext.lower() for raw_ext in spec.glob_extensions)
            glob_entries.append((compiled, allowed_exts, spec.name))
    return (
        {ext: tuple(names) for ext, names in ext_names.items()},
        tuple(glob_entries),
    )


_EXT_TO_COMPANION_FORMATS, _COMPANION_GLOB_SPECS = _build_companion_lookup_tables()


def _normalize_rel_posix(rel_path: str) -> tuple[str, tuple[str, ...], str, str]:
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    if not norm:
        return "", (), "", ""
    lower_norm = norm.lower()
    posix = PurePosixPath(lower_norm)
    return lower_norm, posix.parts, posix.name, posix.suffix


def _matching_glob_specs(
    path_parts: tuple[str, ...], lower_name: str, ext: str
) -> list[LanguagePerfSpec]:
    matched: list[LanguagePerfSpec] = []
    for compiled_globs, allowed_exts, spec in _GLOB_SPECS:
        if allowed_exts and ext not in allowed_exts:
            continue
        for basename_only, glob_parts in compiled_globs:
            if basename_only:
                if _match_segment_wildcard(lower_name, glob_parts[0]):
                    matched.append(spec)
                    break
            elif _match_path_segments(path_parts, glob_parts):
                matched.append(spec)
                break
    return matched


def rules_for_path(
    rel_path: str,
) -> tuple[tuple[PerfHunkRule, ...], tuple[PerfPrescreenRule, ...]]:
    """Return `(hunk_rules, prescreen_rules)` scoped to `rel_path` in O(1) for extensions."""
    lower_norm, path_parts, lower_name, ext = _normalize_rel_posix(rel_path)
    if not lower_norm:
        return (), ()

    base_hunk = EXT_TO_HUNK_RULES.get(ext, ())
    base_pre = EXT_TO_PRESCREEN_RULES.get(ext, ())
    glob_specs = _matching_glob_specs(path_parts, lower_name, ext)
    if not glob_specs:
        return base_hunk, base_pre

    hunk_out = list(base_hunk)
    hunk_seen = {(r.category, r.reason) for r in hunk_out}
    pre_out = list(base_pre)
    pre_seen = {(r.rule_id, r.summary) for r in pre_out}
    for spec in glob_specs:
        for hr in spec.hunk_rules:
            key = (hr.category, hr.reason)
            if key not in hunk_seen:
                hunk_seen.add(key)
                hunk_out.append(hr)
        for pr in spec.prescreen_rules:
            pkey = (pr.rule_id, pr.summary)
            if pkey not in pre_seen:
                pre_seen.add(pkey)
                pre_out.append(pr)
    return tuple(hunk_out), tuple(pre_out)


def hunk_rules_for_path(rel_path: str) -> tuple[PerfHunkRule, ...]:
    """Return extension/path-scoped hunk trigger rules for `rel_path`."""
    hunk_rules, _ = rules_for_path(rel_path)
    return hunk_rules


def prescreen_rules_for_path(rel_path: str) -> tuple[PerfPrescreenRule, ...]:
    """Return extension/path-scoped advisory prescreen rules for `rel_path`."""
    _, pre_rules = rules_for_path(rel_path)
    return pre_rules


def companion_format_names_for_path(rel_path: str) -> tuple[str, ...]:
    """Return canonical `EXTRA_SURFACE_PERF_SPECS` names matching `rel_path` in O(1)."""
    lower_norm, path_parts, lower_name, ext = _normalize_rel_posix(rel_path)
    if not lower_norm:
        return ()

    ext_matches = _EXT_TO_COMPANION_FORMATS.get(ext, ())
    glob_matches: list[str] = []
    for compiled_globs, allowed_exts, spec_name in _COMPANION_GLOB_SPECS:
        if allowed_exts and ext not in allowed_exts:
            continue
        for basename_only, glob_parts in compiled_globs:
            if basename_only:
                if _match_segment_wildcard(lower_name, glob_parts[0]):
                    glob_matches.append(spec_name)
                    break
            elif _match_path_segments(path_parts, glob_parts):
                glob_matches.append(spec_name)
                break

    if not glob_matches:
        return ext_matches
    if not ext_matches:
        return tuple(glob_matches)

    matched = set(ext_matches)
    matched.update(glob_matches)
    return tuple(name for name in COMPANION_FORMAT_NAMES if name in matched)


def path_categories_for_path(rel_path: str) -> list[tuple[str, str]]:
    """Return path-based `(category, reason)` performance triggers from specs for `rel_path`."""
    lower_norm, path_parts, lower_name, ext = _normalize_rel_posix(rel_path)
    if not lower_norm:
        return []

    out: list[tuple[str, str]] = list(EXT_TO_PATH_CATEGORIES.get(ext, ()))
    seen_cats = {cat for cat, _ in out}
    for spec in _matching_glob_specs(path_parts, lower_name, ext):
        if spec.path_category is not None and spec.path_category not in seen_cats:
            seen_cats.add(spec.path_category)
            out.append((spec.path_category, f"{spec.name} file ({lower_name})"))
    return out


def resolve_perf_focus_domains(triggers: Sequence[Any]) -> list[tuple[str, str, str]]:
    """Map `PerformanceTrigger` items to deterministic `(domain_key, label, guidance)` tuples."""
    if not triggers:
        return []

    active: set[str] = set()
    for trig in triggers:
        category = getattr(trig, "category", "")
        path = getattr(trig, "path", "")
        reasons = getattr(trig, "reasons", ())

        if category == "perf_prescreen":
            matched_prescreen = False
            for reason in reasons:
                m = _PRESCREEN_RULE_ID_RE.search(reason)
                if m is None:
                    continue
                rule_id = m.group(1)
                matched_prescreen = True
                if rule_id == "perf_data_antipattern":
                    if (
                        ".iterrows" in reason
                        or "Pandas" in reason
                        or "Spark" in reason
                        or ".collect" in reason
                    ):
                        active.add("ai_ml_data_pipeline")
                    else:
                        active.add("database_cache_search")
                else:
                    active.add(_PRESCREEN_RULE_TO_PERF_DOMAIN.get(rule_id, "systems_memory_build"))
            if not matched_prescreen:
                active.add("systems_memory_build")
            continue

        if category == "ui_shader_render":
            suffix = PurePosixPath(path.replace("\\", "/").lower()).suffix
            if suffix in _SHADER_GAME_EXTS:
                active.add("game_engine_realtime")
            else:
                active.add("web_core_web_vitals")
            continue

        domain = CATEGORY_TO_PERF_DOMAIN.get(category, "systems_memory_build")
        active.add(domain)

    return [
        (dom_key, label, guidance)
        for dom_key, (label, guidance) in PERFORMANCE_DOMAIN_GUIDANCE.items()
        if dom_key in active
    ]
