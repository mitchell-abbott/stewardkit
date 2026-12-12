"""Contract and unit tests for 27-language and 8-domain performance auditing."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import time
from typing import NamedTuple

import pytest

from stewardkit._git_utils import detect_performance_surfaces
from stewardkit._perf_specs import (
    ALL_PERF_SPECS,
    CATEGORY_TO_PERF_DOMAIN,
    COMPANION_FORMAT_NAMES,
    EXTRA_SURFACE_PERF_SPECS,
    LANGUAGE_PERF_SPECS,
    PERFORMANCE_DOMAIN_GUIDANCE,
    companion_format_names_for_path,
    resolve_perf_focus_domains,
)
from stewardkit.cli import main
from stewardkit.config import CONFIG_FILENAME, load_config, write_config
from stewardkit.doctor import has_failures
from stewardkit.installer import init_repo
from stewardkit.prescreens import (
    _has_nested_quantifier,
    run_static_prescreens,
    scan_diff_performance,
)
from stewardkit.skills import _classify_path_domain
from stewardkit.sweep_prep import prepare_baseline_sweep, prepare_sweep
from stewardkit.test_parsers.registry import ALL_LANGUAGE_ADAPTERS


class _FakeDiskUsage(NamedTuple):
    total: int
    used: int
    free: int


_AMPLE_DISK = lambda _p: _FakeDiskUsage(
    total=500 * 1024**3,
    used=100 * 1024**3,
    free=400 * 1024**3,
)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
    )


def _make_added_diff(entries: list[tuple[str, str]]) -> str:
    parts: list[str] = []
    for rel, body in entries:
        lines = body.rstrip("\n").split("\n")
        parts.append(
            f"diff --git a/{rel} b/{rel}\n"
            f"--- /dev/null\n"
            f"+++ b/{rel}\n"
            f"@@ -0,0 +1,{len(lines)} @@\n"
            + "".join(f"+{ln}\n" for ln in lines)
        )
    return "".join(parts)


def test_perf_specs_registry_contract_covers_all_supported_languages() -> None:
    """Every adapter in ALL_LANGUAGE_ADAPTERS has a linear-time perf spec and skills domain."""
    adapter_names = tuple(a.name for a in ALL_LANGUAGE_ADAPTERS)
    assert tuple(LANGUAGE_PERF_SPECS.keys()) == adapter_names
    assert len(LANGUAGE_PERF_SPECS) == len(ALL_LANGUAGE_ADAPTERS)

    expected_domains = {
        "web_core_web_vitals",
        "mobile_ui_runtime",
        "game_engine_realtime",
        "desktop_ipc_runtime",
        "ai_ml_data_pipeline",
        "database_cache_search",
        "api_network_realtime",
        "systems_memory_build",
    }
    assert set(PERFORMANCE_DOMAIN_GUIDANCE.keys()) == expected_domains
    for dom_key, (label, guidance) in PERFORMANCE_DOMAIN_GUIDANCE.items():
        assert label.strip(), f"empty display label for {dom_key}"
        assert guidance.strip(), f"empty guidance for {dom_key}"

    for cat, dom_key in CATEGORY_TO_PERF_DOMAIN.items():
        assert dom_key in PERFORMANCE_DOMAIN_GUIDANCE, f"unknown domain {dom_key!r} for {cat!r}"

    for spec in ALL_PERF_SPECS:
        assert spec.name.strip()
        assert spec.extensions or spec.path_globs
        assert spec.perf_domains
        for dom_key in spec.perf_domains:
            assert dom_key in PERFORMANCE_DOMAIN_GUIDANCE, (
                f"spec {spec.name!r} references unknown domain {dom_key!r}"
            )
        if spec.path_category is not None:
            assert spec.path_category in CATEGORY_TO_PERF_DOMAIN

        for hrule in spec.hunk_rules:
            assert hrule.category in CATEGORY_TO_PERF_DOMAIN
            assert isinstance(hrule.needle, str) and len(hrule.needle) > 0
            assert not _has_nested_quantifier(hrule.pattern.pattern), (
                f"nested quantifier in hunk rule {spec.name}:{hrule.reason}"
            )
        for prule in spec.prescreen_rules:
            assert prule.rule_id.startswith("perf_")
            assert isinstance(prule.needle, str) and len(prule.needle) > 0
            assert not _has_nested_quantifier(prule.pattern.pattern), (
                f"nested quantifier in prescreen rule {spec.name}:{prule.rule_id}"
            )
            if prule.exclude_pattern is not None:
                assert not _has_nested_quantifier(prule.exclude_pattern.pattern), (
                    f"nested quantifier in exclude_pattern {spec.name}:{prule.rule_id}"
                )

    assert len(EXTRA_SURFACE_PERF_SPECS) >= 7
    assert COMPANION_FORMAT_NAMES == tuple(spec.name for spec in EXTRA_SURFACE_PERF_SPECS)
    assert companion_format_names_for_path("") == ()
    assert companion_format_names_for_path("src/service.py") == ()
    assert companion_format_names_for_path("index.html") == ("Web Markup & Components",)
    assert companion_format_names_for_path("styles/app.CSS") == ("Web Stylesheets",)
    assert companion_format_names_for_path("src\\player.gd") == ("GDScript",)
    assert companion_format_names_for_path("project.godot") == ("Game Engine & Shaders",)
    assert companion_format_names_for_path("android/app/src/main/res/layout/main.xml") == (
        "Mobile Layout & Apple UI",
    )
    assert companion_format_names_for_path("src-tauri/tauri.conf.json") == ("Desktop UI",)
    assert companion_format_names_for_path("notebooks/eval.ipynb") == ("Notebooks",)
    assert companion_format_names_for_path("vite.config.ts") == ("Web & App Bundlers",)
    assert companion_format_names_for_path("Dockerfile") == ("Containers & Serverless",)

    # Representative path for every single one of the 27 registry languages + extra surfaces
    # must classify to a non-None specialist domain in `skills._classify_path_domain`.
    sample_paths: dict[str, tuple[str, str]] = {
        "Python": ("src/service.py", "backend"),
        "JS/TS/TSX": ("src/handler.ts", "backend"),
        "Go": ("cmd/server.go", "backend"),
        "Rust": ("src/engine.rs", "backend"),
        "Java": ("src/OrderService.java", "backend"),
        "Kotlin": ("app/MainActivity.kt", "mobile"),
        "C#": ("src/PlayerController.cs", "backend"),
        "Swift": ("app/HomeView.swift", "mobile"),
        "PHP": ("src/Controller.php", "backend"),
        "Zig": ("src/allocator.zig", "backend"),
        "C/C++": ("src/actor.cpp", "backend"),
        "Dart": ("lib/home_screen.dart", "mobile"),
        "Gleam": ("src/router.gleam", "backend"),
        "Elixir": ("lib/cache.ex", "backend"),
        "Scala": ("src/Job.scala", "backend"),
        "Ruby": ("app/models/order.rb", "backend"),
        "Lua": ("src/loop.lua", "backend"),
        "Perl": ("lib/Parser.pm", "backend"),
        "Bats": ("bin/deploy.sh", "backend"),
        "PowerShell": ("tools/Sync.ps1", "backend"),
        "R": ("analysis/model.R", "backend"),
        "VB.NET": ("src/Billing.vb", "backend"),
        "SQL": ("db/report.sql", "database"),
        "COBOL": ("mainframe/LEDGER.cbl", "backend"),
        "Terraform/OpenTofu": ("infra/main.tf", "devops"),
        "OPA/Rego": ("policy/authz.rego", "devops"),
        "Helm": ("charts/app/templates/deploy.yaml", "devops"),
    }
    assert set(sample_paths.keys()) == set(adapter_names)
    for lang, (rel, expected_dom) in sample_paths.items():
        actual = _classify_path_domain(rel)
        assert actual == expected_dom, f"{lang} ({rel}): expected {expected_dom!r}, got {actual!r}"
        assert LANGUAGE_PERF_SPECS[lang].skills_domain == expected_dom

    extra_surface_samples: dict[str, tuple[str, str]] = {
        "Web Markup & Components": ("web/index.htm", "frontend"),
        "Web Stylesheets": ("styles/theme.less", "frontend"),
        "GDScript": ("scenes/player.gd", "game-dev"),
        "Game Engine & Shaders": ("game/project.godot", "game-dev"),
        "Mobile Layout & Apple UI": ("android/app/src/main/res/layout/activity_main.xml", "mobile"),
        "Desktop UI": ("src-tauri/tauri.conf.json", "frontend"),
        "Notebooks": ("notebooks/train.ipynb", "backend"),
        "Web & App Bundlers": ("vite.config.ts", "frontend"),
        "Containers & Serverless": ("Dockerfile", "devops"),
    }
    assert set(extra_surface_samples.keys()) == {spec.name for spec in EXTRA_SURFACE_PERF_SPECS}
    extra_specs_by_name = {spec.name: spec for spec in EXTRA_SURFACE_PERF_SPECS}
    for spec_name, (rel, expected_dom) in extra_surface_samples.items():
        actual = _classify_path_domain(rel)
        assert actual == expected_dom, (
            f"{spec_name} ({rel}): expected {expected_dom!r}, got {actual!r}"
        )
        assert extra_specs_by_name[spec_name].skills_domain == expected_dom
        assert spec_name in companion_format_names_for_path(rel)

    extra_samples = (
        ("styles/base.sass", "frontend"),
        ("pages/landing.mdx", "frontend"),
        ("ios/Main.storyboard", "mobile"),
        ("ios/Cell.xib", "mobile"),
        ("ios/AppDelegate.m", "mobile"),
        ("shaders/lit.metal", "game-dev"),
        ("shaders/compute.wgsl", "game-dev"),
        ("project.godot", "game-dev"),
        ("ui/MainWindow.qml", "frontend"),
        ("ui/MainWindow.xaml", "frontend"),
        ("webpack.config.js", "frontend"),
        ("webpack.common.js", "frontend"),
        ("esbuild.mjs", "frontend"),
        ("rspack.config.ts", "frontend"),
        ("next.config.mjs", "frontend"),
        ("tailwind.config.js", "frontend"),
        ("angular.json", "frontend"),
        ("tsconfig.json", "frontend"),
        ("deploy/charts/app/Chart.yaml", "devops"),
        ("src/components/charts/BarChart.tsx", "frontend"),
        ("src/charts/plot.py", "backend"),
    )
    for rel, expected_dom in extra_samples:
        assert _classify_path_domain(rel) == expected_dom

    bundler_paths = (
        "webpack.config.js",
        "webpack.common.js",
        "webpack.config.cts",
        "esbuild.mjs",
        "esbuild.config.ts",
        "rspack.config.ts",
        "vite.config.ts",
        "vite.config.mts",
        "next.config.mjs",
        "tailwind.config.js",
        "babel.config.json",
        "angular.json",
        "tsconfig.json",
        "tsconfig.app.json",
    )
    bundler_triggers = {
        (t.category, t.path) for t in detect_performance_surfaces(bundler_paths)
    }
    for bundler_path in bundler_paths:
        assert _classify_path_domain(bundler_path) == "frontend"
        assert companion_format_names_for_path(bundler_path) == ("Web & App Bundlers",)
        assert ("build_bundle_config", bundler_path) in bundler_triggers

    for non_bundler_path, expected_dom in (
        ("docs/webpack-guide.md", "documentation"),
        ("docs/esbuild.md", "documentation"),
        ("docs/vite.config.md", "documentation"),
        ("docs/webpack.config.md", "documentation"),
        ("src/webpack_loader.py", "backend"),
        ("cmd/esbuild_runner.go", "backend"),
        ("crates/rspack_core.rs", "backend"),
        ("src/webpack.config.py", "backend"),
        ("src/vite.config_helper.py", "backend"),
        ("src/vite.config_helper.js", "backend"),
    ):
        assert _classify_path_domain(non_bundler_path) == expected_dom
        assert companion_format_names_for_path(non_bundler_path) == ()

    assert (
        detect_performance_surfaces(
            [
                "src/webpack_loader.py",
                "cmd/esbuild_runner.go",
                "crates/rspack_core.rs",
                "src/webpack.config.py",
                "src/vite.config_helper.py",
                "src/vite.config_helper.js",
            ]
        )
        == []
    )


def test_detect_performance_surfaces_covers_all_8_domains_and_isolates_languages() -> None:
    """Path + hunk triggers cover all 8 domains and isolate language rules to matching files."""
    diff_entries = [
        # 1. Web & Core Web Vitals
        ("web/index.html", '<img src="/hero.png">\n<script src="/app.js"></script>\n'),
        ("styles/app.css", "@import url('fonts.css');\n.btn { transition: all 0.2s; }\n"),
        # 2. Mobile UI & Runtime
        ("app/Screen.kt", "fun load() = runBlocking { fetch() }\n"),
        ("ios/Loader.swift", "DispatchQueue.main.sync { update() }\n"),
        ("lib/store.dart", "final raw = file.readAsStringSync();\n"),
        ("android/app/src/main/res/layout/main.xml", "<LinearLayout android:layout_weight=\"1\" />\n"),
        # 3. Game Engines & Real-Time Graphics
        ("game/Enemy.cs", "void Update() { var p = GameObject.Find(\"Hero\"); }\n"),
        ("engine/World.cpp", "void AEnemy::Tick(float dt) { GetAllActorsOfClass(this); }\n"),
        ("scenes/player.gd", "func _process(delta):\n\tvar s = ResourceLoader.load(\"res://a.tscn\")\n"),
        ("shaders/water.frag", "if (alpha < 0.1) discard;\n"),
        # 4. Desktop & Cross-Platform IPC
        ("desktop/preload.ts", "const res = ipcRenderer.sendSync('load-state');\n"),
        ("src-tauri/src/main.rs", "#[tauri::command]\nfn export_all() {}\n"),
        ("src-tauri/tauri.conf.json", '{"build": {}}\n'),
        # 5. AI / LLM & ML / Data Pipelines
        ("ml/embed.py", "for _, row in df.iterrows():\n    client.embeddings.create(input=row['txt'])\n"),
        ("analysis/join.R", "out <- rbind(out, next_row)\n"),
        ("notebooks/eval.ipynb", '{"source": ["df.iterrows()"]}\n'),
        # 6. Database, Cache & Search
        ("db/search.sql", "SELECT * FROM orders WHERE sku LIKE '%ABC' ORDER BY RANDOM();\n"),
        ("app/models/order.rb", "Order.all.each { |o| process(o) }\n"),
        # 7. API, Realtime, Async & Serverless
        ("srv/client.go", "c := http.Client{}\n"),
        ("src/Job.scala", "val res = Await.result(fut, timeout)\n"),
        ("src/Billing.vb", "Dim v = task.Result\n"),
        # 8. Systems, Memory, Concurrency & Containers
        ("ops/sync.ps1", "$items += $entry\n"),
        ("mainframe/LEDGER.cbl", "       SEARCH LEDGER-ITEM AT END DISPLAY 'MISS'.\n"),
        ("policy/authz.rego", "resp := http.send({\"url\": \"https://api.internal\"})\n"),
        ("charts/app/templates/deploy.yaml", "val: {{ lookup \"v1\" \"Secret\" \"default\" \"cfg\" }}\n"),
        ("Dockerfile", "COPY . .\n"),
        ("src/list_util.gleam", "list.append(acc, [item])\n"),
        ("lib/table.ex", ":ets.match(:cache, {:_, :_})\n"),
        ("src/buf.zig", "const data = try reader.readToEndAlloc(alloc, 1024);\n"),
        ("lib/parse.pl", "if ($line =~ /foo/) { $dbh->prepare('x'); }\n"),
        ("bin/scan.sh", "while read line; do echo \"$line\"; done\n"),
        ("src/index.php", "$raw = file_get_contents($url);\n"),
        ("src/Engine.java", "Pattern p = Pattern.compile(\"abc\");\n"),
        ("game/loop.lua", "function love.update(dt) table.insert(items, dt) end\n"),
        ("infra/main.tf", "resource \"null_resource\" \"x\" { for_each = var.items }\n"),
    ]
    paths = [p for p, _ in diff_entries]
    diff_text = _make_added_diff(diff_entries)

    triggers = detect_performance_surfaces(paths, diff_text)
    focus = resolve_perf_focus_domains(triggers)
    resolved_keys = [k for k, _lbl, _guide in focus]
    assert resolved_keys == list(PERFORMANCE_DOMAIN_GUIDANCE.keys())

    # Extension/path isolation: language-specific syntax in unrelated file types must NOT trigger.
    isolated_entries = [
        (
            "src/neutral_math.py",
            "x = 1\n"
            "x += 2\n"
            "msg = 'rbind(a, b) SEARCH TABLE GameObject.Find GetAllActorsOfClass'\n"
            "css = 'transition: all; @import url(x)'\n"
            "rego = 'http.send(x) lookup v1 ResourceLoader.load'\n",
        ),
        (
            "config/app.yaml",
            "note: lookup something in non-helm yaml\n",
        ),
        (
            "src/plain.go",
            "package main\nfunc add(a, b int) int { return a + b }\n",
        ),
    ]
    iso_paths = [p for p, _ in isolated_entries]
    iso_diff = _make_added_diff(isolated_entries)
    assert detect_performance_surfaces(iso_paths, iso_diff) == []

    # Helm lookup hunk rule requires Go-template first-arg syntax (no plain YAML prose FPs).
    helm_entries = [
        ("Chart.yaml", "description: Fast DNS lookup service\n"),
        ("deploy/charts/app/Chart.yaml", "description: Fast DNS lookup service\n"),
        ("charts/app/values.yaml", "note: enable cache lookup for keys\n"),
        ("charts/app/templates/secret.yaml", 'val: {{ lookup "v1" "Secret" "default" "cfg" }}\n'),
    ]
    helm_triggers = detect_performance_surfaces(
        [p for p, _ in helm_entries],
        _make_added_diff(helm_entries),
    )
    helm_reasons = {t.path: " | ".join(t.reasons) for t in helm_triggers}
    assert "lookup" not in helm_reasons.get("Chart.yaml", "")
    assert "lookup" not in helm_reasons.get("deploy/charts/app/Chart.yaml", "")
    assert "lookup" not in helm_reasons.get("charts/app/values.yaml", "")
    assert "lookup" in helm_reasons.get("charts/app/templates/secret.yaml", "")

    # Swift multi-space `some  View` matches the View needle soundly.
    swift_triggers = detect_performance_surfaces(
        ["ios/Card.swift"],
        _make_added_diff([("ios/Card.swift", "var body: some  View { Text(\"hi\") }\n")]),
    )
    assert any(t.category == "mobile_ui_render" for t in swift_triggers)


def test_perf_prescreen_covers_web_mobile_game_async_and_registry_languages(
    tmp_path: Path,
) -> None:
    """Advisory perf prescreens flag high-signal antipatterns across stacks as WARN only."""
    repo = tmp_path / "polyglot_repo"
    (repo / "src").mkdir(parents=True)

    py_async_src = (
        "import requests\n"
        "import subprocess\n"
        "import time\n"
        "import urllib.request\n"
        "\n"
        "async def fetch_handler(url: str) -> None:\n"
        "    time.sleep(1)\n"
        "    requests.get(url)\n"
        "    urllib.request.urlopen(url)\n"
        "    subprocess.run(['echo', 'hi'], check=False)\n"
        "    def inner_sync() -> None:\n"
        "        time.sleep(0.1)\n"
        "\n"
        "def sync_worker(df, redis_client) -> None:\n"
        "    for _i, _r in df.iterrows():\n"
        "        pass\n"
        "    redis_client.keys('*')\n"
        "    time.sleep(0.1)\n"
    )
    (repo / "src" / "async_api.py").write_text(py_async_src, encoding="utf-8")

    entries = [
        ("src/async_api.py", py_async_src),
        # Web: blocking script + un-sized img flagged; deferred/module script + sized img clean
        (
            "web/page.html",
            '<script src="/blocking.js"></script>\n'
            '<script src="/deferred.js" defer></script>\n'
            '<script type="module" src="/esm.js"></script>\n'
            '<img src="/hero.png" alt="Hero">\n'
            '<img src="/ok.png" width="640" height="360" alt="OK">\n'
            '<script src="/js/async-utils.js"></script>\n'
            '<img src="/unsized.png"><svg width="10" height="10"></svg>\n',
        ),
        (
            "styles/main.css",
            "@import url('extra.css');\n"
            ".card { transition: all 0.3s ease; }\n"
            ".good { transition: transform 0.2s ease; }\n",
        ),
        # Mobile
        ("app/Feed.kt", "fun load() = runBlocking { sync() }\n"),
        ("ios/Feed.swift", "DispatchQueue.main.sync { reload() }\nlet d = Data(contentsOf: url)\n"),
        ("lib/io.dart", "final txt = file.readAsStringSync();\n"),
        # Desktop
        ("desktop/bridge.ts", "const cfg = ipcRenderer.sendSync('cfg');\nconst s = execSync('ls');\n"),
        # Game
        (
            "game/Player.cs",
            "var g = GameObject.Find(\"Boss\");\n"
            "var c = Camera.main;\n"
            "var w = new WaitForSeconds(0.5f);\n"
            "var r = task.Result;\n",
        ),
        ("engine/Enemy.cpp", "GetAllActorsOfClass(World);\nstd::cout << x << std::endl;\n"),
        ("scenes/world.gd", "var r = ResourceLoader.load(\"res://map.tscn\")\n"),
        # Data / Async / Registry languages
        (
            "db/queries.sql",
            "SELECT * FROM users WHERE name LIKE '%bob' ORDER BY RANDOM();\n",
        ),
        ("src/SparkJob.scala", "val rows = df.collect()\nval v = Await.result(f, d)\n"),
        ("src/Worker.vb", "Dim x = t.Wait()\n"),
        ("ops/run.ps1", "$arr += $item\n$count += 1\n$total += 0.5 # comment\n"),
        ("analysis/fit.R", "mat <- rbind(mat, row)\n"),
        ("src/list_ops.gleam", "list.append(xs, ys)\n"),
        ("lib/store.ex", ":ets.match(:tbl, :_)\n"),
        ("policy/check.rego", "r := http.send({\"url\": \"https://x\"})\n"),
        ("Chart.yaml", "description: Fast DNS lookup service\n"),
        ("charts/app/values.yaml", "note: enable cache lookup for keys\n"),
        ("charts/api/templates/cm.yaml", "x: {{ lookup \"v1\" \"ConfigMap\" \"ns\" \"n\" }}\n"),
        ("Dockerfile", "COPY . .\n"),
        (
            "mainframe/PAYROLL.cbl",
            "       SEARCH EMP-REC AT END STOP RUN.\n"
            "       SEARCH ALL SORTED-REC AT END STOP RUN.\n",
        ),
    ]
    diff_text = _make_added_diff(entries)
    findings = scan_diff_performance(
        repo,
        diff_text,
        changed_files=[p for p, _ in entries],
    )

    assert findings
    assert all(f.category == "performance" and f.severity == "WARN" for f in findings)

    by_path_rule = {(f.path, f.rule_id, f.line) for f in findings}
    by_rule = {f.rule_id for f in findings}

    # Python AST async blocking: lines 7, 8, 9, 10 flagged; inner sync def (12) & sync_worker (18) NOT flagged!
    assert ("src/async_api.py", "perf_async_blocking_io", 7) in by_path_rule
    assert ("src/async_api.py", "perf_async_blocking_io", 8) in by_path_rule
    assert ("src/async_api.py", "perf_async_blocking_io", 9) in by_path_rule
    assert ("src/async_api.py", "perf_async_blocking_io", 10) in by_path_rule
    assert ("src/async_api.py", "perf_async_blocking_io", 12) not in by_path_rule
    assert ("src/async_api.py", "perf_async_blocking_io", 18) not in by_path_rule
    assert ("src/async_api.py", "perf_data_antipattern", 15) in by_path_rule
    assert ("src/async_api.py", "perf_data_antipattern", 17) in by_path_rule

    # Web CWV exclude patterns work cleanly
    assert ("web/page.html", "perf_web_render_blocking", 1) in by_path_rule
    assert ("web/page.html", "perf_web_render_blocking", 2) not in by_path_rule
    assert ("web/page.html", "perf_web_render_blocking", 3) not in by_path_rule
    assert ("web/page.html", "perf_web_img_dimensions", 4) in by_path_rule
    assert ("web/page.html", "perf_web_img_dimensions", 5) not in by_path_rule
    assert ("web/page.html", "perf_web_render_blocking", 6) in by_path_rule
    assert ("web/page.html", "perf_web_img_dimensions", 7) in by_path_rule
    assert ("styles/main.css", "perf_web_render_blocking", 1) in by_path_rule
    assert ("styles/main.css", "perf_web_layout_thrash", 2) in by_path_rule
    assert ("styles/main.css", "perf_web_layout_thrash", 3) not in by_path_rule

    # PowerShell += flags non-numeric array/string appends, skips numeric increments
    assert ("ops/run.ps1", "perf_lang_antipattern", 1) in by_path_rule
    assert ("ops/run.ps1", "perf_lang_antipattern", 2) not in by_path_rule
    assert ("ops/run.ps1", "perf_lang_antipattern", 3) not in by_path_rule

    # Helm lookup prescreen flags Go-template lookup, skips plain YAML prose
    assert ("Chart.yaml", "perf_lang_antipattern", 1) not in by_path_rule
    assert ("charts/app/values.yaml", "perf_lang_antipattern", 1) not in by_path_rule
    assert ("charts/api/templates/cm.yaml", "perf_lang_antipattern", 1) in by_path_rule

    # COBOL binary SEARCH ALL is NOT flagged; linear SEARCH IS flagged
    assert ("mainframe/PAYROLL.cbl", "perf_lang_antipattern", 1) in by_path_rule
    assert ("mainframe/PAYROLL.cbl", "perf_lang_antipattern", 2) not in by_path_rule

    # Linear-time ReDoS regression guards for web <script> and <img> rules
    for dos_path, dos_body, expected_count in (
        ("web/dos_script.html", "<script " * 20_000 + "\n", 0),
        ("web/dos_img_w.html", '<img src="a.png">' + " width=1" * 20_000 + "\n", 1),
        ("web/dos_img_h.html", '<img src="a.png">' + " height=1" * 20_000 + "\n", 1),
    ):
        t0 = time.monotonic()
        dos_findings = scan_diff_performance(
            repo,
            _make_added_diff([(dos_path, dos_body)]),
            changed_files=[dos_path],
        )
        elapsed = time.monotonic() - t0
        assert elapsed < 1.0, f"{dos_path} took {elapsed:.3f}s (expected strictly linear <1.0s)"
        assert len(dos_findings) == expected_count

    # All required rule families fired
    expected_rules = {
        "perf_web_render_blocking",
        "perf_web_img_dimensions",
        "perf_web_layout_thrash",
        "perf_mobile_main_thread_block",
        "perf_desktop_sync_ipc",
        "perf_game_frame_hotspot",
        "perf_data_antipattern",
        "perf_async_blocking_io",
        "perf_lang_antipattern",
    }
    assert expected_rules.issubset(by_rule)

    # Orchestrator keeps perf_prescreen strictly WARN (never FAIL).
    ps_rep = run_static_prescreens(
        repo,
        diff_text=diff_text,
        changed_paths=[p for p, _ in entries],
    )
    assert has_failures(ps_rep.checks) is False
    checks_map = {c.name: c for c in ps_rep.checks}
    assert checks_map["perf_prescreen"].status == "WARN"


def test_sweep_prep_renders_domain_audit_focus_checklist_and_json_domains(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """sweep-prep diff, baseline, and JSON expose performance_domains and Audit Focus Areas."""
    home = tmp_path / "home"
    home.mkdir()
    repo = tmp_path / "repo"
    init_repo(
        repo,
        harnesses=["claude"],
        require_specialist_skills=False,
        require_tests_doc_parity=False,
        min_free_disk_gb=0.0,
    )
    (repo / "src").mkdir()
    (repo / "src" / "base.py").write_text("VALUE = 1\n", encoding="utf-8")

    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "commit.gpgsign", "false")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial")

    _git(repo, "checkout", "-b", "feat/multi-domain-perf")
    (repo / "web").mkdir()
    (repo / "web" / "index.html").write_text('<img src="/hero.png">\n', encoding="utf-8")
    (repo / "game").mkdir()
    (repo / "game" / "Actor.cs").write_text(
        "void Update() { var p = GameObject.Find(\"Hero\"); }\n",
        encoding="utf-8",
    )
    (repo / "db").mkdir()
    (repo / "db" / "orders.sql").write_text("SELECT * FROM orders;\n", encoding="utf-8")
    (repo / "src" / "handler.py").write_text(
        "import time\nasync def serve() -> None:\n    time.sleep(1)\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "add multi-domain perf surfaces")

    # 1. Diff sweep-prep report & bundle checklist
    rep = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert rep.performance_audit_required is True
    assert "web_core_web_vitals" in rep.performance_domains
    assert "game_engine_realtime" in rep.performance_domains
    assert "database_cache_search" in rep.performance_domains
    assert "api_network_realtime" in rep.performance_domains
    assert "**Audit Focus Areas:**" in rep.bundle_markdown
    assert "**Web & Core Web Vitals:**" in rep.bundle_markdown
    assert "**Game Engines & Real-Time Graphics:**" in rep.bundle_markdown
    assert "**Database, Cache & Search:**" in rep.bundle_markdown
    assert "**API, Realtime, Async & Serverless:**" in rep.bundle_markdown

    # CLI diff --json exposes performance_domains
    rc_diff = main(["sweep-prep", str(repo), "--home", str(home), "--json"])
    assert rc_diff == 0
    diff_payload = json.loads(capsys.readouterr().out)
    assert diff_payload["performance_domains"] == rep.performance_domains

    # 2. Baseline sweep-prep report, bundle checklist, and CLI --baseline --json
    b_rep = prepare_baseline_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert b_rep.performance_audit_required is True
    assert "web_core_web_vitals" in b_rep.performance_domains
    assert "database_cache_search" in b_rep.performance_domains
    assert "**Audit Focus Areas:**" in b_rep.bundle_markdown
    assert "**Web & Core Web Vitals:**" in b_rep.bundle_markdown
    assert "**Database, Cache & Search:**" in b_rep.bundle_markdown

    rc_base = main(["sweep-prep", str(repo), "--baseline", "--home", str(home), "--json"])
    assert rc_base == 0
    base_payload = json.loads(capsys.readouterr().out)
    assert base_payload["performance_domains"] == b_rep.performance_domains

    # 3. Disabling bar.performance_audit clears performance_domains and omits checklist
    cfg = load_config(repo, include_local=False, include_user=False)
    cfg.bar.performance_audit = False
    write_config(repo, cfg)
    _git(repo, "add", CONFIG_FILENAME)
    _git(repo, "commit", "-m", "disable performance audit")

    dis_rep = prepare_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert dis_rep.performance_audit_enabled is False
    assert dis_rep.performance_audit_required is False
    assert dis_rep.performance_domains == []
    assert "**Audit Focus Areas:**" not in dis_rep.bundle_markdown

    dis_base = prepare_baseline_sweep(repo, home_dir=home, disk_usage_fn=_AMPLE_DISK)
    assert dis_base.performance_audit_enabled is False
    assert dis_base.performance_audit_required is False
    assert dis_base.performance_domains == []
    assert "**Audit Focus Areas:**" not in dis_base.bundle_markdown
