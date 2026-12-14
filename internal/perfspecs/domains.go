package perfspecs

import (
	"regexp"
	"strings"
)

// PerfFocusDomains lists all 8 canonical performance audit domains in deterministic display order,
// matching Python `PERFORMANCE_DOMAIN_GUIDANCE` insertion order 1:1.
var PerfFocusDomains = []PerfFocusDomain{
	{
		Key:   "web_core_web_vitals",
		Label: "Web & Core Web Vitals",
		Guidance: "Audit LCP (<=2.5s: render-blocking JS/CSS, hero preload/fetchpriority, SSR waterfalls, " +
			"image sizing), INP (<=200ms: long tasks >50ms, forced reflow/layout thrashing, " +
			"unvirtualized lists, unthrottled scroll/input handlers, storage thrashing), CLS (<=0.1: " +
			"missing img/video width/height/aspect-ratio, font-display, layout-animating keyframes), " +
			"and bundle/hydration weight (barrel imports, oversized client boundaries).",
	},
	{
		Key:   "mobile_ui_runtime",
		Label: "Mobile UI & Runtime",
		Guidance: "Audit 60/120Hz frame pacing and jank, main-thread blocking (runBlocking, " +
			"DispatchQueue.main.sync, sync disk/network I/O), cold-start latency (TTID/TTFD), " +
			"list virtualization and recomposition/rebuild storms, bitmap/memory leaks and retain " +
			"cycles, and battery/sensor polling.",
	},
	{
		Key:   "game_engine_realtime",
		Label: "Game Engines & Real-Time Graphics",
		Guidance: "Audit frame budget (16.6ms @ 60fps / 8.3ms @ 120fps), per-frame GC/heap allocations " +
			"(LINQ, boxing, WaitForSeconds, string concat, unreserved containers), per-frame " +
			"scene/actor lookups, synchronous asset/scene loading hitches, physics/raycast hotspots, " +
			"draw calls/material instancing/LOD/pooling, shader overdraw/branching/discard, and " +
			"per-tick netcode/RPC floods.",
	},
	{
		Key:   "desktop_ipc_runtime",
		Label: "Desktop & Cross-Platform IPC",
		Guidance: "Audit synchronous IPC (sendSync) blocking renderer/UI threads, blocking main-process or " +
			"async command threads with sync I/O, oversized IPC serialization payloads, " +
			"window/resource leaks, and app bundle weight.",
	},
	{
		Key:   "ai_ml_data_pipeline",
		Label: "AI / LLM & ML / Data Pipelines",
		Guidance: "Audit sequential LLM/embedding API calls inside loops vs. batching/concurrency, missing " +
			"response streaming (TTFT), unbounded prompt/context growth, Pandas iterrows()/loop " +
			"concat() O(N^2) copies, missing torch.inference_mode() or GPU-CPU sync inside loops, " +
			"and unchunked dataset/parser streaming.",
	},
	{
		Key:   "database_cache_search",
		Label: "Database, Cache & Search",
		Guidance: "Audit N+1 ORM/GraphQL queries and missing eager loading/DataLoader, full table/DynamoDB " +
			"scans or leading-wildcard LIKE '%', missing indexes or unbounded result sets (missing " +
			"LIMIT/cursor pagination), Redis KEYS * / missing pipelines or TTLs, and cache stampedes.",
	},
	{
		Key:   "api_network_realtime",
		Label: "API, Realtime, Async & Serverless",
		Guidance: "Audit async event-loop starvation (sync blocking I/O inside async functions), " +
			"per-request HTTP/DB client creation without connection pooling, missing " +
			"timeouts/backpressure, unbounded WebSocket/queue fan-out, missing API pagination, and " +
			"serverless cold-start bloat.",
	},
	{
		Key:   "systems_memory_build",
		Label: "Systems, Memory, Concurrency & Containers",
		Guidance: "Audit algorithmic complexity (O(N^2) loops/sorts, ReDoS), unbounded file/memory loads, " +
			"lock contention or locks held across I/O/.await, hot-loop allocations/copies " +
			"(clone/Sprintf/endl/+= array or string concat/defer in loops), Dockerfile/build " +
			"layer-cache busting, and unbounded log/metric cardinality.",
	},
}

// PerformanceDomainGuidance maps each canonical domain key to its PerfFocusDomain metadata.
var PerformanceDomainGuidance = func() map[string]PerfFocusDomain {
	m := make(map[string]PerfFocusDomain, len(PerfFocusDomains))
	for _, d := range PerfFocusDomains {
		m[d.Key] = d
	}
	return m
}()

// PerfCategoryToDomain maps performance trigger categories to one of the 8 canonical domain keys.
var PerfCategoryToDomain = map[string]string{
	// Universal & existing categories
	"nested_loops_complexity":   "systems_memory_build",
	"regex_scanning":            "systems_memory_build",
	"filesystem_io":             "systems_memory_build",
	"serialization_compression": "systems_memory_build",
	"concurrency_locks":         "systems_memory_build",
	"parser_pipeline":           "systems_memory_build",
	"db_orm_query":              "database_cache_search",
	"database_query":            "database_cache_search",
	"network_subprocess":        "api_network_realtime",
	"ui_shader_render":          "web_core_web_vitals",
	"build_bundle_config":       "web_core_web_vitals",
	"perf_prescreen":            "systems_memory_build",
	// Domain-specific categories
	"web_core_web_vitals":    "web_core_web_vitals",
	"mobile_ui_render":       "mobile_ui_runtime",
	"mobile_ui_lifecycle":    "mobile_ui_runtime",
	"game_engine_render":     "game_engine_realtime",
	"game_frame_loop_gc":     "game_engine_realtime",
	"desktop_ipc_runtime":    "desktop_ipc_runtime",
	"ai_ml_data_pipeline":    "ai_ml_data_pipeline",
	"iac_policy_cloud":       "systems_memory_build",
	"systems_memory_runtime": "systems_memory_build",
}

var prescreenRuleToPerfDomain = map[string]string{
	"perf_web_render_blocking":      "web_core_web_vitals",
	"perf_web_img_dimensions":       "web_core_web_vitals",
	"perf_web_layout_thrash":        "web_core_web_vitals",
	"perf_mobile_main_thread_block": "mobile_ui_runtime",
	"perf_game_frame_hotspot":       "game_engine_realtime",
	"perf_desktop_sync_ipc":         "desktop_ipc_runtime",
	"perf_async_blocking_io":        "api_network_realtime",
	"perf_data_antipattern":         "database_cache_search",
	"perf_lang_antipattern":         "systems_memory_build",
	"perf_nested_quantifier_regex":  "systems_memory_build",
	"perf_unbounded_file_read":      "systems_memory_build",
	"perf_hot_loop_call":            "systems_memory_build",
}

var shaderGameExts = map[string]bool{
	".gd":       true,
	".gdshader": true,
	".tscn":     true,
	".tres":     true,
	".shader":   true,
	".compute":  true,
	".cginc":    true,
	".hlsl":     true,
	".glsl":     true,
	".wgsl":     true,
	".vert":     true,
	".frag":     true,
	".comp":     true,
	".usf":      true,
	".ush":      true,
	".metal":    true,
	".uproject": true,
	".uplugin":  true,
}

var prescreenRuleIDRE = regexp.MustCompile(`perf_prescreen\s+\[([a-z0-9_]+)\]`)

// ResolvePerfFocusDomains maps performance surface triggers to deterministic
// `[3]string{domainKey, label, guidance}` tuples in canonical PerfFocusDomains order.
func ResolvePerfFocusDomains(triggers []TriggerInput) [][3]string {
	if len(triggers) == 0 {
		return nil
	}

	active := make(map[string]bool, len(PerfFocusDomains))
	for _, trig := range triggers {
		switch trig.Category {
		case "perf_prescreen":
			matchedPrescreen := false
			for _, reason := range trig.Reasons {
				m := prescreenRuleIDRE.FindStringSubmatch(reason)
				if m == nil {
					continue
				}
				ruleID := m[1]
				matchedPrescreen = true
				if ruleID == "perf_data_antipattern" {
					if strings.Contains(reason, ".iterrows") ||
						strings.Contains(reason, "Pandas") ||
						strings.Contains(reason, "Spark") ||
						strings.Contains(reason, ".collect") {
						active["ai_ml_data_pipeline"] = true
					} else {
						active["database_cache_search"] = true
					}
				} else if dom, ok := prescreenRuleToPerfDomain[ruleID]; ok {
					active[dom] = true
				} else {
					active["systems_memory_build"] = true
				}
			}
			if !matchedPrescreen {
				active["systems_memory_build"] = true
			}
		case "ui_shader_render":
			_, _, _, suffix := normalizeRelPosix(trig.Path)
			if shaderGameExts[suffix] {
				active["game_engine_realtime"] = true
			} else {
				active["web_core_web_vitals"] = true
			}
		default:
			if dom, ok := PerfCategoryToDomain[trig.Category]; ok {
				active[dom] = true
			} else {
				active["systems_memory_build"] = true
			}
		}
	}

	return collectCanonicalDomains(active)
}

// ResolvePerfFocusDomainsForCategories maps raw trigger category strings to deterministic
// `[3]string{domainKey, label, guidance}` tuples in canonical PerfFocusDomains order.
func ResolvePerfFocusDomainsForCategories(categories []string) [][3]string {
	if len(categories) == 0 {
		return nil
	}
	active := make(map[string]bool, len(PerfFocusDomains))
	for _, cat := range categories {
		if dom, ok := PerfCategoryToDomain[cat]; ok {
			active[dom] = true
		} else {
			active["systems_memory_build"] = true
		}
	}
	return collectCanonicalDomains(active)
}

func collectCanonicalDomains(active map[string]bool) [][3]string {
	out := make([][3]string, 0, len(active))
	for _, dom := range PerfFocusDomains {
		if active[dom.Key] {
			out = append(out, [3]string{dom.Key, dom.Label, dom.Guidance})
		}
	}
	return out
}
