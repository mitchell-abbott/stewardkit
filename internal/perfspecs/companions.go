package perfspecs

// ExtraSurfacePerfSpecs defines the 9 non-27-registry UI, Game, Mobile, Desktop,
// Notebook, Bundler, and Container/Serverless companion surfaces in canonical order.
var ExtraSurfacePerfSpecs = []LanguagePerfSpec{
	{
		Name:         "Web Markup & Components",
		Extensions:   []string{".html", ".htm", ".vue", ".svelte", ".astro", ".mdx", ".jsx", ".tsx"},
		SkillsDomain: "frontend",
		PerfDomains:  []string{"web_core_web_vitals"},
		PathCategory: "web_core_web_vitals",
		HunkRules: []PerfHunkRule{
			hr("web_core_web_vitals", "added line matches <script> tag", "<script", `<script\b`),
			hr("web_core_web_vitals", "added line matches <img> tag", "<img", `<img\b`),
			hr("web_core_web_vitals", "added line matches <video> tag", "<video", `<video\b`),
			hr("web_core_web_vitals", "added line matches <iframe> embed", "<iframe", `<iframe\b`),
			hr("web_core_web_vitals", "added line matches <link> resource tag", "<link", `<link\b`),
		},
		PrescreenRules: []PerfPrescreenRule{
			{
				RuleID:         "perf_web_render_blocking",
				Summary:        "Render-blocking <script src=...> without defer, async, or type='module' delays LCP",
				Needle:         "<script",
				Pattern:        webRenderBlockingScriptRE,
				Match:          matchWebRenderBlockingScript,
				ExcludePattern: webRenderBlockingExcludeRE,
			},
			{
				RuleID:  "perf_web_img_dimensions",
				Summary: "<img> tag missing explicit width and height attributes risks Cumulative Layout Shift (CLS)",
				Needle:  "<img",
				Pattern: webImgTagRE,
				Match:   matchWebImgTag,
				Exclude: excludeWebImgDimensions,
			},
		},
	},
	{
		Name:         "Web Stylesheets",
		Extensions:   []string{".css", ".scss", ".sass", ".less"},
		SkillsDomain: "frontend",
		PerfDomains:  []string{"web_core_web_vitals"},
		PathCategory: "web_core_web_vitals",
		HunkRules: []PerfHunkRule{
			hr("web_core_web_vitals", "added line matches CSS @import waterfall", "@import", `@import\s+(?:url\s*\(|["'])`),
			hr("web_core_web_vitals", "added line matches CSS transition: all", "transition", `\btransition\s*:\s*all\b`),
			hr("web_core_web_vitals", "added line matches CSS @font-face rule", "@font-face", `@font-face\b`),
			hr("web_core_web_vitals", "added line matches CSS will-change layer promotion", "will-change", `\bwill-change\s*:`),
		},
		PrescreenRules: []PerfPrescreenRule{
			pr("perf_web_render_blocking", "CSS @import url(...) creates serial render-blocking stylesheet waterfalls", "@import", `@import\s+url\s*\(`),
			pr("perf_web_layout_thrash", "CSS 'transition: all' animates layout-triggering properties; animate explicit transform/opacity instead", "transition", `\btransition\s*:\s*all\b`),
		},
	},
	{
		Name:         "GDScript",
		Extensions:   []string{".gd"},
		SkillsDomain: "game-dev",
		PerfDomains:  []string{"game_engine_realtime"},
		HunkRules: []PerfHunkRule{
			hr("game_frame_loop_gc", "added line matches Godot _process/_physics_process frame loop", "_process", `\bfunc\s+(?:_physics)?_process\s*\(`),
			hr("game_frame_loop_gc", "added line matches synchronous Godot ResourceLoader.load()", "ResourceLoader.load", `\bResourceLoader\.load\s*\(`),
			hr("game_frame_loop_gc", "added line matches Godot get_tree() scene traversal", "get_tree", `\bget_tree\s*\(\s*\)`),
		},
		PrescreenRules: []PerfPrescreenRule{
			pr("perf_game_frame_hotspot", "Synchronous Godot ResourceLoader.load() stalls frame pacing; prefer load_threaded_request()", "ResourceLoader.load", `\bResourceLoader\.load\s*\(`),
		},
	},
	{
		Name: "Game Engine & Shaders",
		Extensions: []string{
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
		},
		PathGlobs:    []string{"project.godot"},
		SkillsDomain: "game-dev",
		PerfDomains:  []string{"game_engine_realtime"},
		PathCategory: "game_engine_render",
		HunkRules: []PerfHunkRule{
			hr("game_frame_loop_gc", "added line matches shader discard (breaks early-Z rejection)", "discard", `\bdiscard\s*;`),
			hr("game_frame_loop_gc", "added line matches shader tex2D() texture sample", "tex2D", `\btex2D\s*\(`),
		},
	},
	{
		Name:       "Mobile Layout & Apple UI",
		Extensions: []string{".m", ".mm", ".storyboard", ".xib"},
		PathGlobs: []string{
			"res/layout/**/*.xml",
			"**/res/layout/**/*.xml",
			"res/layout-*/*.xml",
			"**/res/layout-*/*.xml",
		},
		SkillsDomain: "mobile",
		PerfDomains:  []string{"mobile_ui_runtime"},
		PathCategory: "mobile_ui_render",
		HunkRules: []PerfHunkRule{
			hr("mobile_ui_lifecycle", "added line matches Objective-C dispatch_sync(dispatch_get_main_queue)", "dispatch_sync", `\bdispatch_sync\s*\(\s*dispatch_get_main_queue`),
			hr("mobile_ui_lifecycle", "added line matches synchronous Objective-C dataWithContentsOfURL:", "dataWithContentsOfURL:", `\bdataWithContentsOfURL:`),
			hr("mobile_ui_render", "added line matches Android LinearLayout XML hierarchy", "LinearLayout", `<LinearLayout\b`),
			hr("mobile_ui_render", "added line matches Android layout_weight double-measure pass", "layout_weight", `\blayout_weight\s*=`),
		},
		PrescreenRules: []PerfPrescreenRule{
			pr("perf_mobile_main_thread_block", "Objective-C dispatch_sync(dispatch_get_main_queue(), ...) risks main-thread deadlock and UI jank", "dispatch_sync", `\bdispatch_sync\s*\(\s*dispatch_get_main_queue`),
		},
	},
	{
		Name:         "Desktop UI",
		Extensions:   []string{".qml", ".xaml", ".ui"},
		PathGlobs:    []string{"tauri.conf.json"},
		SkillsDomain: "frontend",
		PerfDomains:  []string{"desktop_ipc_runtime"},
		PathCategory: "desktop_ipc_runtime",
		HunkRules: []PerfHunkRule{
			hr("desktop_ipc_runtime", "added line matches Desktop UI ListView", "ListView", `\bListView\b`),
			hr("desktop_ipc_runtime", "added line matches QML Repeater unvirtualized instantiation", "Repeater", `\bRepeater\b`),
			hr("desktop_ipc_runtime", "added line matches XAML DataGrid control", "DataGrid", `\bDataGrid\b`),
		},
	},
	{
		Name:         "Notebooks",
		Extensions:   []string{".ipynb"},
		SkillsDomain: "backend",
		PerfDomains:  []string{"ai_ml_data_pipeline"},
		PathCategory: "ai_ml_data_pipeline",
		HunkRules: []PerfHunkRule{
			hr("ai_ml_data_pipeline", "added line matches notebook Pandas iterrows()", ".iterrows", `\.iterrows\s*\(`),
			hr("ai_ml_data_pipeline", "added line matches notebook pd.concat()", "pd.concat", `\bpd\.concat\s*\(`),
		},
		PrescreenRules: []PerfPrescreenRule{
			pr("perf_data_antipattern", "Pandas iterrows() iterates row-by-row in Python; prefer vectorized ops or itertuples()", ".iterrows", `\.iterrows\s*\(`),
		},
	},
	{
		Name: "Web & App Bundlers",
		PathGlobs: []string{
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
		},
		GlobExtensions: []string{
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
		},
		SkillsDomain: "frontend",
		PerfDomains:  []string{"web_core_web_vitals"},
		PathCategory: "build_bundle_config",
	},
	{
		Name: "Containers & Serverless",
		PathGlobs: []string{
			"Dockerfile*",
			"wrangler.toml",
			"serverless.yml",
			"serverless.yaml",
		},
		SkillsDomain: "devops",
		PerfDomains:  []string{"systems_memory_build", "api_network_realtime"},
		PathCategory: "iac_policy_cloud",
		HunkRules: []PerfHunkRule{
			hr("iac_policy_cloud", "added line matches Dockerfile COPY . . layer-cache bust", "COPY", `^\s*COPY\s+\.\s+\.`),
			hr("iac_policy_cloud", "added line matches Dockerfile ADD instruction", "ADD", `^\s*ADD\s+`),
		},
		PrescreenRules: []PerfPrescreenRule{
			pr("perf_lang_antipattern", "Dockerfile 'COPY . .' busts build layer caching if placed before dependency installation; verify dependency manifests and install layers precede it", "COPY", `^\s*COPY\s+\.\s+\.`),
		},
	},
}

// CompanionFormatSpecs aliases ExtraSurfacePerfSpecs for callers referencing companion specs directly.
var CompanionFormatSpecs = ExtraSurfacePerfSpecs

// CompanionFormatNames lists all 9 canonical companion format names in display order.
var CompanionFormatNames = func() []string {
	names := make([]string, len(ExtraSurfacePerfSpecs))
	for i, spec := range ExtraSurfacePerfSpecs {
		names[i] = spec.Name
	}
	return names
}()

// AllPerfSpecs lists all 36 performance specifications (27 languages + 9 companion formats)
// in exact canonical order.
var AllPerfSpecs = func() []LanguagePerfSpec {
	all := make([]LanguagePerfSpec, 0, len(LanguagePerfSpecList)+len(ExtraSurfacePerfSpecs))
	all = append(all, LanguagePerfSpecList...)
	all = append(all, ExtraSurfacePerfSpecs...)
	return all
}()
