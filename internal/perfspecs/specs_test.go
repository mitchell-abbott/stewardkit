package perfspecs

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/detect"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

func TestPerfSpecsRegistryContractCoversAllSupportedLanguages(t *testing.T) {
	adapterNames := testparsers.SupportedLanguageNames()
	detectNames := detect.SupportedLanguageNames()

	gotLangNames := make([]string, len(LanguagePerfSpecList))
	for i, spec := range LanguagePerfSpecList {
		gotLangNames[i] = spec.Name
	}

	if !reflect.DeepEqual(gotLangNames, adapterNames) {
		t.Fatalf("LanguagePerfSpecList order mismatch vs testparsers:\ngot:  %v\nwant: %v", gotLangNames, adapterNames)
	}
	if !reflect.DeepEqual(gotLangNames, detectNames) {
		t.Fatalf("LanguagePerfSpecList order mismatch vs detect:\ngot:  %v\nwant: %v", gotLangNames, detectNames)
	}
	if len(LanguagePerfSpecs) != len(adapterNames) || len(LanguagePerfSpecs) != 27 {
		t.Fatalf("expected 27 language specs, got map=%d adapters=%d", len(LanguagePerfSpecs), len(adapterNames))
	}

	if !reflect.DeepEqual(CompanionFormatNames, detect.CompanionFormatNames) {
		t.Fatalf("CompanionFormatNames mismatch vs detect:\ngot:  %v\nwant: %v", CompanionFormatNames, detect.CompanionFormatNames)
	}
	if len(ExtraSurfacePerfSpecs) != 9 || len(CompanionFormatNames) != 9 {
		t.Fatalf("expected 9 companion formats, got specs=%d names=%d", len(ExtraSurfacePerfSpecs), len(CompanionFormatNames))
	}
	if len(AllPerfSpecs) != 36 {
		t.Fatalf("expected 36 total perf specs (27 + 9), got %d", len(AllPerfSpecs))
	}

	expectedDomains := []string{
		"web_core_web_vitals",
		"mobile_ui_runtime",
		"game_engine_realtime",
		"desktop_ipc_runtime",
		"ai_ml_data_pipeline",
		"database_cache_search",
		"api_network_realtime",
		"systems_memory_build",
	}
	gotDomainKeys := make([]string, len(PerfFocusDomains))
	for i, d := range PerfFocusDomains {
		gotDomainKeys[i] = d.Key
		if strings.TrimSpace(d.Label) == "" {
			t.Errorf("empty display label for domain %q", d.Key)
		}
		if strings.TrimSpace(d.Guidance) == "" {
			t.Errorf("empty guidance for domain %q", d.Key)
		}
	}
	if !reflect.DeepEqual(gotDomainKeys, expectedDomains) {
		t.Fatalf("PerfFocusDomains keys mismatch:\ngot:  %v\nwant: %v", gotDomainKeys, expectedDomains)
	}
	if len(PerformanceDomainGuidance) != len(expectedDomains) {
		t.Fatalf("PerformanceDomainGuidance length = %d, want %d", len(PerformanceDomainGuidance), len(expectedDomains))
	}

	for cat, domKey := range PerfCategoryToDomain {
		if _, ok := PerformanceDomainGuidance[domKey]; !ok {
			t.Errorf("unknown domain %q for category %q", domKey, cat)
		}
	}

	totalHunk := 0
	totalPre := 0
	for _, spec := range AllPerfSpecs {
		if strings.TrimSpace(spec.Name) == "" {
			t.Errorf("spec has empty name")
		}
		if len(spec.Extensions) == 0 && len(spec.PathGlobs) == 0 {
			t.Errorf("spec %q has neither extensions nor path globs", spec.Name)
		}
		if len(spec.PerfDomains) == 0 {
			t.Errorf("spec %q has no perf domains", spec.Name)
		}
		for _, domKey := range spec.PerfDomains {
			if _, ok := PerformanceDomainGuidance[domKey]; !ok {
				t.Errorf("spec %q references unknown domain %q", spec.Name, domKey)
			}
		}
		if spec.PathCategory != "" {
			if _, ok := PerfCategoryToDomain[spec.PathCategory]; !ok {
				t.Errorf("spec %q references unknown path category %q", spec.Name, spec.PathCategory)
			}
		}
		for _, hr := range spec.HunkRules {
			totalHunk++
			if _, ok := PerfCategoryToDomain[hr.Category]; !ok {
				t.Errorf("hunk rule %s:%q has unknown category %q", spec.Name, hr.Reason, hr.Category)
			}
			if hr.Needle == "" {
				t.Errorf("hunk rule %s:%q has empty needle", spec.Name, hr.Reason)
			}
			if hr.Pattern == nil && hr.Match == nil {
				t.Errorf("hunk rule %s:%q has nil Pattern and nil Match", spec.Name, hr.Reason)
			}
		}
		for _, pr := range spec.PrescreenRules {
			totalPre++
			if !strings.HasPrefix(pr.RuleID, "perf_") {
				t.Errorf("prescreen rule %s:%q does not start with perf_", spec.Name, pr.RuleID)
			}
			if strings.TrimSpace(pr.Summary) == "" {
				t.Errorf("prescreen rule %s:%q has empty summary", spec.Name, pr.RuleID)
			}
			if pr.Needle == "" {
				t.Errorf("prescreen rule %s:%q has empty needle", spec.Name, pr.RuleID)
			}
			if pr.Pattern == nil && pr.Match == nil {
				t.Errorf("prescreen rule %s:%q has nil Pattern and nil Match", spec.Name, pr.RuleID)
			}
		}
	}
	if totalHunk != 175 {
		t.Errorf("total hunk rules = %d, want 175 (1:1 parity with Python _perf_specs.py)", totalHunk)
	}
	if totalPre != 55 {
		t.Errorf("total prescreen rules = %d, want 55 (1:1 parity with Python _perf_specs.py)", totalPre)
	}

	t.Run("bats_zsh_and_terraform_hcl_extensions", func(t *testing.T) {
		if rules := PrescreenRulesForPath("lib/setup.zsh"); len(rules) == 0 {
			t.Errorf("expected Bats prescreen rules for .zsh, got none")
		} else if !rules[0].Matches("x=$(cat /etc/hosts)") {
			t.Errorf("expected Bats $(cat ...) rule to match .zsh line")
		}
		if rules := HunkRulesForPath("lib/setup.zsh"); len(rules) == 0 {
			t.Errorf("expected Bats hunk rules for .zsh, got none")
		}

		if rules := HunkRulesForPath("infra/terragrunt.hcl"); len(rules) == 0 {
			t.Errorf("expected Terraform/OpenTofu hunk rules for .hcl, got none")
		}
		if cats := PathCategoriesForPath("infra/terragrunt.hcl"); len(cats) == 0 || cats[0][0] != "iac_policy_cloud" {
			t.Errorf("PathCategoriesForPath(infra/terragrunt.hcl) = %v, want iac_policy_cloud", cats)
		}
		if pre := PrescreenRulesForPath("infra/terragrunt.hcl"); len(pre) == 0 || !pre[0].Matches(`provisioner "local-exec" {`) {
			t.Errorf("expected Terraform/OpenTofu local-exec prescreen rule to match .hcl")
		}
	})
}

func TestSkillsDomainsAndCompanionFormatLookupParity(t *testing.T) {
	expectedLangDomains := map[string]string{
		"Python":             "backend",
		"JS/TS/TSX":          "backend",
		"Go":                 "backend",
		"Rust":               "backend",
		"Java":               "backend",
		"Kotlin":             "mobile",
		"C#":                 "backend",
		"Swift":              "mobile",
		"PHP":                "backend",
		"Zig":                "backend",
		"C/C++":              "backend",
		"Dart":               "mobile",
		"Gleam":              "backend",
		"Elixir":             "backend",
		"Scala":              "backend",
		"Ruby":               "backend",
		"Lua":                "backend",
		"Perl":               "backend",
		"Bats":               "backend",
		"PowerShell":         "backend",
		"R":                  "backend",
		"VB.NET":             "backend",
		"SQL":                "database",
		"COBOL":              "backend",
		"Terraform/OpenTofu": "devops",
		"OPA/Rego":           "devops",
		"Helm":               "devops",
	}
	if len(expectedLangDomains) != len(LanguagePerfSpecs) {
		t.Fatalf("sample count %d != LanguagePerfSpecs count %d", len(expectedLangDomains), len(LanguagePerfSpecs))
	}
	for lang, wantDom := range expectedLangDomains {
		spec, ok := LanguagePerfSpecs[lang]
		if !ok {
			t.Fatalf("missing LanguagePerfSpecs[%q]", lang)
		}
		if spec.SkillsDomain != wantDom {
			t.Errorf("LanguagePerfSpecs[%q].SkillsDomain = %q, want %q", lang, spec.SkillsDomain, wantDom)
		}
	}

	companionCases := []struct {
		path string
		want []string
	}{
		{"", nil},
		{".", nil},
		{"./", nil},
		{"src/service.py", nil},
		{"index.html", []string{"Web Markup & Components"}},
		{"web/index.htm", []string{"Web Markup & Components"}},
		{"styles/app.CSS", []string{"Web Stylesheets"}},
		{"styles/theme.less", []string{"Web Stylesheets"}},
		{`src\player.gd`, []string{"GDScript"}},
		{"project.godot", []string{"Game Engine & Shaders"}},
		{"game/project.godot", []string{"Game Engine & Shaders"}},
		{"android/app/src/main/res/layout/main.xml", []string{"Mobile Layout & Apple UI"}},
		{"res/layout-land/detail.xml", []string{"Mobile Layout & Apple UI"}},
		{"src-tauri/tauri.conf.json", []string{"Desktop UI"}},
		{"notebooks/eval.ipynb", []string{"Notebooks"}},
		{"vite.config.ts", []string{"Web & App Bundlers"}},
		{"Dockerfile", []string{"Containers & Serverless"}},
		{"Dockerfile.prod", []string{"Containers & Serverless"}},
		{"wrangler.toml", []string{"Containers & Serverless"}},
		{"serverless.yml", []string{"Containers & Serverless"}},
	}
	for _, tc := range companionCases {
		got := CompanionFormatNamesForPath(tc.path)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("CompanionFormatNamesForPath(%q) = %v, want %v", tc.path, got, tc.want)
		}
		detectGot := detect.CompanionFormatNamesForPath(tc.path)
		if !reflect.DeepEqual(got, detectGot) {
			t.Errorf("parity mismatch with detect for %q: perfspecs=%v detect=%v", tc.path, got, detectGot)
		}
	}

	bundlerPaths := []string{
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
	}
	for _, bp := range bundlerPaths {
		got := CompanionFormatNamesForPath(bp)
		want := []string{"Web & App Bundlers"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("CompanionFormatNamesForPath(%q) = %v, want %v", bp, got, want)
		}
		cats := PathCategoriesForPath(bp)
		found := false
		for _, c := range cats {
			if c[0] == "build_bundle_config" {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("PathCategoriesForPath(%q) = %v, expected build_bundle_config", bp, cats)
		}
	}

	nonBundlerPaths := []string{
		"docs/webpack-guide.md",
		"docs/esbuild.md",
		"docs/vite.config.md",
		"docs/webpack.config.md",
		"src/webpack_loader.py",
		"cmd/esbuild_runner.go",
		"crates/rspack_core.rs",
		"src/webpack.config.py",
		"src/vite.config_helper.py",
		"src/vite.config_helper.js",
	}
	for _, nbp := range nonBundlerPaths {
		if got := CompanionFormatNamesForPath(nbp); len(got) != 0 {
			t.Errorf("CompanionFormatNamesForPath(%q) = %v, want empty", nbp, got)
		}
		if cats := PathCategoriesForPath(nbp); len(cats) != 0 {
			t.Errorf("PathCategoriesForPath(%q) = %v, want empty", nbp, cats)
		}
	}

	t.Run("issue96_mts_cts_extensions", func(t *testing.T) {
		wantHunk := len(HunkRulesForPath("src/app.ts"))
		wantPre := len(PrescreenRulesForPath("src/app.ts"))
		if wantHunk == 0 || wantPre == 0 {
			t.Fatalf("expected non-empty JS/TS rules for src/app.ts, got hunk=%d pre=%d", wantHunk, wantPre)
		}
		for _, p := range []string{"src/app.mts", "src/app.cts"} {
			if got := len(HunkRulesForPath(p)); got != wantHunk {
				t.Errorf("HunkRulesForPath(%q) len = %d, want %d", p, got, wantHunk)
			}
			if got := len(PrescreenRulesForPath(p)); got != wantPre {
				t.Errorf("PrescreenRulesForPath(%q) len = %d, want %d", p, got, wantPre)
			}
		}
	})
}

func TestAllHunkRulesPositiveAndNegativeFixtures(t *testing.T) {
	type fixture struct {
		path string
		pos  string
		neg  string
	}

	// Keyed by "SpecName|Reason" so every single one of the 175 hunk rules MUST be covered.
	fixtures := map[string]fixture{
		// Python (11)
		"Python|added line matches Pandas iterrows()":                  {"ml/a.py", "for i, r in df.iterrows():", "val = iterrows_count"},
		"Python|added line matches pd.concat()":                        {"ml/a.py", "out = pd.concat(frames)", "out = concat_frames(frames)"},
		"Python|added line matches LLM chat.completions.create()":      {"ml/a.py", "client.chat.completions.create(model='x')", "chat.completions.list()"},
		"Python|added line matches LLM embeddings.create()":            {"ml/a.py", "client.embeddings.create(input=x)", "embeddings.model"},
		"Python|added line matches LLM messages.create()":              {"ml/a.py", "client.messages.create(max_tokens=10)", "messages.count"},
		"Python|added line matches model.generate()":                   {"ml/a.py", "out = model.generate(ids)", "model.generate_config = {}"},
		"Python|added line matches PyTorch DataLoader()":               {"ml/a.py", "dl = DataLoader(ds, batch_size=32)", "cls = MyDataLoader"},
		"Python|added line matches Redis KEYS * wildcard scan":         {"ml/a.py", "r.keys('*')", "d.keys()"},
		"Python|added line matches aiohttp.ClientSession()":            {"ml/a.py", "async with aiohttp.ClientSession() as s:", "import aiohttp"},
		"Python|added line matches httpx.AsyncClient()":                {"ml/a.py", "async with httpx.AsyncClient() as c:", "import httpx"},
		"Python|added line matches websockets usage":                   {"ml/a.py", "async with websockets.connect(uri):", "my_websockets = []"},

		// JS/TS/TSX (17)
		"JS/TS/TSX|added line matches getBoundingClientRect() layout read":      {"web/a.ts", "const r = el.getBoundingClientRect();", "const getBoundingClientRect = 1;"},
		"JS/TS/TSX|added line matches DOM offset layout geometry read":          {"web/a.ts", "const h = el.offsetHeight;", "const o = el.offsetParent;"},
		"JS/TS/TSX|added line matches DOM scroll layout geometry read":          {"web/a.ts", "const t = el.scrollTop;", "const s = el.scrollBehavior;"},
		"JS/TS/TSX|added line matches getComputedStyle() style recalculation":   {"web/a.ts", "const s = getComputedStyle(el);", "const s = getComputedStyleName;"},
		"JS/TS/TSX|added line matches synchronous localStorage access":          {"web/a.ts", "localStorage.getItem('k')", "const localStorageKey = 'k';"},
		"JS/TS/TSX|added line matches React useEffect() lifecycle hook":         {"web/a.tsx", "useEffect(() => {}, []);", "const useEffectRef = null;"},
		"JS/TS/TSX|added line matches Electron synchronous ipcRenderer.sendSync()": {"web/a.ts", "const x = ipcRenderer.sendSync('ping');", "ipcRenderer.invoke('ping');"},
		"JS/TS/TSX|added line matches Electron ipcMain handler":                 {"web/a.ts", "ipcMain.handle('ping', fn);", "ipcMain.removeHandler('ping');"},
		"JS/TS/TSX|added line matches Electron BrowserWindow creation":          {"web/a.ts", "const w = new BrowserWindow({});", "type W = BrowserWindow;"},
		"JS/TS/TSX|added line matches synchronous child_process execSync()":     {"web/a.ts", "execSync('ls');", "execFile('ls', cb);"},
		"JS/TS/TSX|added line matches axios HTTP client call":                   {"web/a.ts", "axios.get('/api');", "const myaxios = 1;"},
		"JS/TS/TSX|added line matches WebSocket client":                         {"web/a.ts", "const ws = new WebSocket(url);", "type WS = WebSocket;"},
		"JS/TS/TSX|added line matches LLM chat.completions.create()":            {"web/a.ts", "await client.chat.completions.create({});", "chat.completions.get()"},
		"JS/TS/TSX|added line matches LLM embeddings.create()":                  {"web/a.ts", "await client.embeddings.create({});", "embeddings.size"},
		"JS/TS/TSX|added line matches Prisma ORM query":                         {"web/a.ts", "await prisma.user.findMany({});", "await prisma.$disconnect();"},
		"JS/TS/TSX|added line matches ORM .findMany() query":                    {"web/a.ts", "await repo.findMany();", "const findMany = true;"},
		"JS/TS/TSX|added line matches new RegExp()":                             {"web/a.ts", "const re = new RegExp(pat);", "type R = RegExp;"},

		// Go (7)
		"Go|added line matches Go fmt.Sprintf() allocation":        {"srv/a.go", `s := fmt.Sprintf("%d", n)`, `fmt.Println(n)`},
		"Go|added line matches Go sync.Mutex/RWMutex lock":         {"srv/a.go", "var mu sync.RWMutex", "var wg sync.WaitGroup"},
		"Go|added line matches Go io.ReadAll() unbounded stream read": {"srv/a.go", "b, err := io.ReadAll(r)", "io.Copy(dst, src)"},
		"Go|added line matches Go http.Client creation":            {"srv/a.go", "c := &http.Client{}", "var c *http.Client"},
		"Go|added line matches Go http.Get/Post/Do call":           {"srv/a.go", "resp, err := http.Get(u)", "http.StatusOK"},
		"Go|added line matches Go exec.Command()":                  {"srv/a.go", "cmd := exec.CommandContext(ctx, bin)", "exec.LookPath(bin)"},
		"Go|added line matches Go SQL .Query/.QueryRow()":          {"srv/a.go", "rows, err := db.QueryContext(ctx, q)", "db.Ping()"},

		// Rust (7)
		"Rust|added line matches Rust .clone() allocation":              {"src/a.rs", "let b = a.clone();", "fn clone_all() {}"},
		"Rust|added line matches Rust std::fs::read() whole-file read":  {"src/a.rs", "let s = std::fs::read_to_string(p)?;", "std::fs::metadata(p)?;"},
		"Rust|added line matches Rust Mutex/RwLock lock creation":       {"src/a.rs", "let m = Mutex::new(0);", "let v = Vec::new();"},
		"Rust|added line matches Rust tokio::spawn task creation":       {"src/a.rs", "tokio::spawn(async move {});", "tokio::select! {}"},
		"Rust|added line matches Tauri #[tauri::command] IPC handler":   {"src/a.rs", "#[tauri::command]", "// tauri::command"},
		"Rust|added line matches Rust reqwest::Client::new() creation":  {"src/a.rs", "let c = reqwest::Client::new();", "reqwest::Client::builder()"},
		"Rust|added line matches Bevy ECS Query<> system":               {"src/a.rs", "fn sys(q: Query<&Transform>) {}", "let query = 1;"},

		// Java (7)
		"Java|added line matches Java Pattern.compile()":               {"src/A.java", `Pattern p = Pattern.compile("a");`, `Pattern.quote("a");`},
		"Java|added line matches Java Files.read*() whole-file load":   {"src/A.java", "byte[] b = Files.readAllBytes(p);", "Files.exists(p);"},
		"Java|added line matches Java synchronized block":              {"src/A.java", "synchronized (lock) {}", "boolean isSynchronized = true;"},
		"Java|added line matches Java .parallelStream()":               {"src/A.java", "items.parallelStream().count();", "items.stream().count();"},
		"Java|added line matches JPA createQuery/createNativeQuery()":  {"src/A.java", "em.createNativeQuery(sql);", "Query q = null;"},
		"Java|added line matches JPA @OneToMany/@ManyToMany relation":  {"src/A.java", "@OneToMany(mappedBy = \"o\")", "// OneToMany"},
		"Java|added line matches Java HttpClient.newHttpClient()":      {"src/A.java", "HttpClient.newHttpClient();", "HttpClient.newBuilder();"},

		// Kotlin (6)
		"Kotlin|added line matches Kotlin runBlocking":               {"app/A.kt", "fun main() = runBlocking { }", "val runBlockingFlag = false"},
		"Kotlin|added line matches Jetpack Compose @Composable":      {"app/A.kt", "@Composable fun Card() {}", "// Composable"},
		"Kotlin|added line matches Compose Lazy list/grid":           {"app/A.kt", "LazyColumn(modifier = m) {}", "val LazyValue = 1"},
		"Kotlin|added line matches Dispatchers.Main dispatch":        {"app/A.kt", "withContext(Dispatchers.Main) {}", "withContext(Dispatchers.IO) {}"},
		"Kotlin|added line matches Android BitmapFactory.decode*":    {"app/A.kt", "BitmapFactory.decodeFile(p)", "BitmapFactory.Options()"},
		"Kotlin|added line matches Kotlin Regex()":                   {"app/A.kt", `val r = Regex("[a-z]+")`, "val RegexMode = 1"},

		// C# (12)
		"C#|added line matches Unity Update/FixedUpdate/LateUpdate frame loop": {"game/A.cs", "void FixedUpdate() {}", "void DoUpdate() {}"},
		"C#|added line matches Unity GameObject.Find*":                         {"game/A.cs", `GameObject.Find("Hero");`, `GameObject.Destroy(go);`},
		"C#|added line matches Unity FindObject*Type()":                        {"game/A.cs", "FindObjectsByType<Enemy>();", "FindObjectById(1);"},
		"C#|added line matches Unity Camera.main lookup":                       {"game/A.cs", "var c = Camera.main;", "var c = Camera.current;"},
		"C#|added line matches Unity Resources.Load* synchronous load":         {"game/A.cs", `Resources.Load<AudioClip>("hit");`, "Resources.UnloadUnusedAssets();"},
		"C#|added line matches Unity new WaitForSeconds() allocation":          {"game/A.cs", "yield return new WaitForSeconds(1f);", "WaitForSeconds cached;"},
		"C#|added line matches Unity Instantiate() runtime spawn":              {"game/A.cs", "Instantiate(prefab);", "bool canInstantiate = true;"},
		"C#|added line matches C# new HttpClient() socket creation":            {"game/A.cs", "var c = new HttpClient();", "HttpClient _client;"},
		"C#|added line matches C# blocking .Result access":                     {"game/A.cs", "var v = task.Result;", "var v = task.ResultCode;"},
		"C#|added line matches C# blocking .Wait() call":                       {"game/A.cs", "task.Wait();", "task.WaitAsync(ct);"},
		"C#|added line matches EF/LINQ .ToList/.ToListAsync() materialization": {"game/A.cs", "var xs = q.ToListAsync();", "var xs = q.AsQueryable();"},
		"C#|added line matches C# new Regex()":                                 {"game/A.cs", `var r = new Regex("abc");`, "Regex _re;"},

		// Swift (5)
		"Swift|added line matches Swift DispatchQueue.main.sync":          {"ios/A.swift", "DispatchQueue.main.sync { work() }", "DispatchQueue.main.async { work() }"},
		"Swift|added line matches synchronous Swift Data(contentsOf:)":    {"ios/A.swift", "let d = try Data(contentsOf: url)", "let d = Data()"},
		"Swift|added line matches SwiftUI body View hierarchy":            {"ios/A.swift", "var body: some  View { Text(\"hi\") }", "struct MyView: View {}"},
		"Swift|added line matches UIImage loading":                        {"ios/A.swift", `let img = UIImage(named: "a")`, "var img: UIImage?"},
		"Swift|added line matches SwiftUI ForEach list":                   {"ios/A.swift", "ForEach(items) { Text($0) }", "items.forEach { print($0) }"},

		// PHP (5)
		"PHP|added line matches PHP file_get_contents()":          {"src/a.php", "$x = file_get_contents($p);", "$x = fopen($p, 'r');"},
		"PHP|added line matches PHP preg_* regex call":            {"src/a.php", "preg_match('/a/', $s);", "preg_quote($s);"},
		"PHP|added line matches PHP curl_exec()":                  {"src/a.php", "$res = curl_exec($ch);", "curl_init($url);"},
		"PHP|added line matches PHP ORM ::all() unbounded fetch":  {"src/a.php", "$rows = Order::all();", "$rows = Order::query();"},
		"PHP|added line matches PHP ->query() database query":     {"src/a.php", "$pdo->query($sql);", "$pdo->prepare($sql);"},

		// Zig (4)
		"Zig|added line matches Zig .readToEndAlloc()":     {"src/a.zig", "const b = try r.readToEndAlloc(a, 1024);", "const b = try r.readByte();"},
		"Zig|added line matches Zig ArrayList container":   {"src/a.zig", "var list = std.ArrayList(u8).init(a);", "const ArrayListType = 1;"},
		"Zig|added line matches Zig std.Thread.Mutex":      {"src/a.zig", "var mu: std.Thread.Mutex = .{};", "var mu: CustomMutex = .{};"},
		"Zig|added line matches Zig page_allocator usage":  {"src/a.zig", "const a = std.heap.page_allocator;", "const a = gpa.allocator();"},

		// C/C++ (8)
		"C/C++|added line matches Unreal Tick(float) per-frame hook":              {"src/a.cpp", "void AEnemy::Tick(float dt) {}", "void Tick() {}"},
		"C/C++|added line matches Unreal GetAllActorsOfClass()":                   {"src/a.cpp", "UGameplayStatics::GetAllActorsOfClass(w, cls, out);", "int GetAllActorsOfClassCount = 0;"},
		"C/C++|added line matches Unreal TActorIterator<> world scan":             {"src/a.cpp", "for (TActorIterator<AActor> It(w); It; ++It)", "// TActorIterator"},
		"C/C++|added line matches Unreal StaticLoadObject() sync asset load":      {"src/a.cpp", "StaticLoadObject(cls, outer, path);", "StaticFindObject(cls, outer, path);"},
		"C/C++|added line matches C++ std::endl flush":                            {"src/a.cpp", "std::cout << x << std::endl;", `std::cout << x << '\n';`},
		"C/C++|added line matches C++ std::regex":                                 {"src/a.cpp", `std::regex re("a+");`, "std::string s;"},
		"C/C++|added line matches C++ std::mutex/shared_mutex":                    {"src/a.cpp", "std::shared_mutex mu;", "std::atomic<int> x;"},
		"C/C++|added line matches C heap allocation (malloc/calloc/realloc)":      {"src/a.c", "void *p = malloc(64);", "free(p);"},

		// Dart (5)
		"Dart|added line matches synchronous Dart file readAs*Sync()":                               {"lib/a.dart", "final s = f.readAsStringSync();", "final s = await f.readAsString();"},
		"Dart|added line matches synchronous Dart file writeAs*Sync()":                              {"lib/a.dart", "f.writeAsBytesSync(data);", "await f.writeAsBytes(data);"},
		"Dart|added line matches Flutter setState() rebuild trigger":                                {"lib/a.dart", "setState(() { n++; });", "final setStateCount = 0;"},
		"Dart|added line matches Flutter ListView() (audit virtualization vs ListView.builder)":     {"lib/a.dart", "return ListView(children: xs);", "return ListView.builder(itemBuilder: fn);"},
		"Dart|added line matches Flutter SingleChildScrollView()":                                   {"lib/a.dart", "return SingleChildScrollView(child: c);", "const SingleChildScrollViewKey = 'k';"},

		// Gleam (3)
		"Gleam|added line matches Gleam list.append() O(N) list traversal": {"src/a.gleam", "list.append(xs, ys)", "list.reverse(xs)"},
		"Gleam|added line matches Gleam list.fold()":                       {"src/a.gleam", "list.fold(xs, 0, add)", "list.map(xs, inc)"},
		"Gleam|added line matches Gleam string.concat()":                   {"src/a.gleam", "string.concat(parts)", "string.length(s)"},

		// Elixir (3)
		"Elixir|added line matches Elixir :ets table scan":      {"lib/a.ex", ":ets.tab2list(:cache)", ":ets.lookup(:cache, k)"},
		"Elixir|added line matches Elixir Enum eager pipeline":  {"lib/a.ex", "Enum.map(xs, &(&1 + 1))", "Stream.map(xs, &(&1 + 1))"},
		"Elixir|added line matches Ecto Repo query":             {"lib/a.ex", "Repo.preload(users, :posts)", "Repo.insert(cs)"},

		// Scala (4)
		"Scala|added line matches Scala blocking Await.result/ready()":           {"src/A.scala", "Await.result(f, 5.seconds)", "f.map(identity)"},
		"Scala|added line matches Spark/Scala .collect() driver materialization": {"src/A.scala", "val rows = df.collect()", "val rows = df.take(10)"},
		"Scala|added line matches Spark .repartition() shuffle":                  {"src/A.scala", "df.repartition(16)", "df.coalesce(4)"},
		"Scala|added line matches Scala .par. parallel collection":               {"src/A.scala", "xs.par.map(f)", "xs.map(f)"},

		// Ruby (5)
		"Ruby|added line matches ActiveRecord .where() query":             {"app/a.rb", "User.where(active: true)", "where_clause = nil"},
		"Ruby|added line matches ActiveRecord .find_by() query":           {"app/a.rb", "User.find_by(id: id)", "find_by_key = id"},
		"Ruby|added line matches ActiveRecord .all.each unbounded load":   {"app/a.rb", "User.all.each { |u| run(u) }", "User.find_each { |u| run(u) }"},
		"Ruby|added line matches Ruby File.read/readlines()":              {"app/a.rb", "File.readlines(path)", "File.exist?(path)"},
		"Ruby|added line matches Ruby Net::HTTP call":                     {"app/a.rb", "Net::HTTP.get(uri)", "HTTPClient.new"},

		// Lua (4)
		"Lua|added line matches Lua table.insert()":                          {"src/a.lua", "table.insert(xs, v)", "table.remove(xs)"},
		"Lua|added line matches Lua string pattern scanning":                 {"src/a.lua", "string.gsub(s, 'a', 'b')", "string.len(s)"},
		"Lua|added line matches LOVE2D love.update() frame loop":             {"src/a.lua", "function love.update(dt)", "function love.load()"},
		"Lua|added line matches Roblox Heartbeat:Connect() per-frame loop":   {"src/a.lua", "RunService.Heartbeat:Connect(step)", "HeartbeatCount = 0"},

		// Perl (4)
		"Perl|added line matches Perl regex binding (=~)":              {"lib/A.pm", "if ($line =~ /foo/) {", "if ($line eq 'foo') {"},
		"Perl|added line matches Perl DBI->connect()":                  {"lib/A.pm", "my $dbh = DBI->connect($dsn);", "use DBI;"},
		"Perl|added line matches Perl DBI ->prepare()":                 {"lib/A.pm", "$dbh->prepare($sql);", "$dbh->disconnect();"},
		"Perl|added line matches Perl DBI ->selectall_arrayref":        {"lib/A.pm", "$dbh->selectall_arrayref($sql);", "$dbh->fetchrow_array();"},

		// Bats (3)
		"Bats|added line matches shell while read loop":                {"bin/a.sh", "while IFS= read -r line; do", "echo read"},
		"Bats|added line matches shell recursive find traversal":       {"bin/a.sh", "find . -name '*.log'", "echo find"},
		"Bats|added line matches shell xargs process batching":         {"bin/a.sh", "cat list | xargs rm", "echo myxargs"},

		// PowerShell (4)
		"PowerShell|added line matches PowerShell += array/string reallocation":       {"ops/a.ps1", "$items += $x", "$items.Add($x)"},
		"PowerShell|added line matches PowerShell Get-Content file read":              {"ops/a.ps1", "Get-Content $path", "Set-Content $path"},
		"PowerShell|added line matches PowerShell Where-Object pipeline filter":       {"ops/a.ps1", "$xs | Where-Object { $_ -gt 0 }", "$xs | Select-Object -First 1"},
		"PowerShell|added line matches PowerShell Invoke-RestMethod/Invoke-WebRequest": {"ops/a.ps1", "Invoke-RestMethod -Uri $u", "Invoke-Command -ScriptBlock {}"},

		// R (4)
		"R|added line matches R rbind() row-bind copy":                   {"analysis/a.R", "df <- rbind(df, row)", "df <- list(row)"},
		"R|added line matches R cbind() column-bind copy":                {"analysis/a.R", "m <- cbind(m, col)", "m <- matrix(0)"},
		"R|added line matches R read.csv/read.table() dataset load":      {"analysis/a.R", "d <- read.csv('a.csv')", "d <- fread('a.csv')"},
		"R|added line matches R apply/lapply/sapply()":                   {"analysis/a.R", "res <- lapply(xs, fn)", "res <- sum(xs)"},

		// VB.NET (5)
		"VB.NET|added line matches VB.NET New HttpClient() socket creation":          {"src/A.vb", "Dim c = New HttpClient()", "Dim c As HttpClient"},
		"VB.NET|added line matches VB.NET blocking .Result access":                   {"src/A.vb", "Dim v = t.Result", "Dim v = t.ResultValue"},
		"VB.NET|added line matches VB.NET blocking .Wait() call":                     {"src/A.vb", "t.Wait()", "Await t"},
		"VB.NET|added line matches VB.NET .ToList/.ToListAsync() materialization":    {"src/A.vb", "Dim xs = q.ToList()", "Dim xs = q.AsEnumerable()"},
		"VB.NET|added line matches VB.NET New Regex()":                               {"src/A.vb", `Dim r = New Regex("a")`, "Dim r As Regex"},

		// SQL (4)
		"SQL|added line matches SQL SELECT *":                        {"db/a.sql", "SELECT * FROM users;", "SELECT id FROM users;"},
		"SQL|added line matches SQL leading-wildcard LIKE '%'":       {"db/a.sql", "WHERE name LIKE '%bob'", "WHERE name LIKE 'bob%'"},
		"SQL|added line matches SQL ORDER BY RANDOM()/RAND()":        {"db/a.sql", "ORDER BY RANDOM()", "ORDER BY id DESC"},
		"SQL|added line matches SQL CROSS JOIN cartesian product":    {"db/a.sql", "FROM a CROSS JOIN b", "FROM a INNER JOIN b ON a.id = b.id"},

		// COBOL (4)
		"COBOL|added line matches COBOL PERFORM VARYING loop":        {"mainframe/A.cbl", "       PERFORM VARYING I FROM 1 BY 1 UNTIL I > 10", "       PERFORM INIT-PARA."},
		"COBOL|added line matches COBOL SEARCH table scan":           {"mainframe/A.cbl", "       SEARCH EMP-REC AT END STOP RUN.", "       DISPLAY 'SEARCH'."},
		"COBOL|added line matches COBOL SORT statement":              {"mainframe/A.cbl", "       SORT WORK-FILE ON ASCENDING KEY K.", "       DISPLAY 'SORT'."},
		"COBOL|added line matches COBOL embedded EXEC SQL":           {"mainframe/A.cbl", "       EXEC SQL SELECT 1 END-EXEC.", "       EXEC CICS RETURN END-EXEC."},

		// Terraform/OpenTofu (3)
		"Terraform/OpenTofu|added line matches Terraform/OpenTofu for_each resource expansion": {"infra/main.tf", "for_each = var.items", "count = 1"},
		"Terraform/OpenTofu|added line matches Terraform/OpenTofu remote data source lookup":   {"infra/main.tf", `data "aws_ami" "latest" {`, `resource "aws_s3_bucket" "b" {`},
		"Terraform/OpenTofu|added line matches Terraform/OpenTofu local-exec provisioner":      {"infra/main.tf", `provisioner "local-exec" {`, `provisioner "remote-exec" {`},

		// OPA/Rego (3)
		"OPA/Rego|added line matches OPA/Rego synchronous http.send()": {"policy/a.rego", `r := http.send({"url": u})`, "allow := true"},
		"OPA/Rego|added line matches OPA/Rego regex.* evaluation":      {"policy/a.rego", `regex.match("a+", s)`, `startswith(s, "a")`},
		"OPA/Rego|added line matches OPA/Rego recursive walk()":        {"policy/a.rego", "walk(input, [p, v])", "count(input)"},

		// Helm (3)
		"Helm|added line matches Helm lookup() cluster API query":      {"charts/app/templates/a.yaml", `x: {{ lookup "v1" "Secret" "ns" "n" }}`, "description: fast lookup service"},
		"Helm|added line matches Helm template range loop":             {"charts/app/templates/a.yaml", "{{- range .Values.items }}", "range: 10-20"},
		"Helm|added line matches Helm include template expansion":      {"charts/app/templates/a.yaml", `{{ include "app.labels" . }}`, "include: true"},

		// Web Markup & Components (5)
		"Web Markup & Components|added line matches <script> tag":       {"web/a.html", `<script src="/a.js"></script>`, `<!-- script -->`},
		"Web Markup & Components|added line matches <img> tag":          {"web/a.html", `<img src="/a.png">`, `<image href="/a.png">`},
		"Web Markup & Components|added line matches <video> tag":        {"web/a.html", `<video src="/a.mp4"></video>`, `<div>video</div>`},
		"Web Markup & Components|added line matches <iframe> embed":     {"web/a.html", `<iframe src="/a"></iframe>`, `<div>iframe</div>`},
		"Web Markup & Components|added line matches <link> resource tag": {"web/a.html", `<link rel="stylesheet" href="/a.css">`, `<a>link</a>`},

		// Web Stylesheets (4)
		"Web Stylesheets|added line matches CSS @import waterfall":              {"styles/a.css", `@import url("a.css");`, `/* @import */`},
		"Web Stylesheets|added line matches CSS transition: all":                {"styles/a.css", `.a { transition: all 0.2s; }`, `.a { transition: transform 0.2s; }`},
		"Web Stylesheets|added line matches CSS @font-face rule":                {"styles/a.css", `@font-face { font-family: X; }`, `.font-face {}`},
		"Web Stylesheets|added line matches CSS will-change layer promotion":    {"styles/a.css", `.a { will-change: transform; }`, `.will-change {}`},

		// GDScript (3)
		"GDScript|added line matches Godot _process/_physics_process frame loop":       {"scenes/a.gd", "func _physics_process(delta):", "func _ready():"},
		"GDScript|added line matches synchronous Godot ResourceLoader.load()":          {"scenes/a.gd", `ResourceLoader.load("res://a.tscn")`, `ResourceLoader.load_threaded_request("res://a.tscn")`},
		"GDScript|added line matches Godot get_tree() scene traversal":                 {"scenes/a.gd", "get_tree().get_nodes_in_group(\"a\")", "get_parent()"},

		// Game Engine & Shaders (2)
		"Game Engine & Shaders|added line matches shader discard (breaks early-Z rejection)": {"shaders/a.frag", "if (a < 0.1) discard;", "// discard"},
		"Game Engine & Shaders|added line matches shader tex2D() texture sample":             {"shaders/a.shader", "fixed4 c = tex2D(_MainTex, uv);", "float tex2DScale = 1.0;"},

		// Mobile Layout & Apple UI (4)
		"Mobile Layout & Apple UI|added line matches Objective-C dispatch_sync(dispatch_get_main_queue)": {"ios/A.m", "dispatch_sync(dispatch_get_main_queue(), ^{});", "dispatch_async(dispatch_get_main_queue(), ^{});"},
		"Mobile Layout & Apple UI|added line matches synchronous Objective-C dataWithContentsOfURL:":     {"ios/A.m", "[NSData dataWithContentsOfURL:url];", "[NSData data];"},
		"Mobile Layout & Apple UI|added line matches Android LinearLayout XML hierarchy":                 {"res/layout/main.xml", "<LinearLayout>", "<ConstraintLayout>"},
		"Mobile Layout & Apple UI|added line matches Android layout_weight double-measure pass":          {"res/layout/main.xml", `android:layout_weight="1"`, `android:layout_width="0dp"`},

		// Desktop UI (3)
		"Desktop UI|added line matches Desktop UI ListView":                          {"ui/A.qml", "ListView { model: 10 }", "ScrollView {}"},
		"Desktop UI|added line matches QML Repeater unvirtualized instantiation":     {"ui/A.qml", "Repeater { model: 100 }", "Column {}"},
		"Desktop UI|added line matches XAML DataGrid control":                        {"ui/A.xaml", "<DataGrid ItemsSource=\"{Binding}\" />", "<TextBlock />"},

		// Notebooks (2)
		"Notebooks|added line matches notebook Pandas iterrows()":  {"nb/a.ipynb", `{"source": ["df.iterrows()"]}`, `{"source": ["df.head()"]}`},
		"Notebooks|added line matches notebook pd.concat()":        {"nb/a.ipynb", `{"source": ["pd.concat(xs)"]}`, `{"source": ["pd.Series(xs)"]}`},

		// Containers & Serverless (2)
		"Containers & Serverless|added line matches Dockerfile COPY . . layer-cache bust": {"Dockerfile", "COPY . .", "COPY package.json ./"},
		"Containers & Serverless|added line matches Dockerfile ADD instruction":           {"Dockerfile", "ADD app.tar.gz /app/", "RUN echo ADD"},
	}

	covered := 0
	for _, spec := range AllPerfSpecs {
		for _, rule := range spec.HunkRules {
			key := spec.Name + "|" + rule.Reason
			fx, ok := fixtures[key]
			if !ok {
				t.Errorf("missing hunk-rule test fixture for %q", key)
				continue
			}
			covered++

			scoped := HunkRulesForPath(fx.path)
			foundRule := false
			for _, candidate := range scoped {
				if candidate.Category == rule.Category && candidate.Reason == rule.Reason {
					foundRule = true
					if !candidate.Matches(fx.pos) {
						t.Errorf("hunk rule %q failed to match positive fixture %q", key, fx.pos)
					}
					if candidate.Matches(fx.neg) {
						t.Errorf("hunk rule %q false-positived on negative fixture %q", key, fx.neg)
					}
					break
				}
			}
			if !foundRule {
				t.Errorf("HunkRulesForPath(%q) did not include rule %q", fx.path, key)
			}
		}
	}
	if covered != len(fixtures) {
		t.Errorf("covered %d hunk rules, but fixture map has %d entries (check for stale keys)", covered, len(fixtures))
	}
}

func TestAllPrescreenRulesPositiveAndNegativeFixtures(t *testing.T) {
	type fixture struct {
		path string
		pos  string
		neg  string
	}

	// Keyed by "SpecName|RuleID|Summary" so every single one of the 55 prescreen rules MUST be covered.
	fixtures := map[string]fixture{
		// Python (3)
		"Python|perf_data_antipattern|Pandas iterrows() iterates row-by-row in Python; prefer vectorized ops or itertuples()":                  {"ml/a.py", "for i, r in df.iterrows():", "df.itertuples()"},
		"Python|perf_data_antipattern|Redis KEYS * blocks the event loop across the entire keyspace; use SCAN instead":                         {"ml/a.py", "redis_client.keys('*')", "d.keys()"},
		"Python|perf_data_antipattern|Spark DataFrame/RDD .collect() pulls the full distributed dataset into driver memory":                    {"ml/a.py", "rows = df_orders.collect()", "rows = list_items.collect()"},

		// JS/TS/TSX (4)
		"JS/TS/TSX|perf_desktop_sync_ipc|Electron ipcRenderer.sendSync() blocks the renderer UI thread until the main process responds":        {"desktop/a.ts", "const cfg = ipcRenderer.sendSync('cfg');", "await ipcRenderer.invoke('cfg');"},
		"JS/TS/TSX|perf_async_blocking_io|Synchronous Node fs.readFileSync blocks the event loop; prefer async fs.promises":                    {"srv/a.js", "const s = fs.readFileSync(p, 'utf8');", "const s = await fs.promises.readFile(p, 'utf8');"},
		"JS/TS/TSX|perf_async_blocking_io|Synchronous execSync() blocks the Node.js event loop; prefer async execFile/spawn":                   {"srv/a.ts", "const out = execSync('ls');", "execFile('ls', cb);"},
		"JS/TS/TSX|perf_data_antipattern|Redis keys('*') blocks the server across the entire keyspace; use SCAN instead":                       {"srv/a.ts", "await redis.keys('*');", "Object.keys(obj);"},

		// Go (1)
		"Go|perf_lang_antipattern|Go io.ReadAll() buffers the entire stream in memory; wrap with io.LimitReader when input is untrusted/large": {"srv/a.go", "b, err := io.ReadAll(r)", "b, err := io.ReadAll(io.LimitReader(r, 1024))"},

		// Rust (1)
		"Rust|perf_lang_antipattern|Rust std::thread::sleep() blocks the OS/executor thread; prefer tokio::time::sleep() in async contexts":    {"src/a.rs", "std::thread::sleep(dur);", "tokio::time::sleep(dur).await;"},

		// Java (1)
		"Java|perf_data_antipattern|JPA FetchType.EAGER can trigger unbounded joins or cascading N+1 queries; prefer LAZY with explicit fetch graphs": {"src/A.java", "@OneToMany(fetch = FetchType.EAGER)", "@OneToMany(fetch = FetchType.LAZY)"},

		// Kotlin (1)
		"Kotlin|perf_mobile_main_thread_block|Kotlin runBlocking blocks the calling thread and risks UI frame drops or ANRs on main threads":   {"app/A.kt", "fun load() = runBlocking { sync() }", "suspend fun load() = coroutineScope { sync() }"},

		// C# (7)
		"C#|perf_game_frame_hotspot|Unity GameObject.Find*() performs full-scene traversal; cache references outside frame loops":              {"game/A.cs", `var g = GameObject.Find("Boss");`, "var g = _cachedBoss;"},
		"C#|perf_game_frame_hotspot|Unity FindObject*Type() performs full-scene scan; cache references outside frame loops":                    {"game/A.cs", "var e = FindObjectOfType<Enemy>();", "var e = _cachedEnemy;"},
		"C#|perf_game_frame_hotspot|Unity Camera.main performs tag lookup; cache the Camera reference outside Update()":                        {"game/A.cs", "var c = Camera.main;", "var c = _cachedCamera;"},
		"C#|perf_game_frame_hotspot|Synchronous Unity Resources.Load() can hitch frame pacing; prefer Addressables or async loading":           {"game/A.cs", `Resources.Load("prefab");`, "Addressables.LoadAssetAsync<GameObject>(key);"},
		"C#|perf_game_frame_hotspot|Allocating new WaitForSeconds() repeatedly adds per-frame GC pressure; cache the yield object":             {"game/A.cs", "yield return new WaitForSeconds(0.5f);", "yield return _cachedWait;"},
		"C#|perf_async_blocking_io|Blocking Task.Result access can cause thread-pool starvation or deadlocks; prefer await":                    {"game/A.cs", "var r = task.Result;", "var r = await task;"},
		"C#|perf_async_blocking_io|Blocking Task.Wait() call can cause thread-pool starvation or deadlocks; prefer await":                      {"game/A.cs", "task.Wait();", "await task;"},

		// Swift (2)
		"Swift|perf_mobile_main_thread_block|DispatchQueue.main.sync risks main-thread deadlock and UI frame drops; use async dispatch or @MainActor":             {"ios/A.swift", "DispatchQueue.main.sync { reload() }", "DispatchQueue.main.async { reload() }"},
		"Swift|perf_mobile_main_thread_block|Synchronous Data(contentsOf:) performs blocking disk/network I/O; use async URLSession or background I/O":            {"ios/A.swift", "let d = Data(contentsOf: url)", "let (d, _) = try await URLSession.shared.data(from: url)"},

		// PHP (1)
		"PHP|perf_lang_antipattern|PHP file_get_contents() buffers an entire file or remote URL in memory without streaming bounds":            {"src/a.php", "$raw = file_get_contents($url);", "$fh = fopen($path, 'r');"},

		// Zig (1)
		"Zig|perf_lang_antipattern|Direct std.heap.page_allocator allocates full OS pages per call; wrap in ArenaAllocator/GeneralPurposeAllocator": {"src/a.zig", "const a = std.heap.page_allocator;", "const a = gpa.allocator();"},

		// C/C++ (4)
		"C/C++|perf_game_frame_hotspot|Unreal GetAllActorsOfClass() scans all world actors; avoid calling inside Tick() or hot loops":          {"engine/A.cpp", "GetAllActorsOfClass(World, cls, out);", "CachedActors.Num();"},
		"C/C++|perf_game_frame_hotspot|Unreal TActorIterator<> scans all world actors; avoid per-frame iteration":                              {"engine/A.cpp", "for (TActorIterator<AActor> It(World); It; ++It)", "for (AActor* A : CachedActors)"},
		"C/C++|perf_game_frame_hotspot|Synchronous Unreal StaticLoadObject() causes frame hitches; prefer async asset streaming":               {"engine/A.cpp", "StaticLoadObject(cls, outer, path);", "StreamableManager.RequestAsyncLoad(path);"},
		`C/C++|perf_lang_antipattern|C++ std::endl flushes the output stream on every call; prefer '\n' in loops and logging`:                  {"engine/A.cpp", "std::cout << x << std::endl;", `std::cout << x << '\n';`},

		// Dart (1)
		"Dart|perf_mobile_main_thread_block|Synchronous Dart file I/O (readAs*Sync) blocks the UI isolate and causes frame jank":               {"lib/a.dart", "final txt = file.readAsStringSync();", "final txt = await file.readAsString();"},

		// Gleam (1)
		"Gleam|perf_lang_antipattern|Gleam list.append() traverses the full left list (O(N)); prefer prepending and list.reverse() in loops":   {"src/a.gleam", "list.append(xs, ys)", "list.reverse(xs)"},

		// Elixir (1)
		"Elixir|perf_lang_antipattern|Elixir :ets.match() performs a full ETS table scan; prefer indexed :ets.lookup() or select with match_limit": {"lib/a.ex", ":ets.match(:tbl, :_)", ":ets.lookup(:tbl, key)"},

		// Scala (2)
		"Scala|perf_async_blocking_io|Scala Await.result() blocks an execution-context thread; compose Futures asynchronously":                 {"src/A.scala", "val v = Await.result(f, d)", "f.flatMap(handle)"},
		"Scala|perf_data_antipattern|Spark .collect() pulls the full distributed dataset into driver memory (OOM risk)":                        {"src/A.scala", "val rows = df.collect()", "val rows = df.take(5)"},

		// Ruby (1)
		"Ruby|perf_data_antipattern|Ruby .all.each loads all ActiveRecord rows into memory at once; prefer .find_each() batching":              {"app/a.rb", "Order.all.each { |o| run(o) }", "Order.find_each { |o| run(o) }"},

		// Lua (1)
		"Lua|perf_lang_antipattern|Manual full Lua collectgarbage('collect') triggers a stop-the-world GC pause":                               {"src/a.lua", "collectgarbage('collect')", "collectgarbage('count')"},

		// Perl (1)
		"Perl|perf_lang_antipattern|Perl file slurp (local $/;) buffers the entire input into memory without size bounds":                      {"lib/A.pl", "local $/;", "while (my $line = <$fh>) {"},

		// Bats (1)
		"Bats|perf_lang_antipattern|Subshell $(cat ...) spawns an extra process and buffers full file contents in shell memory":                {"bin/a.sh", `x="$(cat file.txt)"`, `x="$(<file.txt)"`},

		// PowerShell (1)
		"PowerShell|perf_lang_antipattern|PowerShell += on arrays copies the full array each iteration (O(N^2)); prefer List[T] or pipeline output": {"ops/a.ps1", "$arr += $item", "$count += 1"},

		// R (2)
		"R|perf_lang_antipattern|R rbind() in loops copies the full data.frame/matrix every iteration (O(N^2)); collect into a list and bind once":  {"analysis/a.R", "mat <- rbind(mat, row)", "rows[[i]] <- row"},
		"R|perf_lang_antipattern|R cbind() in loops copies the full data.frame/matrix every iteration (O(N^2)); pre-allocate or bind once":          {"analysis/a.R", "mat <- cbind(mat, col)", "cols[[i]] <- col"},

		// VB.NET (2)
		"VB.NET|perf_async_blocking_io|Blocking Task.Result in VB.NET can cause thread-pool starvation or deadlocks; prefer Await":             {"src/A.vb", "Dim v = task.Result", "Dim v = Await task"},
		"VB.NET|perf_async_blocking_io|Blocking Task.Wait() in VB.NET can cause thread-pool starvation or deadlocks; prefer Await":             {"src/A.vb", "Dim x = t.Wait()", "Await t"},

		// SQL (3)
		"SQL|perf_data_antipattern|SQL SELECT * prevents covering-index optimization and over-fetches columns":                                 {"db/a.sql", "SELECT * FROM users;", "SELECT id, name FROM users;"},
		"SQL|perf_data_antipattern|SQL leading-wildcard LIKE '%...' prevents B-tree index usage and forces full scans":                         {"db/a.sql", "WHERE name LIKE '%bob'", "WHERE name LIKE 'bob%'"},
		"SQL|perf_data_antipattern|SQL ORDER BY RANDOM()/RAND() forces a full table sort across all rows":                                      {"db/a.sql", "ORDER BY RANDOM();", "ORDER BY created_at DESC;"},

		// COBOL (1)
		"COBOL|perf_lang_antipattern|COBOL linear SEARCH scans table sequentially (O(N)); consider SEARCH ALL binary search on sorted tables":  {"mainframe/A.cbl", "       SEARCH EMP-REC AT END STOP RUN.", "       SEARCH ALL SORTED-REC AT END STOP RUN."},

		// Terraform/OpenTofu (1)
		"Terraform/OpenTofu|perf_lang_antipattern|Terraform/OpenTofu local-exec provisioner serializes apply latency and breaks declarative convergence": {"infra/main.tf", `provisioner "local-exec" {`, `resource "aws_s3_bucket" "b" {`},

		// OPA/Rego (1)
		"OPA/Rego|perf_lang_antipattern|OPA/Rego http.send() performs synchronous network I/O during policy evaluation; enable response caching or push data": {"policy/a.rego", `r := http.send({"url": "https://x"})`, "allow := true"},

		// Helm (1)
		"Helm|perf_lang_antipattern|Helm lookup() queries the Kubernetes API server during template rendering; avoid inside range loops":        {"charts/api/templates/cm.yaml", `x: {{ lookup "v1" "ConfigMap" "ns" "n" }}`, "description: Fast DNS lookup service"},

		// Web Markup & Components (2)
		"Web Markup & Components|perf_web_render_blocking|Render-blocking <script src=...> without defer, async, or type='module' delays LCP":  {"web/page.html", `<script src="/blocking.js"></script>`, `<script src="/deferred.js" defer></script>`},
		"Web Markup & Components|perf_web_img_dimensions|<img> tag missing explicit width and height attributes risks Cumulative Layout Shift (CLS)": {"web/page.html", `<img src="/hero.png" alt="Hero">`, `<img src="/ok.png" width="640" height="360" alt="OK">`},

		// Web Stylesheets (2)
		"Web Stylesheets|perf_web_render_blocking|CSS @import url(...) creates serial render-blocking stylesheet waterfalls":                    {"styles/main.css", `@import url('extra.css');`, `/* @import */`},
		"Web Stylesheets|perf_web_layout_thrash|CSS 'transition: all' animates layout-triggering properties; animate explicit transform/opacity instead": {"styles/main.css", `.card { transition: all 0.3s ease; }`, `.good { transition: transform 0.2s ease; }`},

		// GDScript (1)
		"GDScript|perf_game_frame_hotspot|Synchronous Godot ResourceLoader.load() stalls frame pacing; prefer load_threaded_request()":         {"scenes/world.gd", `var r = ResourceLoader.load("res://map.tscn")`, `ResourceLoader.load_threaded_request("res://map.tscn")`},

		// Mobile Layout & Apple UI (1)
		"Mobile Layout & Apple UI|perf_mobile_main_thread_block|Objective-C dispatch_sync(dispatch_get_main_queue(), ...) risks main-thread deadlock and UI jank": {"ios/A.m", "dispatch_sync(dispatch_get_main_queue(), ^{});", "dispatch_async(dispatch_get_main_queue(), ^{});"},

		// Notebooks (1)
		"Notebooks|perf_data_antipattern|Pandas iterrows() iterates row-by-row in Python; prefer vectorized ops or itertuples()":               {"notebooks/eval.ipynb", `{"source": ["df.iterrows()"]}`, `{"source": ["df.itertuples()"]}`},

		// Containers & Serverless (1)
		"Containers & Serverless|perf_lang_antipattern|Dockerfile 'COPY . .' busts build layer caching if placed before dependency installation; verify dependency manifests and install layers precede it": {"Dockerfile", "COPY . .", "COPY package.json ./"},
	}

	covered := 0
	for _, spec := range AllPerfSpecs {
		for _, rule := range spec.PrescreenRules {
			key := fmt.Sprintf("%s|%s|%s", spec.Name, rule.RuleID, rule.Summary)
			fx, ok := fixtures[key]
			if !ok {
				t.Errorf("missing prescreen-rule test fixture for %q", key)
				continue
			}
			covered++

			scoped := PrescreenRulesForPath(fx.path)
			foundRule := false
			for _, candidate := range scoped {
				if candidate.RuleID == rule.RuleID && candidate.Summary == rule.Summary {
					foundRule = true
					if !candidate.Matches(fx.pos) {
						t.Errorf("prescreen rule %q failed to match positive fixture %q", key, fx.pos)
					}
					if candidate.Matches(fx.neg) {
						t.Errorf("prescreen rule %q false-positived on negative fixture %q", key, fx.neg)
					}
					break
				}
			}
			if !foundRule {
				t.Errorf("PrescreenRulesForPath(%q) did not include rule %q", fx.path, key)
			}
		}
	}
	if covered != len(fixtures) {
		t.Errorf("covered %d prescreen rules, but fixture map has %d entries (check for stale keys)", covered, len(fixtures))
	}
}

func TestLanguageIsolationAndLookaroundParityEdgeCases(t *testing.T) {
	// 1. Extension/path isolation: foreign syntax in Python/plain YAML/plain Go triggers 0 rules.
	isoLines := []string{
		"x = 1",
		"x += 2",
		"msg = 'rbind(a, b) SEARCH TABLE GameObject.Find GetAllActorsOfClass'",
		"css = 'transition: all; @import url(x)'",
		"rego = 'http.send(x) lookup v1 ResourceLoader.load'",
	}
	for _, rule := range HunkRulesForPath("src/neutral_math.py") {
		for _, ln := range isoLines {
			if rule.Matches(ln) {
				t.Errorf("Python hunk rule %q unexpectedly matched %q", rule.Reason, ln)
			}
		}
	}
	for _, rule := range PrescreenRulesForPath("src/neutral_math.py") {
		for _, ln := range isoLines {
			if rule.Matches(ln) {
				t.Errorf("Python prescreen rule %q unexpectedly matched %q", rule.RuleID, ln)
			}
		}
	}
	if rules := HunkRulesForPath("config/app.yaml"); len(rules) != 0 {
		t.Errorf("non-Helm YAML should have 0 hunk rules, got %d", len(rules))
	}

	// 2. Web render-blocking <script> lookahead/lookbehind parity.
	var scriptRule PerfPrescreenRule
	var imgRule PerfPrescreenRule
	for _, r := range PrescreenRulesForPath("web/page.html") {
		switch r.RuleID {
		case "perf_web_render_blocking":
			scriptRule = r
		case "perf_web_img_dimensions":
			imgRule = r
		}
	}

	scriptCases := []struct {
		line string
		want bool
	}{
		{`<script src="/blocking.js"></script>`, true},
		{`<script src="/deferred.js" defer></script>`, false},
		{`<script src="/async.js" async></script>`, false},
		{`<script async src="/async.js"></script>`, false},
		{`<script type="module" src="/esm.js"></script>`, false},
		{`<script src="/js/async-utils.js"></script>`, true},
		{`<script src="/js/defer-utils.js"></script>`, true},
		{`<script crossorigin="anonymous" src="/cdn.js"></script>`, true},
		{`<script src=unquoted src="quoted"></script>`, false}, // Exact Python (?!src\s*+=) parity
		{`<script>console.log("inline")</script><script src="/b.js"></script>`, true},
	}
	for _, tc := range scriptCases {
		if got := scriptRule.Matches(tc.line); got != tc.want {
			t.Errorf("perf_web_render_blocking(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}

	// 3. Web <img> dimensions lookahead parity.
	imgCases := []struct {
		line string
		want bool
	}{
		{`<img src="/hero.png" alt="Hero">`, true},
		{`<img src="/ok.png" width="640" height="360" alt="OK">`, false},
		{`<img src="/ok.png" height="360" width="640" alt="OK">`, false},
		{`<img src="/ok.png" class="aspect-video">`, false},
		{`<img src="/unsized.png"><svg width="10" height="10"></svg>`, true},
		{`<img src="/only-w.png" width="640">`, true},
		{`<img src="/only-h.png" height="360">`, true},
		{`<image src="/svg.png">`, false},
	}
	for _, tc := range imgCases {
		if got := imgRule.Matches(tc.line); got != tc.want {
			t.Errorf("perf_web_img_dimensions(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}

	// 4. COBOL SEARCH vs SEARCH ALL negative-lookahead parity.
	cobolRules := PrescreenRulesForPath("mainframe/PAYROLL.cbl")
	if len(cobolRules) != 1 {
		t.Fatalf("expected 1 COBOL prescreen rule, got %d", len(cobolRules))
	}
	cobolCases := []struct {
		line string
		want bool
	}{
		{"       SEARCH EMP-REC AT END STOP RUN.", true},
		{"       SEARCH ALL SORTED-REC AT END STOP RUN.", false},
		{"       SEARCH ALL", false},
		{"       SEARCH ALL-REC AT END STOP RUN.", false}, // `-` is \W, so ALL\b matches in Python
		{"       SEARCH ALLY AT END STOP RUN.", true},
		{"       SEARCH ALL_REC AT END STOP RUN.", true},
		{"       SEARCH ALL SORTED-REC SEARCH EMP-REC.", true},
		{"       RESEARCH EMP-REC.", false},
	}
	for _, tc := range cobolCases {
		if got := cobolRules[0].Matches(tc.line); got != tc.want {
			t.Errorf("COBOL SEARCH prescreen(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}

	// 5. PowerShell += excludes numeric increments with optional comments.
	psRules := PrescreenRulesForPath("ops/run.ps1")
	if len(psRules) != 1 {
		t.Fatalf("expected 1 PowerShell prescreen rule, got %d", len(psRules))
	}
	psCases := []struct {
		line string
		want bool
	}{
		{"$arr += $item", true},
		{"$count += 1", false},
		{"$total += 0.5 # comment", false},
		{"$delta += -2.5", false},
	}
	for _, tc := range psCases {
		if got := psRules[0].Matches(tc.line); got != tc.want {
			t.Errorf("PowerShell += prescreen(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}

	// 6. Helm lookup requires Go-template first-arg syntax.
	helmRules := HunkRulesForPath("charts/app/templates/secret.yaml")
	if len(helmRules) == 0 {
		t.Fatalf("expected Helm hunk rules for charts/app/templates/secret.yaml")
	}
	if !helmRules[0].Matches(`val: {{ lookup "v1" "Secret" "default" "cfg" }}`) {
		t.Errorf("Helm lookup rule should match Go-template lookup call")
	}
	if helmRules[0].Matches("description: Fast DNS lookup service") {
		t.Errorf("Helm lookup rule should not match plain YAML prose")
	}

	// 7. Swift multi-space `some  View` matches.
	swiftMatched := false
	for _, r := range HunkRulesForPath("ios/Card.swift") {
		if r.Category == "mobile_ui_render" && r.Matches(`var body: some  View { Text("hi") }`) {
			swiftMatched = true
			break
		}
	}
	if !swiftMatched {
		t.Errorf("Swift multi-space `some  View` did not match mobile_ui_render hunk rule")
	}
}

func TestResolvePerfFocusDomainsOrderingAndRouting(t *testing.T) {
	// Empty input -> nil/empty.
	if got := ResolvePerfFocusDomains(nil); len(got) != 0 {
		t.Fatalf("ResolvePerfFocusDomains(nil) = %v, want empty", got)
	}
	if got := ResolvePerfFocusDomainsForCategories(nil); len(got) != 0 {
		t.Fatalf("ResolvePerfFocusDomainsForCategories(nil) = %v, want empty", got)
	}

	// Provide triggers in reverse/shuffled order covering all 8 domains; output MUST be canonical order.
	triggers := []TriggerInput{
		{Category: "systems_memory_runtime", Path: "srv/a.go"},
		{Category: "network_subprocess", Path: "srv/a.go"},
		{Category: "database_query", Path: "db/a.sql"},
		{Category: "ai_ml_data_pipeline", Path: "ml/a.py"},
		{Category: "desktop_ipc_runtime", Path: "desktop/a.ts"},
		{Category: "game_frame_loop_gc", Path: "game/A.cs"},
		{Category: "mobile_ui_lifecycle", Path: "app/A.kt"},
		{Category: "web_core_web_vitals", Path: "web/index.html"},
	}
	resolved := ResolvePerfFocusDomains(triggers)
	if len(resolved) != len(PerfFocusDomains) {
		t.Fatalf("expected %d domains, got %d", len(PerfFocusDomains), len(resolved))
	}
	for i, dom := range PerfFocusDomains {
		if resolved[i][0] != dom.Key || resolved[i][1] != dom.Label || resolved[i][2] != dom.Guidance {
			t.Errorf("domain[%d] = %v, want {%q, %q, ...}", i, resolved[i], dom.Key, dom.Label)
		}
	}

	// ui_shader_render routes shader extensions to game_engine_realtime, web extensions to web_core_web_vitals.
	shaderFocus := ResolvePerfFocusDomains([]TriggerInput{{Category: "ui_shader_render", Path: "shaders/water.frag"}})
	if len(shaderFocus) != 1 || shaderFocus[0][0] != "game_engine_realtime" {
		t.Errorf("ui_shader_render(.frag) = %v, want game_engine_realtime", shaderFocus)
	}
	webFocus := ResolvePerfFocusDomains([]TriggerInput{{Category: "ui_shader_render", Path: "web/Card.tsx"}})
	if len(webFocus) != 1 || webFocus[0][0] != "web_core_web_vitals" {
		t.Errorf("ui_shader_render(.tsx) = %v, want web_core_web_vitals", webFocus)
	}

	// perf_prescreen sub-routing.
	prescreenCases := []struct {
		name    string
		reasons []string
		wantKey string
	}{
		{"pandas iterrows", []string{"perf_prescreen [perf_data_antipattern]: Pandas iterrows()"}, "ai_ml_data_pipeline"},
		{"spark collect", []string{"perf_prescreen [perf_data_antipattern]: Spark .collect()"}, "ai_ml_data_pipeline"},
		{"sql select star", []string{"perf_prescreen [perf_data_antipattern]: SQL SELECT *"}, "database_cache_search"},
		{"web render blocking", []string{"perf_prescreen [perf_web_render_blocking]: script"}, "web_core_web_vitals"},
		{"mobile block", []string{"perf_prescreen [perf_mobile_main_thread_block]: runBlocking"}, "mobile_ui_runtime"},
		{"game hotspot", []string{"perf_prescreen [perf_game_frame_hotspot]: GameObject.Find"}, "game_engine_realtime"},
		{"desktop ipc", []string{"perf_prescreen [perf_desktop_sync_ipc]: sendSync"}, "desktop_ipc_runtime"},
		{"async blocking", []string{"perf_prescreen [perf_async_blocking_io]: execSync"}, "api_network_realtime"},
		{"unknown rule fallback", []string{"perf_prescreen [perf_future_rule]: msg"}, "systems_memory_build"},
		{"unparsed fallback", []string{"raw reason without bracket"}, "systems_memory_build"},
	}
	for _, tc := range prescreenCases {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolvePerfFocusDomains([]TriggerInput{
				{Category: "perf_prescreen", Path: "x", Reasons: tc.reasons},
			})
			if len(got) != 1 || got[0][0] != tc.wantKey {
				t.Fatalf("got %v, want [%s]", got, tc.wantKey)
			}
		})
	}

	// Category-only convenience helper preserves canonical order and deduplicates.
	catFocus := ResolvePerfFocusDomainsForCategories([]string{"db_orm_query", "web_core_web_vitals", "database_query"})
	if len(catFocus) != 2 || catFocus[0][0] != "web_core_web_vitals" || catFocus[1][0] != "database_cache_search" {
		t.Fatalf("ResolvePerfFocusDomainsForCategories = %v, want [web_core_web_vitals, database_cache_search]", catFocus)
	}
}

func TestAdversarialWildcardsAndReDoSLinearTime(t *testing.T) {
	// 1. ReDoS regression guards for web <script> and <img> prescreen rules (ported from Python tests).
	var scriptRule PerfPrescreenRule
	var imgRule PerfPrescreenRule
	for _, r := range PrescreenRulesForPath("web/dos.html") {
		switch r.RuleID {
		case "perf_web_render_blocking":
			scriptRule = r
		case "perf_web_img_dimensions":
			imgRule = r
		}
	}

	dosScript := strings.Repeat("<script ", 20_000)
	t0 := time.Now()
	if scriptRule.Matches(dosScript) {
		t.Fatalf("expected 0 matches for repeated '<script '")
	}
	if elapsed := time.Since(t0); elapsed > 200*time.Millisecond {
		t.Fatalf("dosScript took %v, expected strictly linear <200ms", elapsed)
	}

	for _, tc := range []struct {
		name string
		line string
	}{
		{"width spam", `<img src="a.png">` + strings.Repeat(" width=1", 20_000)},
		{"height spam", `<img src="a.png">` + strings.Repeat(" height=1", 20_000)},
	} {
		t0 := time.Now()
		if !imgRule.Matches(tc.line) {
			t.Fatalf("%s: expected unsized <img> to match", tc.name)
		}
		if elapsed := time.Since(t0); elapsed > 200*time.Millisecond {
			t.Fatalf("%s took %v, expected strictly linear <200ms", tc.name, elapsed)
		}
	}

	// 2. Adversarial segment wildcard inputs: a*a*a*... against long non-matching & matching text.
	segTextNoMatch := strings.Repeat("a", 5000) + "b"
	segPatternNoMatch := strings.Repeat("a*", 200) + "c"
	t0 = time.Now()
	if matchSegmentWildcard(segTextNoMatch, segPatternNoMatch) {
		t.Fatalf("expected false for non-matching adversarial segment wildcard")
	}
	if elapsed := time.Since(t0); elapsed > 50*time.Millisecond {
		t.Fatalf("adversarial segment wildcard (no match) took %v, want <50ms", elapsed)
	}

	segTextMatch := strings.Repeat("a", 5000)
	segPatternMatch := strings.Repeat("a*", 200) + "a"
	t0 = time.Now()
	if !matchSegmentWildcard(segTextMatch, segPatternMatch) {
		t.Fatalf("expected true for matching adversarial segment wildcard")
	}
	if elapsed := time.Since(t0); elapsed > 50*time.Millisecond {
		t.Fatalf("adversarial segment wildcard (match) took %v, want <50ms", elapsed)
	}

	// 3. Adversarial multi-segment `/**/**/**/...` glob inputs.
	deepPath := make([]string, 300)
	for i := range deepPath {
		deepPath[i] = "a"
	}
	deepPath[len(deepPath)-1] = "b"

	manyStarsGlob := make([]string, 0, 301)
	for i := 0; i < 150; i++ {
		manyStarsGlob = append(manyStarsGlob, "**", "a")
	}
	manyStarsGlob = append(manyStarsGlob, "x")

	t0 = time.Now()
	if matchPathSegments(deepPath, manyStarsGlob) {
		t.Fatalf("expected false for adversarial /**/a/**/.../x mismatch")
	}
	if elapsed := time.Since(t0); elapsed > 50*time.Millisecond {
		t.Fatalf("adversarial matchPathSegments took %v, want <50ms", elapsed)
	}

	pureStarsGlob := make([]string, 301)
	for i := 0; i < 300; i++ {
		pureStarsGlob[i] = "**"
	}
	pureStarsGlob[300] = "x"
	t0 = time.Now()
	if matchPathSegments(deepPath, pureStarsGlob) {
		t.Fatalf("expected false for /**/**/.../x mismatch")
	}
	if elapsed := time.Since(t0); elapsed > 50*time.Millisecond {
		t.Fatalf("adversarial pure-star matchPathSegments took %v, want <50ms", elapsed)
	}

	// 4. Lookup helpers on deep adversarial path strings complete quickly.
	deepRel := strings.Repeat("a/", 300) + "res/layout/main.xml"
	t0 = time.Now()
	companions := CompanionFormatNamesForPath(deepRel)
	if !reflect.DeepEqual(companions, []string{"Mobile Layout & Apple UI"}) {
		t.Fatalf("CompanionFormatNamesForPath(deepRel) = %v, want [Mobile Layout & Apple UI]", companions)
	}
	if elapsed := time.Since(t0); elapsed > 50*time.Millisecond {
		t.Fatalf("CompanionFormatNamesForPath(deepRel) took %v, want <50ms", elapsed)
	}

	// 5. matchCOBOLLinearSearch iterates match-by-match and stops on first non-ALL match.
	cobolEarlyHit := "SEARCH TBL-1 " + strings.Repeat("SEARCH ALL TBL-2 ", 20_000)
	t0 = time.Now()
	if !matchCOBOLLinearSearch(cobolEarlyHit) {
		t.Fatalf("expected matchCOBOLLinearSearch early hit to return true")
	}
	if elapsed := time.Since(t0); elapsed > 50*time.Millisecond {
		t.Fatalf("matchCOBOLLinearSearch early hit took %v, want <50ms", elapsed)
	}
	cobolLateHit := strings.Repeat("SEARCH ALL TBL-2 ", 5_000) + "SEARCH TBL-3"
	if !matchCOBOLLinearSearch(cobolLateHit) {
		t.Fatalf("expected matchCOBOLLinearSearch late hit to return true")
	}
	if matchCOBOLLinearSearch(strings.Repeat("SEARCH ALL TBL-2 ", 5_000)) {
		t.Fatalf("expected matchCOBOLLinearSearch all-binary line to return false")
	}

	// 6. Split HunkRulesForPath / PrescreenRulesForPath match RulesForPath across ext and glob paths.
	for _, samplePath := range []string{"", "web/page.html", "Dockerfile", "res/layout/main.xml", "tsconfig.json", "app/main.go"} {
		wantH, wantP := RulesForPath(samplePath)
		gotH := HunkRulesForPath(samplePath)
		gotP := PrescreenRulesForPath(samplePath)
		if len(gotH) != len(wantH) {
			t.Errorf("HunkRulesForPath(%q) len = %d, want %d", samplePath, len(gotH), len(wantH))
		}
		if len(gotP) != len(wantP) {
			t.Errorf("PrescreenRulesForPath(%q) len = %d, want %d", samplePath, len(gotP), len(wantP))
		}
	}
}
