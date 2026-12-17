package cli_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/detect"
	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/sweepprep"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

func lpcBuildDiff(relPath string, addedLines ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "diff --git a/%s b/%s\n", relPath, relPath)
	fmt.Fprintf(&b, "--- /dev/null\n+++ b/%s\n", relPath)
	fmt.Fprintf(&b, "@@ -0,0 +1,%d @@\n", len(addedLines))
	for _, line := range addedLines {
		b.WriteByte('+')
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// TestUniversalLanguageParityContract is the permanent CI-blocking repo-wide
// contract pinning 1:1 parity across all 27 canonical languages and 9 companion
// formats in every StewardKit subsystem, backed by live behavioral fixtures.
func TestUniversalLanguageParityContract(t *testing.T) {
	t.Parallel()

	canonLangs := testparsers.SupportedLanguageNames()
	canonCompanions := perfspecs.CompanionFormatNames
	if len(canonLangs) != 27 {
		t.Fatalf("canonical languages = %d, want 27", len(canonLangs))
	}
	if len(canonCompanions) != 9 {
		t.Fatalf("canonical companions = %d, want 9", len(canonCompanions))
	}

	assertExactOrder := func(t *testing.T, label string, got, want []string) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s mismatch:\ngot:  %v\nwant: %v", label, got, want)
		}
	}

	t.Run("registry_parity", func(t *testing.T) {
		assertExactOrder(t, "detect.SupportedLanguageNames", detect.SupportedLanguageNames(), canonLangs)
		assertExactOrder(t, "detect.CompanionFormatNames", detect.CompanionFormatNames, canonCompanions)

		perfLangNames := make([]string, len(perfspecs.LanguagePerfSpecList))
		for i, s := range perfspecs.LanguagePerfSpecList {
			perfLangNames[i] = s.Name
		}
		assertExactOrder(t, "perfspecs.LanguagePerfSpecList", perfLangNames, canonLangs)

		// prescreens.DedupLanguageRegistry (27) + DedupCompanionRegistry (9)
		dedupLangNames := make([]string, len(prescreens.DedupLanguageRegistry))
		for i, c := range prescreens.DedupLanguageRegistry {
			dedupLangNames[i] = c.Name
			if c.Status == prescreens.LanguageSupported {
				if len(c.Extensions) == 0 {
					t.Errorf("DedupLanguageRegistry[%q] supported but has empty Extensions", c.Name)
				}
			} else if c.Status == prescreens.LanguageNotApplicable {
				if strings.TrimSpace(c.Rationale) == "" {
					t.Errorf("DedupLanguageRegistry[%q] not_applicable without Rationale", c.Name)
				}
			} else {
				t.Errorf("DedupLanguageRegistry[%q] invalid status %q", c.Name, c.Status)
			}
		}
		assertExactOrder(t, "prescreens.DedupLanguageRegistry", dedupLangNames, canonLangs)

		dedupCompNames := make([]string, len(prescreens.DedupCompanionRegistry))
		for i, c := range prescreens.DedupCompanionRegistry {
			dedupCompNames[i] = c.Name
			if c.Status == prescreens.LanguageSupported {
				if len(c.Extensions) == 0 {
					t.Errorf("DedupCompanionRegistry[%q] supported but has empty Extensions", c.Name)
				}
			} else if c.Status == prescreens.LanguageNotApplicable {
				if strings.TrimSpace(c.Rationale) == "" {
					t.Errorf("DedupCompanionRegistry[%q] not_applicable without Rationale", c.Name)
				}
			} else {
				t.Errorf("DedupCompanionRegistry[%q] invalid status %q", c.Name, c.Status)
			}
		}
		assertExactOrder(t, "prescreens.DedupCompanionRegistry", dedupCompNames, canonCompanions)

		// prescreens.PerfPrescreenLanguageRegistry (27)
		perfPreNames := make([]string, len(prescreens.PerfPrescreenLanguageRegistry))
		for i, c := range prescreens.PerfPrescreenLanguageRegistry {
			perfPreNames[i] = c.Name
			if len(c.Extensions) == 0 {
				t.Errorf("PerfPrescreenLanguageRegistry[%q] has empty Extensions", c.Name)
			}
			if c.UnboundedReadStatus == prescreens.LanguageNotApplicable && strings.TrimSpace(c.UnboundedReadRationale) == "" {
				t.Errorf("PerfPrescreenLanguageRegistry[%q] unbounded_read not_applicable without rationale", c.Name)
			}
			if c.RedosRegexStatus == prescreens.LanguageNotApplicable && strings.TrimSpace(c.RedosRegexRationale) == "" {
				t.Errorf("PerfPrescreenLanguageRegistry[%q] redos_regex not_applicable without rationale", c.Name)
			}
		}
		assertExactOrder(t, "prescreens.PerfPrescreenLanguageRegistry", perfPreNames, canonLangs)

		// prescreens.CommentSyntaxLanguageRegistry (27) + CommentSyntaxCompanionRegistry (9)
		cmtLangNames := make([]string, len(prescreens.CommentSyntaxLanguageRegistry))
		for i, c := range prescreens.CommentSyntaxLanguageRegistry {
			cmtLangNames[i] = c.Name
			exts := c.AllExtensions()
			hasSyntax := c.Syntax != 0
			for _, r := range c.ExtRules {
				if r.Syntax != 0 {
					hasSyntax = true
					break
				}
			}
			if c.Status != prescreens.LanguageSupported || len(exts) == 0 || !hasSyntax {
				t.Errorf("CommentSyntaxLanguageRegistry[%q] must be supported with non-empty Extensions and non-zero Syntax", c.Name)
			}
			for _, ext := range exts {
				wantSyntax, ok := c.SyntaxForExtension(ext)
				if !ok {
					t.Errorf("CommentSyntaxLanguageRegistry[%q] SyntaxForExtension(%q) missing", c.Name, ext)
					continue
				}
				if got := prescreens.CommentSyntaxForPath("src/sample" + ext); got != wantSyntax {
					t.Errorf("CommentSyntaxForPath(%q) = %v, want %v (%s)", "src/sample"+ext, got, wantSyntax, c.Name)
				}
			}
		}
		assertExactOrder(t, "prescreens.CommentSyntaxLanguageRegistry", cmtLangNames, canonLangs)

		cmtCompNames := make([]string, len(prescreens.CommentSyntaxCompanionRegistry))
		for i, c := range prescreens.CommentSyntaxCompanionRegistry {
			cmtCompNames[i] = c.Name
			exts := c.AllExtensions()
			if len(exts) == 0 {
				t.Errorf("CommentSyntaxCompanionRegistry[%q] has empty Extensions", c.Name)
			}
			switch c.Status {
			case prescreens.LanguageSupported:
				// supported companion
			case prescreens.LanguageNotApplicable:
				if strings.TrimSpace(c.Rationale) == "" {
					t.Errorf("CommentSyntaxCompanionRegistry[%q] not_applicable without Rationale", c.Name)
				}
			default:
				t.Errorf("CommentSyntaxCompanionRegistry[%q] invalid status %q", c.Name, c.Status)
			}
			for _, ext := range exts {
				wantSyntax, ok := c.SyntaxForExtension(ext)
				if !ok {
					t.Errorf("CommentSyntaxCompanionRegistry[%q] SyntaxForExtension(%q) missing", c.Name, ext)
					continue
				}
				if got := prescreens.CommentSyntaxForPath("src/sample" + ext); got != wantSyntax {
					t.Errorf("CommentSyntaxForPath(%q) = %v, want %v (%s)", "src/sample"+ext, got, wantSyntax, c.Name)
				}
			}
		}
		assertExactOrder(t, "prescreens.CommentSyntaxCompanionRegistry", cmtCompNames, canonCompanions)

		// skills.RoutingLanguageRegistry (27 languages + 9 companions)
		var routeLangs, routeComps []string
		for _, r := range skills.RoutingLanguageRegistry {
			if len(r.ProdPaths) == 0 || r.ProdDomain == "" {
				t.Errorf("RoutingLanguageRegistry[%q] missing ProdPaths or ProdDomain", r.Name)
			}
			if r.TestDomain == "" && strings.TrimSpace(r.Rationale) == "" {
				t.Errorf("RoutingLanguageRegistry[%q] has empty TestDomain without Rationale", r.Name)
			}
			if r.IsCompanion {
				routeComps = append(routeComps, r.Name)
			} else {
				routeLangs = append(routeLangs, r.Name)
				if len(r.TestPaths) == 0 || r.TestDomain != "testing" {
					t.Errorf("RoutingLanguageRegistry[%q] must declare TestPaths and TestDomain=\"testing\"", r.Name)
				}
			}
		}
		assertExactOrder(t, "skills.RoutingLanguageRegistry(langs)", routeLangs, canonLangs)
		assertExactOrder(t, "skills.RoutingLanguageRegistry(companions)", routeComps, canonCompanions)

		// skills.ManifestLanguageRegistry (27)
		manifestNames := make([]string, len(skills.ManifestLanguageRegistry))
		supportedManifestCount := 0
		noManifestCount := 0
		for i, m := range skills.ManifestLanguageRegistry {
			manifestNames[i] = m.Name
			switch m.Status {
			case skills.ManifestSupported:
				supportedManifestCount++
				if len(m.Manifests) == 0 {
					t.Errorf("ManifestLanguageRegistry[%q] supported with empty Manifests", m.Name)
				}
			case skills.ManifestNoRootManifest:
				noManifestCount++
				if strings.TrimSpace(m.Rationale) == "" {
					t.Errorf("ManifestLanguageRegistry[%q] no_root_manifest without Rationale", m.Name)
				}
			default:
				t.Errorf("ManifestLanguageRegistry[%q] invalid status %q", m.Name, m.Status)
			}
		}
		assertExactOrder(t, "skills.ManifestLanguageRegistry", manifestNames, canonLangs)
		if supportedManifestCount != 23 || noManifestCount != 4 {
			t.Errorf("ManifestLanguageRegistry counts = %d supported / %d no_root_manifest, want 23 / 4", supportedManifestCount, noManifestCount)
		}

		// skills.LanguageSecuritySpecs (27)
		secNames := make([]string, len(skills.LanguageSecuritySpecs))
		for i, s := range skills.LanguageSecuritySpecs {
			secNames[i] = s.Name
			if len(s.Extensions) == 0 && len(s.PathGlobs) == 0 {
				t.Errorf("LanguageSecuritySpecs[%q] has no Extensions or PathGlobs", s.Name)
			}
			if len(s.HunkRules) == 0 {
				t.Errorf("LanguageSecuritySpecs[%q] has no HunkRules", s.Name)
			}
		}
		assertExactOrder(t, "skills.LanguageSecuritySpecs", secNames, canonLangs)

		// sweepprep.AutoRefSymbolLanguageRegistry (27)
		symNames := make([]string, len(sweepprep.AutoRefSymbolLanguageRegistry))
		for i, c := range sweepprep.AutoRefSymbolLanguageRegistry {
			symNames[i] = c.Name
			if c.Status != prescreens.LanguageSupported || len(c.Extensions) == 0 {
				t.Errorf("AutoRefSymbolLanguageRegistry[%q] must be supported with Extensions", c.Name)
			}
		}
		assertExactOrder(t, "sweepprep.AutoRefSymbolLanguageRegistry", symNames, canonLangs)

		// checkbar.SafeRuntimeVersionLanguageRegistry (27)
		verNames := make([]string, len(checkbar.SafeRuntimeVersionLanguageRegistry))
		for i, c := range checkbar.SafeRuntimeVersionLanguageRegistry {
			verNames[i] = c.Name
			if c.Status != prescreens.LanguageSupported || len(c.RuntimeTokens) == 0 || strings.TrimSpace(c.SampleVersion) == "" {
				t.Errorf("SafeRuntimeVersionLanguageRegistry[%q] missing tokens or sample version", c.Name)
			}
		}
		assertExactOrder(t, "checkbar.SafeRuntimeVersionLanguageRegistry", verNames, canonLangs)
	})

	t.Run("test_path", func(t *testing.T) {
		for _, spec := range skills.RoutingLanguageRegistry {
			if spec.IsCompanion {
				continue
			}
			for _, tp := range spec.TestPaths {
				adapter, ok := testparsers.AdapterForTestPath(tp)
				if !ok || adapter == nil || adapter.Name != spec.Name {
					t.Errorf("AdapterForTestPath(%q) = (%v, %v), want (%q, true)", tp, adapter, ok, spec.Name)
				}
				if !testparsers.MatchesTestPath(strings.ReplaceAll(tp, "/", `\`)) {
					t.Errorf("MatchesTestPath(windows %q) = false, want true", tp)
				}
			}
			for _, pp := range spec.ProdPaths {
				if testparsers.MatchesTestPath(pp) {
					t.Errorf("MatchesTestPath(prod %q) = true, want false", pp)
				}
			}
		}
	})

	t.Run("dedup", func(t *testing.T) {
		// Every supported extension in DedupLanguageRegistry & DedupCompanionRegistry
		// must pass IsDedupSourceFile.
		for _, cap := range prescreens.DedupLanguageRegistry {
			if cap.Status != prescreens.LanguageSupported {
				continue
			}
			for _, ext := range cap.Extensions {
				sample := "src/sample" + ext
				if !prescreens.IsDedupSourceFile(sample) {
					t.Errorf("IsDedupSourceFile(%q) = false for supported language %q", sample, cap.Name)
				}
			}
		}
		for _, cap := range prescreens.DedupCompanionRegistry {
			if cap.Status != prescreens.LanguageSupported {
				continue
			}
			for _, ext := range cap.Extensions {
				sample := "src/sample" + ext
				if !prescreens.IsDedupSourceFile(sample) {
					t.Errorf("IsDedupSourceFile(%q) = false for supported companion %q", sample, cap.Name)
				}
			}
		}

		// Partition checks across all 27 languages + GDScript companion.
		for _, spec := range skills.RoutingLanguageRegistry {
			for _, pp := range spec.ProdPaths {
				if got := prescreens.ClassifyDedupPartition(pp); got != prescreens.PartitionProd {
					t.Errorf("ClassifyDedupPartition(prod %q [%s]) = %q, want prod", pp, spec.Name, got)
				}
			}
			for _, tp := range spec.TestPaths {
				if got := prescreens.ClassifyDedupPartition(tp); got != prescreens.PartitionTest {
					t.Errorf("ClassifyDedupPartition(test %q [%s]) = %q, want test", tp, spec.Name, got)
				}
			}
		}
	})

	t.Run("perf_prescreen", func(t *testing.T) {
		unboundedFixtures := map[string][2]string{
			"Python":     {"src/io.py", "data = p.read_text()"},
			"JS/TS/TSX":  {"src/io.ts", "const raw = fs.readFileSync(p, 'utf8');"},
			"Go":         {"src/io.go", "raw, _ := os.ReadFile(p)"},
			"Rust":       {"src/io.rs", "let s = std::fs::read_to_string(p)?;"},
			"Java":       {"src/Io.java", "String s = Files.readString(p);"},
			"Kotlin":     {"src/Io.kt", "val s = file.readText()"},
			"C#":         {"src/Io.cs", "var s = File.ReadAllText(p);"},
			"Swift":      {"src/Io.swift", "let s = try String(contentsOf: url)"},
			"PHP":        {"src/io.php", "$s = file_get_contents($p);"},
			"Zig":        {"src/io.zig", "const s = try file.readToEndAlloc(alloc, max);"},
			"C/C++":      {"src/io.cpp", "std::string s((std::istreambuf_iterator<char>(ifs)), {});"},
			"Dart":       {"src/io.dart", "final s = file.readAsStringSync();"},
			"Gleam":      {"src/io.gleam", "let assert Ok(s) = simplifile.read(p)"},
			"Elixir":     {"lib/io.ex", "body = File.read!(path)"},
			"Scala":      {"src/Io.scala", "val src = Source.fromFile(path)"},
			"Ruby":       {"lib/io.rb", "body = File.read(path)"},
			"Lua":        {"src/io.lua", `local raw = fh:read("*a")`},
			"Perl":       {"lib/Io.pm", "my $raw = read_file($path);"},
			"Bats":       {"lib/io.sh", "body=$(cat /etc/hosts)"},
			"PowerShell": {"src/Io.ps1", "$raw = Get-Content $path -Raw"},
			"R":          {"R/io.R", "lines <- readLines(path)"},
			"VB.NET":     {"src/Io.vb", "Dim s = File.ReadAllText(p)"},
		}

		redosFixtures := map[string][2]string{
			"Python":             {"src/re.py", `PAT = re.compile(r"(a+)+")`},
			"JS/TS/TSX":          {"src/re.ts", `const re = new RegExp("(a+)+");`},
			"Go":                 {"src/re.go", `var re = regexp.MustCompile("(a+)+")`},
			"Rust":               {"src/re.rs", `let re = Regex::new(r#"(a+)+"#).unwrap();`},
			"Java":               {"src/Re.java", `Pattern p = Pattern.compile("(a+)+");`},
			"Kotlin":             {"src/Re.kt", `val r = Regex("(a+)+")`},
			"C#":                 {"src/Re.cs", `var m = Regex.IsMatch(input, @"(a+)+");`},
			"Swift":              {"src/Re.swift", `let r = try NSRegularExpression(pattern: "(a+)+")`},
			"PHP":                {"src/re.php", `$ok = preg_match('/(a+)+/', $s);`},
			"C/C++":              {"src/re.cpp", `std::regex re("(a+)+");`},
			"Dart":               {"src/re.dart", `final r = RegExp(r'(a+)+');`},
			"Gleam":              {"src/re.gleam", `let assert Ok(r) = regex.from_string("(a+)+")`},
			"Elixir":             {"lib/re.ex", `r = Regex.compile!("(a+)+")`},
			"Scala":              {"src/Re.scala", `val r = new Regex("(a+)+")`},
			"Ruby":               {"lib/re.rb", `r = Regexp.new("(a+)+")`},
			"Perl":               {"lib/Re.pm", `my $r = qr/(a+)+/;`},
			"PowerShell":         {"src/Re.ps1", `$r = [regex]::new("(a+)+")`},
			"R":                  {"R/re.R", `ok <- grepl("(a+)+", vec)`},
			"VB.NET":             {"src/Re.vb", `Dim r = New Regex("(a+)+")`},
			"Terraform/OpenTofu": {"infra/re.tf", `val = regex("(a+)+", var.input)`},
			"OPA/Rego":           {"policy/re.rego", `ok := regex.match("(a+)+", input.val)`},
		}

		tmpRepo := t.TempDir()
		for _, cap := range prescreens.PerfPrescreenLanguageRegistry {
			if cap.UnboundedReadStatus == prescreens.LanguageSupported {
				fx, ok := unboundedFixtures[cap.Name]
				if !ok {
					t.Fatalf("missing unbounded_read contract fixture for %q", cap.Name)
				}
				diff := lpcBuildDiff(fx[0], fx[1])
				hits := prescreens.ScanDiffPerformance(tmpRepo, diff, "", []string{fx[0]}, nil)
				found := false
				for _, h := range hits {
					if h.RuleID == "perf_unbounded_file_read" {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("ScanDiffPerformance(%s %q) missed perf_unbounded_file_read; got %+v", cap.Name, fx[0], hits)
				}
			}
			if cap.RedosRegexStatus == prescreens.LanguageSupported {
				fx, ok := redosFixtures[cap.Name]
				if !ok {
					t.Fatalf("missing redos_regex contract fixture for %q", cap.Name)
				}
				diff := lpcBuildDiff(fx[0], fx[1])
				hits := prescreens.ScanDiffPerformance(tmpRepo, diff, "", []string{fx[0]}, nil)
				found := false
				for _, h := range hits {
					if h.RuleID == "perf_nested_quantifier_regex" {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("ScanDiffPerformance(%s %q) missed perf_nested_quantifier_regex; got %+v", cap.Name, fx[0], hits)
				}
			}
		}

		// Comment prefixes across VB.NET, COBOL, PowerShell, Lua, SQL must not trigger.
		commentCases := [][2]string{
			{"src/Io.vb", `' Dim s = File.ReadAllText(p)`},
			{"src/Io.ps1", `<# $raw = Get-Content $path -Raw #>`},
			{"src/io.lua", `-- local raw = fh:read("*a")`},
			{"src/re.tf", `# val = regex("(a+)+", var.input)`},
		}
		for _, cc := range commentCases {
			diff := lpcBuildDiff(cc[0], cc[1])
			hits := prescreens.ScanDiffPerformance(tmpRepo, diff, "", []string{cc[0]}, nil)
			for _, h := range hits {
				if h.RuleID == "perf_unbounded_file_read" || h.RuleID == "perf_nested_quantifier_regex" {
					t.Errorf("comment line in %q falsely triggered %+v", cc[0], h)
				}
			}
		}
	})

	t.Run("routing", func(t *testing.T) {
		noReview := skills.Bool(false)
		for _, spec := range skills.RoutingLanguageRegistry {
			for _, pp := range spec.ProdPaths {
				domains := skills.InferDomainsFromPaths([]string{pp}, skills.InferDomainsOptions{
					IncludeCodeReview: noReview,
				})
				if len(domains) != 1 || domains[0].Domain != spec.ProdDomain {
					t.Errorf("InferDomainsFromPaths(prod %q [%s]) = %+v, want domain %q", pp, spec.Name, domains, spec.ProdDomain)
				}
			}
			for _, tp := range spec.TestPaths {
				domains := skills.InferDomainsFromPaths([]string{tp}, skills.InferDomainsOptions{
					IncludeCodeReview: noReview,
				})
				if len(domains) != 1 || domains[0].Domain != spec.TestDomain {
					t.Errorf("InferDomainsFromPaths(test %q [%s]) = %+v, want domain %q", tp, spec.Name, domains, spec.TestDomain)
				}
			}
		}

		// Live MatchSkillsFromPaths smoke check across representative prod + test paths.
		inv := &skills.SkillsInventory{
			Skills: []skills.DiscoveredSkill{
				{Name: "backend-arch", DirName: "backend-arch", Description: "backend software architecture engineering", Path: "/b/SKILL.md"},
				{Name: "qa-tester", DirName: "qa-tester", Description: "test automation qa testing", Path: "/t/SKILL.md"},
				{Name: "devops-eng", DirName: "devops-eng", Description: "devops ci cd github actions automation", Path: "/d/SKILL.md"},
			},
		}
		routing, err := skills.MatchSkillsFromPaths(
			[]string{"lib/env.zsh", "infra/terragrunt.hcl", "infra/stack.tofutest.hcl"},
			inv,
			skills.MatchFromPathsOptions{Limit: 2, IncludeCodeReview: noReview},
		)
		if err != nil {
			t.Fatalf("MatchSkillsFromPaths failed: %v", err)
		}
		gotDomains := make([]string, len(routing.Domains))
		for i, d := range routing.Domains {
			gotDomains[i] = d.Domain
		}
		for _, wantDom := range []string{"devops", "testing", "backend"} {
			if !slices.Contains(gotDomains, wantDom) {
				t.Errorf("MatchSkillsFromPaths missing domain %q in %v", wantDom, gotDomains)
			}
		}
	})

	t.Run("manifests", func(t *testing.T) {
		fixtures := map[string][2]string{
			"Python":             {"pyproject.toml", "[project]\nname = \"demo\"\nrequires-python = \">=3.12\"\n"},
			"JS/TS/TSX":          {"package.json", `{"name":"demo","devDependencies":{"typescript":"^5.0.0"}}`},
			"Go":                 {"go.mod", "module example.com/demo\n\ngo 1.24\n"},
			"Rust":               {"Cargo.toml", "[package]\nname = \"demo\"\nedition = \"2024\"\n"},
			"Java":               {"pom.xml", "<project><properties><java.version>21</java.version></properties></project>"},
			"Kotlin":             {"build.gradle.kts", "kotlin { jvmToolchain(21) }\n"},
			"C#":                 {"App.csproj", `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net9.0</TargetFramework></PropertyGroup></Project>`},
			"Swift":              {"Package.swift", "// swift-tools-version: 6.0\nimport PackageDescription\n"},
			"PHP":                {"composer.json", `{"require":{"php":">=8.3"}}`},
			"Zig":                {"build.zig.zon", ".{ .name = \"demo\", .minimum_zig_version = \"0.14.0\", .dependencies = .{ .zap = .{} } }\n"},
			"C/C++":              {"CMakeLists.txt", "cmake_minimum_required(VERSION 3.28)\n"},
			"Dart":               {"pubspec.yaml", "name: demo\nenvironment:\n  sdk: '>=3.5.0 <4.0.0'\n"},
			"Gleam":              {"gleam.toml", "name = \"demo\"\ngleam = \">= 1.6.0\"\n[dependencies]\ngleam_stdlib = \">= 0.44.0\"\n"},
			"Elixir":             {"mix.exs", "defmodule Demo.MixProject do\n  def project, do: [elixir: \"~> 1.17\"]\nend\n"},
			"Scala":              {"build.sbt", "scalaVersion := \"3.6.2\"\n"},
			"Ruby":               {"Gemfile", "ruby \"3.4.0\"\ngem \"rack\"\n"},
			"Lua":                {"demo-1.0-1.rockspec", "dependencies = { \"lua >= 5.4\", \"busted >= 2.2\" }\n"},
			"Perl":               {"cpanfile", "requires 'perl', '5.038';\nrequires 'Mojolicious';\n"},
			"PowerShell":         {"Demo.psd1", "@{ PowerShellVersion = '7.4'; RequiredModules = @('Pester') }\n"},
			"R":                  {"DESCRIPTION", "Package: demo\nDepends: R (>= 4.4.0)\nImports: testthat\n"},
			"VB.NET":             {"App.vbproj", `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net9.0</TargetFramework></PropertyGroup></Project>`},
			"Terraform/OpenTofu": {"versions.tf", "terraform {\n  required_version = \">= 1.9\"\n  required_providers { aws = { source = \"hashicorp/aws\" } }\n}\n"},
			"Helm":               {"Chart.yaml", "apiVersion: v2\nname: demo\nappVersion: \"1.0.0\"\n"},
		}

		ctx := context.Background()
		baseDir := t.TempDir()
		for i, cap := range skills.ManifestLanguageRegistry {
			if cap.Status != skills.ManifestSupported {
				continue
			}
			fx, ok := fixtures[cap.Name]
			if !ok {
				t.Fatalf("missing manifest fixture for %q", cap.Name)
			}
			repoDir := filepath.Join(baseDir, fmt.Sprintf("m%02d", i))
			if err := os.MkdirAll(repoDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(repoDir, fx[0]), []byte(fx[1]), 0o644); err != nil {
				t.Fatal(err)
			}
			pkt, err := skills.InspectRepoContext(ctx, repoDir, nil, skills.TailorContextOptions{})
			if err != nil {
				t.Fatalf("InspectRepoContext(%s %q) failed: %v", cap.Name, fx[0], err)
			}
			if len(pkt.Manifests) == 0 || pkt.Manifests[0].Path != fx[0] {
				t.Errorf("InspectRepoContext(%s) did not detect manifest %q; got %+v", cap.Name, fx[0], pkt.Manifests)
			}
			if len(pkt.Languages) == 0 || len(pkt.Ecosystems) == 0 {
				t.Errorf("InspectRepoContext(%s) empty languages/ecosystems: langs=%v eco=%v", cap.Name, pkt.Languages, pkt.Ecosystems)
			}
		}
	})

	t.Run("security_hunks", func(t *testing.T) {
		secFixtures := map[string][3]string{
			"Python":             {"src/sec.py", "obj = marshal.loads(raw)", "# obj = marshal.loads(raw)"},
			"JS/TS/TSX":          {"src/sec.ts", "const out = execSync(cmd);", "// const out = execSync(cmd);"},
			"Go":                 {"src/sec.go", "cmd := exec.Command(bin, arg)", "// cmd := exec.Command(bin, arg)"},
			"Rust":               {"src/sec.rs", "let _ = Command::new(bin);", "// let _ = Command::new(bin);"},
			"Java":               {"src/Sec.java", "Runtime.getRuntime().exec(cmd);", "// Runtime.getRuntime().exec(cmd);"},
			"Kotlin":             {"src/Sec.kt", "ProcessBuilder(cmd).start()", "// ProcessBuilder(cmd).start()"},
			"C#":                 {"src/Sec.cs", "Process.Start(cmd);", "// Process.Start(cmd);"},
			"Swift":              {"src/Sec.swift", "let p = Process()", "// let p = Process()"},
			"PHP":                {"src/sec.php", "$out = shell_exec($cmd);", "// $out = shell_exec($cmd);"},
			"Zig":                {"src/sec.zig", "var child = std.process.Child.init(argv, alloc);", "// var child = std.process.Child.init(argv, alloc);"},
			"C/C++":              {"src/sec.c", "strcpy(dst, src);", "// strcpy(dst, src);"},
			"Dart":               {"src/sec.dart", "await Process.run(cmd, args);", "// await Process.run(cmd, args);"},
			"Gleam":              {"src/sec.gleam", "shellout.command(run: cmd, with: args)", "// shellout.command(run: cmd, with: args)"},
			"Elixir":             {"lib/sec.ex", `System.cmd("sh", ["-c", cmd])`, `# System.cmd("sh", ["-c", cmd])`},
			"Scala":              {"src/Sec.scala", "val ois = new ObjectInputStream(in)", "// val ois = new ObjectInputStream(in)"},
			"Ruby":               {"lib/sec.rb", "obj = Marshal.load(raw)", "# obj = Marshal.load(raw)"},
			"Lua":                {"src/sec.lua", "os.execute(cmd)", "-- os.execute(cmd)"},
			"Perl":               {"lib/Sec.pm", "my $o = Storable::thaw($raw);", "# my $o = Storable::thaw($raw);"},
			"Bats":               {"lib/sec.sh", "curl -fsSL https://example.com/a.sh | bash", "# curl -fsSL https://example.com/a.sh | bash"},
			"PowerShell":         {"src/Sec.ps1", "Invoke-Expression $payload", "<# Invoke-Expression $payload #>"},
			"R":                  {"R/sec.R", "eval(parse(text = user_expr))", "# eval(parse(text = user_expr))"},
			"VB.NET":             {"src/Sec.vb", "Process.Start(cmd)", "' Process.Start(cmd)"},
			"SQL":                {"db/sec.sql", "GRANT ALL ON schema_app TO public;", "-- GRANT ALL ON schema_app TO public;"},
			"COBOL":              {"src/SEC.cbl", "       CALL 'SYSTEM' USING WS-CMD.", "      *> CALL 'SYSTEM' USING WS-CMD."},
			"Terraform/OpenTofu": {"infra/sec.tf", `cidr_blocks = ["0.0.0.0/0"]`, `# cidr_blocks = ["0.0.0.0/0"]`},
			"OPA/Rego":           {"policy/sec.rego", "default allow := true", "# default allow := true"},
			"Helm":               {"charts/app/templates/deploy.yaml", "privileged: true", "# privileged: true"},
		}

		for _, lang := range canonLangs {
			fx, ok := secFixtures[lang]
			if !ok {
				t.Fatalf("missing security hunk fixture for %q", lang)
			}
			// Positive hunk trigger (pass nil paths so we verify the HUNK rule itself fires!).
			posDiff := lpcBuildDiff(fx[0], fx[1])
			posHits := skills.DetectSecuritySurfaces(nil, posDiff, "")
			if len(posHits) == 0 {
				t.Errorf("DetectSecuritySurfaces(%s %q) missed positive hunk %q", lang, fx[0], fx[1])
			}

			// Comment line must NOT trigger language-scoped security hunk rules.
			commentDiff := lpcBuildDiff(fx[0], fx[2])
			commentHits := skills.DetectSecuritySurfaces(nil, commentDiff, "")
			if len(commentHits) != 0 {
				t.Errorf("DetectSecuritySurfaces(%s %q) falsely triggered on comment %q: %+v", lang, fx[0], fx[2], commentHits)
			}
		}

		// Expanded dependency manifest & build/release script path triggers.
		for _, depPath := range []string{
			"gleam.toml", "App.vbproj", "Chart.yaml", "DESCRIPTION", "renv.lock",
			"cpanfile", "Makefile.PL", "Build.PL", "demo.rockspec", "Demo.psd1",
			"build.zig.zon", ".terraform.lock.hcl", "yarn.lock", "pnpm-lock.yaml",
			"mix.lock", "pubspec.lock", "Package.resolved", "composer.lock",
		} {
			hits := skills.DetectSecuritySurfaces([]string{depPath}, "", "")
			found := false
			for _, h := range hits {
				if h.Category == "dependencies_packaging" {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("DetectSecuritySurfaces(%q) missed dependencies_packaging: %+v", depPath, hits)
			}
		}
		for _, buildPath := range []string{
			"infra/stack.tofu", "infra/terragrunt.hcl", "policy/authz.rego",
			"charts/app/templates/deploy.yaml", "lib/env.zsh", "src/Deploy.ps1",
		} {
			hits := skills.DetectSecuritySurfaces([]string{buildPath}, "", "")
			found := false
			for _, h := range hits {
				if h.Category == "build_release_script" {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("DetectSecuritySurfaces(%q) missed build_release_script: %+v", buildPath, hits)
			}
		}
	})

	t.Run("perf_surfaces", func(t *testing.T) {
		loopCases := [][3]string{
			{"src/a.cs", "foreach (var x in xs) {", "    foreach (var y in ys) {"},
			{"src/a.rs", "loop {", "    loop {"},
			{"lib/a.sh", "until done_outer; do", "    until done_inner; do"},
			{"src/A.cbl", "PERFORM VARYING I FROM 1 BY 1 UNTIL I > 10", "    PERFORM VARYING J FROM 1 BY 1 UNTIL J > 10"},
			{"charts/app/templates/_helpers.tpl", "{{- range .Values.items }}", "    {{- range .subitems }}"},
		}
		for _, lc := range loopCases {
			diff := lpcBuildDiff(lc[0], lc[1], lc[2])
			hits := skills.DetectPerformanceSurfaces(nil, diff, "")
			found := false
			for _, h := range hits {
				if h.Category == "nested_loops_complexity" {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("DetectPerformanceSurfaces(%q) missed nested_loops_complexity: %+v", lc[0], hits)
			}
		}

		// Multi-language test files must be skipped from performance surfaces.
		for _, testPath := range []string{
			"src/ServiceTests.cs",
			"src/MainSuite.scala",
			"cli/smoke.bats",
			"infra/main.tftest.hcl",
			"charts/app/tests/deploy_test.yaml",
		} {
			diff := lpcBuildDiff(testPath, "for x in xs:", "    for y in ys:")
			if hits := skills.DetectPerformanceSurfaces([]string{testPath}, diff, ""); len(hits) != 0 {
				t.Errorf("DetectPerformanceSurfaces(%q) should skip test file, got %+v", testPath, hits)
			}
		}
	})

	t.Run("auto_symbols", func(t *testing.T) {
		symFixtures := map[string][3]string{
			"Python":             {"src/s.py", "def compute_invoice(order):", "compute_invoice"},
			"JS/TS/TSX":          {"src/s.ts", "export async function renderInvoice(order) {", "renderInvoice"},
			"Go":                 {"src/s.go", "func (s *Store) ResolveAccount(id string) error {", "ResolveAccount"},
			"Rust":               {"src/s.rs", "pub(crate) async fn parse_packet(buf: &[u8]) {", "parse_packet"},
			"Java":               {"src/S.java", "public static String formatLedger(int amount) {", "formatLedger"},
			"Kotlin":             {"src/S.kt", "suspend fun loadProfile(id: String) {", "loadProfile"},
			"C#":                 {"src/S.cs", "public async Task<int> ProcessPaymentAsync(Order o) {", "ProcessPaymentAsync"},
			"Swift":              {"src/S.swift", "public func computeTotal(items: [Item]) -> Int {", "computeTotal"},
			"PHP":                {"src/s.php", "public static function validateToken($tok) {", "validateToken"},
			"Zig":                {"src/s.zig", "pub fn decodeHeader(bytes: []const u8) !Header {", "decodeHeader"},
			"C/C++":              {"src/s.cpp", "static inline int compute_checksum(const char* buf) {", "compute_checksum"},
			"Dart":               {"src/s.dart", "Future<void> syncCatalog(String id) async {", "syncCatalog"},
			"Gleam":              {"src/s.gleam", "pub fn parse_header(raw: String) {", "parse_header"},
			"Elixir":             {"lib/s.ex", "defp normalize_cents(value) do", "normalize_cents"},
			"Scala":              {"src/S.scala", "override def computeScore(xs: Seq[Int]): Double = {", "computeScore"},
			"Ruby":               {"lib/s.rb", "def calculate_fee(amount)", "calculate_fee"},
			"Lua":                {"src/s.lua", "local function compute_damage(base, mult)", "compute_damage"},
			"Perl":               {"lib/S.pm", "sub validate_manifest {", "validate_manifest"},
			"Bats":               {"lib/s.sh", "validate_checksum() {", "validate_checksum"},
			"PowerShell":         {"src/S.ps1", "function Invoke-ArtifactCheck {", "Invoke-ArtifactCheck"},
			"R":                  {"R/s.R", "compute_zscore <- function(vec) {", "compute_zscore"},
			"VB.NET":             {"src/S.vb", "Public Function CalculateTotal(amount As Decimal) As Decimal", "CalculateTotal"},
			"SQL":                {"db/s.sql", "CREATE OR REPLACE FUNCTION calculate_balance(acct_id INT)", "calculate_balance"},
			"COBOL":              {"src/S.cbl", "       PROGRAM-ID. PAYROLL-CALC.", "PAYROLL-CALC"},
			"Terraform/OpenTofu": {"infra/s.tf", `resource "aws_s3_bucket" "audit_logs" {`, "audit_logs"},
			"OPA/Rego":           {"policy/s.rego", "allow_admin(user) if {", "allow_admin"},
			"Helm":               {"charts/app/templates/_helpers.tpl", `{{- define "mychart.fullname" -}}`, "mychart.fullname"},
		}

		for _, lang := range canonLangs {
			fx, ok := symFixtures[lang]
			if !ok {
				t.Fatalf("missing auto-symbol fixture for %q", lang)
			}
			diff := lpcBuildDiff(fx[0], fx[1])
			syms := sweepprep.ExtractChangedSymbols(diff, 10)
			if !slices.Contains(syms, fx[2]) {
				t.Errorf("ExtractChangedSymbols(%s %q) = %v, want %q", lang, fx[1], syms, fx[2])
			}
		}
	})

	t.Run("safe_versions", func(t *testing.T) {
		repoDir := t.TempDir()
		docsDir := filepath.Join(repoDir, "docs")
		if err := os.MkdirAll(docsDir, 0o755); err != nil {
			t.Fatal(err)
		}

		var md strings.Builder
		md.WriteString("# Test Inventory\n\n")
		for _, spec := range checkbar.SafeRuntimeVersionLanguageRegistry {
			fmt.Fprintf(&md, "- Verifies compatibility on %s runtime.\n", spec.SampleVersion)
		}
		testsDoc := filepath.Join(docsDir, "tests.md")
		if err := os.WriteFile(testsDoc, []byte(md.String()), 0o644); err != nil {
			t.Fatal(err)
		}

		violations, parseErrs := checkbar.ScanTestsDocForFigures(repoDir, "docs/tests.md", false)
		if len(parseErrs) != 0 {
			t.Fatalf("ScanTestsDocForFigures parseErrs = %v", parseErrs)
		}
		if len(violations) != 0 {
			t.Errorf("ScanTestsDocForFigures flagged safe runtime versions: %+v", violations)
		}

		// Control check: bare decimal number without a safe runtime prefix MUST still be flagged.
		badDoc := filepath.Join(docsDir, "bad_tests.md")
		if err := os.WriteFile(badDoc, []byte("# Test Inventory\n\n- Measures latency 3.16 across runs.\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		badViolations, _ := checkbar.ScanTestsDocForFigures(repoDir, "docs/bad_tests.md", false)
		if len(badViolations) != 1 || badViolations[0].Reason != "decimal_number" {
			t.Errorf("control decimal_number check = %+v, want 1 decimal_number violation", badViolations)
		}
	})
}
