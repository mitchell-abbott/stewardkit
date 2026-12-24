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
	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/hooks"
	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/simplify"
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
		assertDedupRegistry := func(t *testing.T, label string, entries []prescreens.LanguageCapability, want []string) {
			t.Helper()
			names := make([]string, len(entries))
			for i, c := range entries {
				names[i] = c.Name
				if c.Status == prescreens.LanguageSupported {
					if len(c.Extensions) == 0 {
						t.Errorf("%s[%q] supported but has empty Extensions", label, c.Name)
					}
				} else if c.Status == prescreens.LanguageNotApplicable {
					if strings.TrimSpace(c.Rationale) == "" {
						t.Errorf("%s[%q] not_applicable without Rationale", label, c.Name)
					}
				} else {
					t.Errorf("%s[%q] invalid status %q", label, c.Name, c.Status)
				}
			}
			assertExactOrder(t, "prescreens."+label, names, want)
		}
		assertDedupRegistry(t, "DedupLanguageRegistry", prescreens.DedupLanguageRegistry, canonLangs)
		assertDedupRegistry(t, "DedupCompanionRegistry", prescreens.DedupCompanionRegistry, canonCompanions)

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

		// checkbar.RealCasesTestDefLanguageRegistry (27) — GATE-14 C2 parity lock.
		adapterByName := make(map[string]testparsers.LanguageAdapter, len(testparsers.AllLanguageAdapters))
		for _, a := range testparsers.AllLanguageAdapters {
			adapterByName[a.Name] = a
		}
		canonSet := make(map[string]bool, len(canonLangs))
		for _, lang := range canonLangs {
			canonSet[lang] = true
			spec, ok := checkbar.RealCasesTestDefLanguageRegistry[lang]
			if !ok {
				t.Errorf("checkbar.RealCasesTestDefLanguageRegistry missing canonical language %q", lang)
				continue
			}
			if spec.Name != lang {
				t.Errorf("checkbar.RealCasesTestDefLanguageRegistry[%q].Name = %q, want %q", lang, spec.Name, lang)
			}
			switch spec.Status {
			case prescreens.LanguageSupported:
				adapter, hasAdapter := adapterByName[lang]
				if !hasAdapter || adapter.DiscoverSource == nil {
					t.Errorf("checkbar.RealCasesTestDefLanguageRegistry[%q] supported without canonical testparsers.LanguageAdapter.DiscoverSource", lang)
				}
			case prescreens.LanguageNotApplicable:
				if strings.TrimSpace(spec.Rationale) == "" {
					t.Errorf("checkbar.RealCasesTestDefLanguageRegistry[%q] not_applicable without Rationale", lang)
				}
			default:
				t.Errorf("checkbar.RealCasesTestDefLanguageRegistry[%q] invalid status %q", lang, spec.Status)
			}
		}
		for key := range checkbar.RealCasesTestDefLanguageRegistry {
			if !canonSet[key] {
				t.Errorf("checkbar.RealCasesTestDefLanguageRegistry has unknown non-canonical language key %q", key)
			}
		}

		// simplify.SimplifyLanguageRegistry (27) + SimplifyCompanionRegistry (9)
		checkSimplifyCap := func(regLabel string, c simplify.SimplifyLanguageCapability) {
			t.Helper()
			if c.ClonesStatus == prescreens.LanguageSupported && len(c.Extensions) == 0 {
				t.Errorf("%s[%q] clones supported but has empty Extensions", regLabel, c.Name)
			}
			checkDetector := func(det string, status prescreens.LanguageSupportStatus, rationale string) {
				switch status {
				case prescreens.LanguageSupported:
				case prescreens.LanguageNotApplicable:
					if strings.TrimSpace(rationale) == "" {
						t.Errorf("%s[%q] %s not_applicable without rationale", regLabel, c.Name, det)
					}
				default:
					t.Errorf("%s[%q] %s invalid status %q", regLabel, c.Name, det, status)
				}
			}
			checkDetector("clones", c.ClonesStatus, c.ClonesRationale)
			checkDetector("complexity", c.ComplexityStatus, c.ComplexityRationale)
			checkDetector("unused", c.UnusedStatus, c.UnusedRationale)
			checkDetector("redundancy", c.RedundancyStatus, c.RedundancyRationale)
		}

		simpLangNames := make([]string, len(simplify.SimplifyLanguageRegistry))
		for i, c := range simplify.SimplifyLanguageRegistry {
			simpLangNames[i] = c.Name
			checkSimplifyCap("SimplifyLanguageRegistry", c)
			if i < len(prescreens.DedupLanguageRegistry) && !reflect.DeepEqual(c.Extensions, prescreens.DedupLanguageRegistry[i].Extensions) {
				t.Errorf("SimplifyLanguageRegistry[%q] extensions %v != DedupLanguageRegistry %v",
					c.Name, c.Extensions, prescreens.DedupLanguageRegistry[i].Extensions)
			}
		}
		assertExactOrder(t, "simplify.SimplifyLanguageRegistry", simpLangNames, canonLangs)

		simpCompNames := make([]string, len(simplify.SimplifyCompanionRegistry))
		for i, c := range simplify.SimplifyCompanionRegistry {
			simpCompNames[i] = c.Name
			checkSimplifyCap("SimplifyCompanionRegistry", c)
			if i < len(prescreens.DedupCompanionRegistry) && !reflect.DeepEqual(c.Extensions, prescreens.DedupCompanionRegistry[i].Extensions) {
				t.Errorf("SimplifyCompanionRegistry[%q] extensions %v != DedupCompanionRegistry %v",
					c.Name, c.Extensions, prescreens.DedupCompanionRegistry[i].Extensions)
			}
		}
		assertExactOrder(t, "simplify.SimplifyCompanionRegistry", simpCompNames, canonCompanions)
	})

	// GATE-17 C7/R6 parity lock: findings.IsKnownSummaryFileExt must recognize every
	// file extension across all 27 canonical languages and 9 companion format families.
	t.Run("findings_summary_ext_parity", func(t *testing.T) {
		for _, adapter := range testparsers.AllLanguageAdapters {
			for _, ext := range adapter.TestExtensions {
				if !findings.IsKnownSummaryFileExt(ext) {
					t.Errorf("findings.IsKnownSummaryFileExt(%q) = false for testparsers.AllLanguageAdapters[%q]", ext, adapter.Name)
				}
			}
		}
		for _, spec := range perfspecs.LanguagePerfSpecList {
			for _, ext := range spec.Extensions {
				if !findings.IsKnownSummaryFileExt(ext) {
					t.Errorf("findings.IsKnownSummaryFileExt(%q) = false for perfspecs.LanguagePerfSpecList[%q]", ext, spec.Name)
				}
			}
		}
		for _, spec := range perfspecs.ExtraSurfacePerfSpecs {
			for _, ext := range spec.Extensions {
				if !findings.IsKnownSummaryFileExt(ext) {
					t.Errorf("findings.IsKnownSummaryFileExt(%q) = false for perfspecs.ExtraSurfacePerfSpecs[%q]", ext, spec.Name)
				}
			}
		}
		for _, cap := range prescreens.CommentSyntaxLanguageRegistry {
			for _, ext := range cap.AllExtensions() {
				if !findings.IsKnownSummaryFileExt(ext) {
					t.Errorf("findings.IsKnownSummaryFileExt(%q) = false for prescreens.CommentSyntaxLanguageRegistry[%q]", ext, cap.Name)
				}
			}
		}
		for _, cap := range prescreens.CommentSyntaxCompanionRegistry {
			for _, ext := range cap.AllExtensions() {
				if !findings.IsKnownSummaryFileExt(ext) {
					t.Errorf("findings.IsKnownSummaryFileExt(%q) = false for prescreens.CommentSyntaxCompanionRegistry[%q]", ext, cap.Name)
				}
			}
		}
	})

	// Universal Language-Registry Parity lock: hooks.SubagentKnownSourceExt must
	// recognize every file extension across all 27 canonical languages and 9
	// companion format families for subagent blocked_new_globs bare-filename matching.
	t.Run("hooks_subagent_source_ext_parity", func(t *testing.T) {
		for _, adapter := range testparsers.AllLanguageAdapters {
			for _, ext := range adapter.TestExtensions {
				if !hooks.SubagentKnownSourceExt(ext) {
					t.Errorf("hooks.SubagentKnownSourceExt(%q) = false for testparsers.AllLanguageAdapters[%q]", ext, adapter.Name)
				}
			}
		}
		for _, spec := range perfspecs.LanguagePerfSpecList {
			for _, ext := range spec.Extensions {
				if !hooks.SubagentKnownSourceExt(ext) {
					t.Errorf("hooks.SubagentKnownSourceExt(%q) = false for perfspecs.LanguagePerfSpecList[%q]", ext, spec.Name)
				}
			}
		}
		for _, spec := range perfspecs.ExtraSurfacePerfSpecs {
			for _, ext := range spec.Extensions {
				if !hooks.SubagentKnownSourceExt(ext) {
					t.Errorf("hooks.SubagentKnownSourceExt(%q) = false for perfspecs.ExtraSurfacePerfSpecs[%q]", ext, spec.Name)
				}
			}
			for _, ext := range spec.GlobExtensions {
				if !hooks.SubagentKnownSourceExt(ext) {
					t.Errorf("hooks.SubagentKnownSourceExt(%q) = false for perfspecs.ExtraSurfacePerfSpecs[%q].GlobExtensions", ext, spec.Name)
				}
			}
		}
		for _, cap := range prescreens.CommentSyntaxLanguageRegistry {
			for _, ext := range cap.AllExtensions() {
				if !hooks.SubagentKnownSourceExt(ext) {
					t.Errorf("hooks.SubagentKnownSourceExt(%q) = false for prescreens.CommentSyntaxLanguageRegistry[%q]", ext, cap.Name)
				}
			}
		}
		for _, cap := range prescreens.CommentSyntaxCompanionRegistry {
			for _, ext := range cap.AllExtensions() {
				if !hooks.SubagentKnownSourceExt(ext) {
					t.Errorf("hooks.SubagentKnownSourceExt(%q) = false for prescreens.CommentSyntaxCompanionRegistry[%q]", ext, cap.Name)
				}
			}
		}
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
		assertPerfFixture := func(t *testing.T, langName, label, wantRuleID string, fixtures map[string][2]string) {
			t.Helper()
			fx, ok := fixtures[langName]
			if !ok {
				t.Fatalf("missing %s contract fixture for %q", label, langName)
			}
			diff := lpcBuildDiff(fx[0], fx[1])
			hits := prescreens.ScanDiffPerformance(tmpRepo, diff, "", []string{fx[0]}, nil)
			found := false
			for _, h := range hits {
				if h.RuleID == wantRuleID {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("ScanDiffPerformance(%s %q) missed %s; got %+v", langName, fx[0], wantRuleID, hits)
			}
		}
		for _, cap := range prescreens.PerfPrescreenLanguageRegistry {
			if cap.UnboundedReadStatus == prescreens.LanguageSupported {
				assertPerfFixture(t, cap.Name, "unbounded_read", "perf_unbounded_file_read", unboundedFixtures)
			}
			if cap.RedosRegexStatus == prescreens.LanguageSupported {
				assertPerfFixture(t, cap.Name, "redos_regex", "perf_nested_quantifier_regex", redosFixtures)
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
				{Name: "systems-cli-arch", DirName: "systems-cli-arch", Description: "systems cli go rust zig c cpp shell powershell", Path: "/s/SKILL.md"},
				{Name: "backend-arch", DirName: "backend-arch", Description: "backend software architecture engineering", Path: "/b/SKILL.md"},
				{Name: "qa-tester", DirName: "qa-tester", Description: "test automation qa testing", Path: "/t/SKILL.md"},
				{Name: "devops-eng", DirName: "devops-eng", Description: "devops ci cd github actions automation", Path: "/d/SKILL.md"},
			},
		}
		routing, err := skills.MatchSkillsFromPaths(
			[]string{"lib/env.zsh", "src/app.py", "infra/terragrunt.hcl", "infra/stack.tofutest.hcl"},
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
		for _, wantDom := range []string{"devops", "testing", "systems-cli", "backend"} {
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

	t.Run("simplify_parity", func(t *testing.T) {
		type simpFixture struct {
			pathA       string
			srcA        string
			pathB       string
			srcB        string
			wantHotspot string
			wantUnused  string
			wantRules   []string
		}

		allRedRules := []string{
			simplify.RuleRedundantBoolReturn,
			simplify.RuleIdenticalIfElseBranch,
			simplify.RuleEmptyPassthroughWrapper,
		}

		cClone := `int calc_block(int a, int b, int c) {
    int total = 0;
    for (int i = 0; i < a; i++) {
        if (i < b) {
            total += i * 2;
        } else {
            total += i + c;
        }
        if (total > 1000) {
            return total;
        }
    }
    return total;
}
`
		fixtures := map[string]simpFixture{
			"Python": {
				pathA: "src/a.py",
				srcA: `def calc_block(items, limit):
    total = 0
    for idx, val in enumerate(items):
        if val < 0:
            return 0
        if val > limit:
            total = total + limit
        else:
            total = total + val
        if total > 1000:
            return total
    return total

def deep_py(a, b, c, d, e):
    if a:
        if b:
            if c:
                if d:
                    if e:
                        return 1
    return 0

def _orphan_py(x):
    return x + 1

def _wrap_py(a, b):
    return real_py(a, b)

def red_py(x):
    if x > 0:
        return True
    else:
        return False

def same_py(x):
    if x > 0:
        return x + 1
    else:
        return x + 1
`,
				pathB: "src/b.py",
				srcB: `def calc_block(items, limit):
    total = 0
    for idx, val in enumerate(items):
        if val < 0:
            return 0
        if val > limit:
            total = total + limit
        else:
            total = total + val
        if total > 1000:
            return total
    return total
`,
				wantHotspot: "deep_py",
				wantUnused:  "_orphan_py",
				wantRules:   allRedRules,
			},
			"JS/TS/TSX": {
				pathA: "src/a.ts",
				srcA: `export function calcBlock(items: number[], limit: number): number {
  let total = 0;
  for (let i = 0; i < items.length; i++) {
    const v = items[i];
    if (v < 0) {
      return 0;
    }
    if (v > limit) {
      total += limit;
    } else {
      total += v;
    }
    if (total > 1000) {
      return total;
    }
  }
  return total;
}

export function deepTs(a: number, b: number, c: number, d: number, e: number): number {
  if (a > 0) { if (b > 0) { if (c > 0) { if (d > 0) { if (e > 0) { return 1; } } } } }
  return 0;
}

function orphanTs(x: number): number { return x + 1; }
function wrapTs(a: number, b: number): number { return realTs(a, b); }
export function redTs(x: number): boolean { if (x > 0) { return true; } else { return false; } }
export function sameTs(x: number): number { if (x > 0) { return x + 1; } else { return x + 1; } }
`,
				pathB: "src/b.ts",
				srcB: `export function calcBlock(items: number[], limit: number): number {
  let total = 0;
  for (let i = 0; i < items.length; i++) {
    const v = items[i];
    if (v < 0) {
      return 0;
    }
    if (v > limit) {
      total += limit;
    } else {
      total += v;
    }
    if (total > 1000) {
      return total;
    }
  }
  return total;
}
`,
				wantHotspot: "deepTs",
				wantUnused:  "orphanTs",
				wantRules:   allRedRules,
			},
			"Go": {
				pathA: "pkg/a.go",
				srcA: `package p

func CalcBlock(items []int, limit int) int {
	total := 0
	for i := 0; i < len(items); i++ {
		v := items[i]
		if v < 0 {
			return 0
		}
		if v > limit {
			total += limit
		} else {
			total += v
		}
		if total > 1000 {
			return total
		}
	}
	return total
}

func deepGo(a, b, c, d, e int) int {
	if a > 0 { if b > 0 { if c > 0 { if d > 0 { if e > 0 { return 1 } } } } }
	return 0
}

func orphanGo(x int) int { return x + 1 }
func wrapGo(a, b int) int { return RealGo(a, b) }
func RedGo(x int) bool { if x > 0 { return true } else { return false } }
func SameGo(x int) int { if x > 0 { return x + 1 } else { return x + 1 } }
`,
				pathB: "pkg/b.go",
				srcB: `package p

func CalcBlockB(items []int, limit int) int {
	total := 0
	for i := 0; i < len(items); i++ {
		v := items[i]
		if v < 0 {
			return 0
		}
		if v > limit {
			total += limit
		} else {
			total += v
		}
		if total > 1000 {
			return total
		}
	}
	return total
}
`,
				wantHotspot: "deepGo",
				wantUnused:  "orphanGo",
				wantRules:   allRedRules,
			},
			"Rust": {
				pathA: "src/a.rs",
				srcA: `pub fn calc_block(items: &[i32], limit: i32) -> i32 {
    let mut total = 0;
    for &v in items {
        if v < 0 {
            return 0;
        }
        if v > limit {
            total += limit;
        } else {
            total += v;
        }
        if total > 1000 {
            return total;
        }
    }
    total
}

pub fn deep_rs(a: i32, b: i32, c: i32, d: i32, e: i32) -> i32 {
    if a > 0 { if b > 0 { if c > 0 { if d > 0 { if e > 0 { return 1; } } } } }
    0
}

fn orphan_rs(x: i32) -> i32 { x + 1 }
fn wrap_rs(a: i32, b: i32) -> i32 { real_rs(a, b) }
pub fn red_rs(x: i32) -> bool { if x > 0 { return true; } else { return false; } }
pub fn same_rs(x: i32) -> i32 { if x > 0 { return x + 1; } else { return x + 1; } }
`,
				pathB: "src/b.rs",
				srcB: `pub fn calc_block(items: &[i32], limit: i32) -> i32 {
    let mut total = 0;
    for &v in items {
        if v < 0 {
            return 0;
        }
        if v > limit {
            total += limit;
        } else {
            total += v;
        }
        if total > 1000 {
            return total;
        }
    }
    total
}
`,
				wantHotspot: "deep_rs",
				wantUnused:  "orphan_rs",
				wantRules:   allRedRules,
			},
			"Java": {
				pathA: "src/A.java",
				srcA: `class A {
    int calcBlock(int a, int b, int c) {
        int total = 0;
        for (int i = 0; i < a; i++) {
            if (i < b) {
                total += i * 2;
            } else {
                total += i + c;
            }
            if (total > 1000) {
                return total;
            }
        }
        return total;
    }
    int deepJava(int a, int b, int c, int d, int e) {
        if (a > 0) { if (b > 0) { if (c > 0) { if (d > 0) { if (e > 0) { return 1; } } } } }
        return 0;
    }
    private int orphanJava(int x) { return x + 1; }
    private int wrapJava(int a, int b) { return realJava(a, b); }
    boolean redJava(int x) { if (x > 0) { return true; } else { return false; } }
    int sameJava(int x) { if (x > 0) { return x + 1; } else { return x + 1; } }
}
`,
				pathB: "src/B.java",
				srcB: `class B {
    int calcBlock(int a, int b, int c) {
        int total = 0;
        for (int i = 0; i < a; i++) {
            if (i < b) {
                total += i * 2;
            } else {
                total += i + c;
            }
            if (total > 1000) {
                return total;
            }
        }
        return total;
    }
}
`,
				wantHotspot: "deepJava",
				wantUnused:  "orphanJava",
				wantRules:   allRedRules,
			},
			"Kotlin": {
				pathA: "src/A.kt",
				srcA: `class A {
    fun calcBlock(a: Int, b: Int, c: Int): Int {
        var total = 0
        for (i in 0 until a) {
            if (i < b) {
                total += i * 2
            } else {
                total += i + c
            }
            if (total > 1000) {
                return total
            }
        }
        return total
    }
    fun deepKt(a: Int, b: Int, c: Int, d: Int, e: Int): Int {
        if (a > 0) { if (b > 0) { if (c > 0) { if (d > 0) { if (e > 0) { return 1 } } } } }
        return 0
    }
    private fun orphanKt(x: Int): Int { return x + 1 }
    private fun wrapKt(a: Int, b: Int): Int { return realKt(a, b) }
    fun redKt(x: Int): Boolean { if (x > 0) { return true } else { return false } }
    fun sameKt(x: Int): Int { if (x > 0) { return x + 1 } else { return x + 1 } }
}
`,
				pathB: "src/B.kt",
				srcB: `class B {
    fun calcBlock(a: Int, b: Int, c: Int): Int {
        var total = 0
        for (i in 0 until a) {
            if (i < b) {
                total += i * 2
            } else {
                total += i + c
            }
            if (total > 1000) {
                return total
            }
        }
        return total
    }
}
`,
				wantHotspot: "deepKt",
				wantUnused:  "orphanKt",
				wantRules:   allRedRules,
			},
			"C#": {
				pathA: "src/A.cs",
				srcA: `class A {
    int CalcBlock(int a, int b, int c) {
        int total = 0;
        for (int i = 0; i < a; i++) {
            if (i < b) {
                total += i * 2;
            } else {
                total += i + c;
            }
            if (total > 1000) {
                return total;
            }
        }
        return total;
    }
    int DeepCs(int a, int b, int c, int d, int e) {
        if (a > 0) { if (b > 0) { if (c > 0) { if (d > 0) { if (e > 0) { return 1; } } } } }
        return 0;
    }
    private int OrphanCs(int x) { return x + 1; }
    private int WrapCs(int a, int b) { return RealCs(a, b); }
    bool RedCs(int x) { if (x > 0) { return true; } else { return false; } }
    int SameCs(int x) { if (x > 0) { return x + 1; } else { return x + 1; } }
}
`,
				pathB: "src/B.cs",
				srcB: `class B {
    int CalcBlock(int a, int b, int c) {
        int total = 0;
        for (int i = 0; i < a; i++) {
            if (i < b) {
                total += i * 2;
            } else {
                total += i + c;
            }
            if (total > 1000) {
                return total;
            }
        }
        return total;
    }
}
`,
				wantHotspot: "DeepCs",
				wantUnused:  "OrphanCs",
				wantRules:   allRedRules,
			},
			"Swift": {
				pathA: "src/A.swift",
				srcA: `struct A {
    func calcBlock(_ a: Int, _ b: Int, _ c: Int) -> Int {
        var total = 0
        for i in 0..<a {
            if i < b {
                total += i * 2
            } else {
                total += i + c
            }
            if total > 1000 {
                return total
            }
        }
        return total
    }
    func deepSwift(_ a: Int, _ b: Int, _ c: Int, _ d: Int, _ e: Int) -> Int {
        if a > 0 { if b > 0 { if c > 0 { if d > 0 { if e > 0 { return 1 } } } } }
        return 0
    }
    private func orphanSwift(_ x: Int) -> Int { return x + 1 }
    private func wrapSwift(a: Int, b: Int) -> Int { return realSwift(a, b) }
    func redSwift(_ x: Int) -> Bool { if x > 0 { return true } else { return false } }
    func sameSwift(_ x: Int) -> Int { if x > 0 { return x + 1 } else { return x + 1 } }
}
`,
				pathB: "src/B.swift",
				srcB: `struct B {
    func calcBlock(_ a: Int, _ b: Int, _ c: Int) -> Int {
        var total = 0
        for i in 0..<a {
            if i < b {
                total += i * 2
            } else {
                total += i + c
            }
            if total > 1000 {
                return total
            }
        }
        return total
    }
}
`,
				wantHotspot: "deepSwift",
				wantUnused:  "orphanSwift",
				wantRules:   allRedRules,
			},
			"PHP": {
				pathA: "src/a.php",
				srcA: `<?php
class A {
    public function calcBlock($a, $b, $c) {
        $total = 0;
        for ($i = 0; $i < $a; $i++) {
            if ($i < $b) {
                $total += $i * 2;
            } else {
                $total += $i + $c;
            }
            if ($total > 1000) {
                return $total;
            }
        }
        return $total;
    }
    public function deepPhp($a, $b, $c, $d, $e) {
        if ($a > 0) { if ($b > 0) { if ($c > 0) { if ($d > 0) { if ($e > 0) { return 1; } } } } }
        return 0;
    }
    private function orphanPhp($x) { return $x + 1; }
    private function wrapPhp($a, $b) { return realPhp($a, $b); }
    public function redPhp($x) { if ($x > 0) { return true; } else { return false; } }
    public function samePhp($x) { if ($x > 0) { return $x + 1; } else { return $x + 1; } }
}
`,
				pathB: "src/b.php",
				srcB: `<?php
class B {
    public function calcBlock($a, $b, $c) {
        $total = 0;
        for ($i = 0; $i < $a; $i++) {
            if ($i < $b) {
                $total += $i * 2;
            } else {
                $total += $i + $c;
            }
            if ($total > 1000) {
                return $total;
            }
        }
        return $total;
    }
}
`,
				wantHotspot: "deepPhp",
				wantUnused:  "orphanPhp",
				wantRules:   allRedRules,
			},
			"Zig": {
				pathA: "src/a.zig",
				srcA: `pub fn calcBlock(a: i32, b: i32, c: i32) i32 {
    var total: i32 = 0;
    var i: i32 = 0;
    while (i < a) : (i += 1) {
        if (i < b) {
            total += i * 2;
        } else {
            total += i + c;
        }
        if (total > 1000) {
            return total;
        }
    }
    return total;
}

pub fn deepZig(a: i32, b: i32, c: i32, d: i32, e: i32) i32 {
    if (a > 0) { if (b > 0) { if (c > 0) { if (d > 0) { if (e > 0) { return 1; } } } } }
    return 0;
}

fn orphanZig(x: i32) i32 { return x + 1; }
fn wrapZig(a: i32, b: i32) i32 { return realZig(a, b); }
pub fn redZig(x: i32) bool { if (x > 0) { return true; } else { return false; } }
pub fn sameZig(x: i32) i32 { if (x > 0) { return x + 1; } else { return x + 1; } }
`,
				pathB: "src/b.zig",
				srcB: `pub fn calcBlock(a: i32, b: i32, c: i32) i32 {
    var total: i32 = 0;
    var i: i32 = 0;
    while (i < a) : (i += 1) {
        if (i < b) {
            total += i * 2;
        } else {
            total += i + c;
        }
        if (total > 1000) {
            return total;
        }
    }
    return total;
}
`,
				wantHotspot: "deepZig",
				wantUnused:  "orphanZig",
				wantRules:   allRedRules,
			},
			"C/C++": {
				pathA: "src/a.cpp",
				srcA: cClone + `
int deepCpp(int a, int b, int c, int d, int e) {
    if (a > 0) { if (b > 0) { if (c > 0) { if (d > 0) { if (e > 0) { return 1; } } } } }
    return 0;
}
static int orphanCpp(int x) { return x + 1; }
static int wrapCpp(int a, int b) { return realCpp(a, b); }
bool redCpp(int x) { if (x > 0) { return true; } else { return false; } }
int sameCpp(int x) { if (x > 0) { return x + 1; } else { return x + 1; } }
`,
				pathB:       "src/b.cpp",
				srcB:        cClone,
				wantHotspot: "deepCpp",
				wantUnused:  "orphanCpp",
				wantRules:   allRedRules,
			},
			"Dart": {
				pathA: "lib/a.dart",
				srcA: cClone + `
int deepDart(int a, int b, int c, int d, int e) {
  if (a > 0) { if (b > 0) { if (c > 0) { if (d > 0) { if (e > 0) { return 1; } } } } }
  return 0;
}
int _orphanDart(int x) { return x + 1; }
int _wrapDart(int a, int b) { return realDart(a, b); }
bool redDart(int x) { if (x > 0) { return true; } else { return false; } }
int sameDart(int x) { if (x > 0) { return x + 1; } else { return x + 1; } }
`,
				pathB:       "lib/b.dart",
				srcB:        cClone,
				wantHotspot: "deepDart",
				wantUnused:  "_orphanDart",
				wantRules:   allRedRules,
			},
			"Gleam": {
				pathA: "src/a.gleam",
				srcA: `pub fn calc_block(a, b, c) {
  case a > 0 {
    True -> {
      let x = a + b
      let y = x * 2
      case y > c {
        True -> y + c
        False -> y - c
      }
    }
    False -> 0
  }
}

pub fn deep_gleam(a, b, c, d, e) {
  case a {
    True -> case b {
      True -> case c {
        True -> case d {
          True -> case e {
            True -> 1
            False -> 0
          }
          False -> 0
        }
        False -> 0
      }
      False -> 0
    }
    False -> 0
  }
}

fn orphan_gleam(x: Int) -> Int { x + 1 }
fn wrap_gleam(a: Int, b: Int) -> Int { real_gleam(a, b) }
`,
				pathB: "src/b.gleam",
				srcB: `pub fn calc_block(a, b, c) {
  case a > 0 {
    True -> {
      let x = a + b
      let y = x * 2
      case y > c {
        True -> y + c
        False -> y - c
      }
    }
    False -> 0
  }
}
`,
				wantHotspot: "deep_gleam",
				wantUnused:  "orphan_gleam",
				wantRules:   []string{simplify.RuleEmptyPassthroughWrapper},
			},
			"Elixir": {
				pathA: "lib/a.ex",
				srcA: `defmodule A do
  def calc_block(a, b, c) do
    total = a + b
    if total > c do
      val = total * 2
      if val > 100 do
        val + c
      else
        val - c
      end
    else
      total
    end
  end

  def deep_ex(a, b, c, d, e) do
    if a do
      if b do
        if c do
          if d do
            if e do
              1
            end
          end
        end
      end
    end
  end

  defp orphan_ex(x) do
    x + 1
  end

  defp wrap_ex(a, b) do
    real_ex(a, b)
  end

  def red_ex(x) do
    if x > 0 do
      true
    else
      false
    end
  end

  def same_ex(x) do
    if x > 0 do
      x + 1
    else
      x + 1
    end
  end
end
`,
				pathB: "lib/b.ex",
				srcB: `defmodule B do
  def calc_block(a, b, c) do
    total = a + b
    if total > c do
      val = total * 2
      if val > 100 do
        val + c
      else
        val - c
      end
    else
      total
    end
  end
end
`,
				wantHotspot: "deep_ex",
				wantUnused:  "orphan_ex",
				wantRules:   allRedRules,
			},
			"Scala": {
				pathA: "src/A.scala",
				srcA: `class A {
  def calcBlock(a: Int, b: Int, c: Int): Int = {
    var total = 0
    for (i <- 0 until a) {
      if (i < b) {
        total += i * 2
      } else {
        total += i + c
      }
      if (total > 1000) {
        return total
      }
    }
    total
  }
  def deepScala(a: Int, b: Int, c: Int, d: Int, e: Int): Int = {
    if (a > 0) { if (b > 0) { if (c > 0) { if (d > 0) { if (e > 0) { return 1 } } } } }
    0
  }
  private def orphanScala(x: Int): Int = { x + 1 }
  private def wrapScala(a: Int, b: Int): Int = { realScala(a, b) }
  def redScala(x: Int): Boolean = { if (x > 0) { return true } else { return false } }
  def sameScala(x: Int): Int = { if (x > 0) { return x + 1 } else { return x + 1 } }
}
`,
				pathB: "src/B.scala",
				srcB: `class B {
  def calcBlock(a: Int, b: Int, c: Int): Int = {
    var total = 0
    for (i <- 0 until a) {
      if (i < b) {
        total += i * 2
      } else {
        total += i + c
      }
      if (total > 1000) {
        return total
      }
    }
    total
  }
}
`,
				wantHotspot: "deepScala",
				wantUnused:  "orphanScala",
				wantRules:   allRedRules,
			},
			"Ruby": {
				pathA: "lib/a.rb",
				srcA: `class A
  def calc_block(items, limit)
    total = 0
    for v in items
      if v < 0
        return 0
      end
      if v > limit
        total += limit
      else
        total += v
      end
      if total > 1000
        return total
      end
    end
    total
  end

  def deep_rb(a, b, c, d, e)
    if a
      if b
        if c
          if d
            if e
              return 1
            end
          end
        end
      end
    end
    0
  end

  def red_rb(x)
    if x > 0
      return true
    else
      return false
    end
  end

  def same_rb(x)
    if x > 0
      return x + 1
    else
      return x + 1
    end
  end

  private

  def orphan_rb(x)
    x + 1
  end

  def wrap_rb(a, b)
    real_rb(a, b)
  end
end
`,
				pathB: "lib/b.rb",
				srcB: `class B
  def calc_block(items, limit)
    total = 0
    for v in items
      if v < 0
        return 0
      end
      if v > limit
        total += limit
      else
        total += v
      end
      if total > 1000
        return total
      end
    end
    total
  end
end
`,
				wantHotspot: "deep_rb",
				wantUnused:  "orphan_rb",
				wantRules:   allRedRules,
			},
			"Lua": {
				pathA: "src/a.lua",
				srcA: `function calc_block(a, b, c)
  local total = 0
  for i = 1, a do
    if i < b then
      total = total + i * 2
    else
      total = total + i + c
    end
    if total > 1000 then
      return total
    end
  end
  return total
end

function deep_lua(a, b, c, d, e)
  if a then
    if b then
      if c then
        if d then
          if e then
            return 1
          end
        end
      end
    end
  end
  return 0
end

local function orphan_lua(x)
  return x + 1
end

local function wrap_lua(a, b)
  return real_lua(a, b)
end

function red_lua(x)
  if x > 0 then
    return true
  else
    return false
  end
end

function same_lua(x)
  if x > 0 then
    return x + 1
  else
    return x + 1
  end
end
`,
				pathB: "src/b.lua",
				srcB: `function calc_block(a, b, c)
  local total = 0
  for i = 1, a do
    if i < b then
      total = total + i * 2
    else
      total = total + i + c
    end
    if total > 1000 then
      return total
    end
  end
  return total
end
`,
				wantHotspot: "deep_lua",
				wantUnused:  "orphan_lua",
				wantRules:   allRedRules,
			},
			"Perl": {
				pathA: "lib/A.pm",
				srcA: `package A;
sub calc_block {
    my ($a, $b, $c) = @_;
    my $total = 0;
    for (my $i = 0; $i < $a; $i++) {
        if ($i < $b) {
            $total += $i * 2;
        } else {
            $total += $i + $c;
        }
        if ($total > 1000) {
            return $total;
        }
    }
    return $total;
}

sub deep_perl {
    my ($a, $b, $c, $d, $e) = @_;
    if ($a) { if ($b) { if ($c) { if ($d) { if ($e) { return 1; } } } } }
    return 0;
}

sub _orphan_perl { my ($x) = @_; return $x + 1; }
sub _wrap_perl { my ($a, $b) = @_; return real_perl($a, $b); }
sub red_perl { my ($x) = @_; if ($x > 0) { return 1; } else { return 0; } }
sub same_perl { my ($x) = @_; if ($x > 0) { return $x + 1; } else { return $x + 1; } }
1;
`,
				pathB: "lib/B.pm",
				srcB: `package B;
sub calc_block {
    my ($a, $b, $c) = @_;
    my $total = 0;
    for (my $i = 0; $i < $a; $i++) {
        if ($i < $b) {
            $total += $i * 2;
        } else {
            $total += $i + $c;
        }
        if ($total > 1000) {
            return $total;
        }
    }
    return $total;
}
1;
`,
				wantHotspot: "deep_perl",
				wantUnused:  "_orphan_perl",
				wantRules:   allRedRules,
			},
			"Bats": {
				pathA: "lib/a.sh",
				srcA: `calc_block() {
  local total=0
  for v in "$@"; do
    if [ "$v" -lt 0 ]; then
      return 1
    fi
    if [ "$v" -gt 10 ]; then
      total=$((total + 10))
    else
      total=$((total + v))
    fi
  done
  echo "$total"
}

deep_sh() {
  if [ "$1" -gt 0 ]; then
    if [ "$2" -gt 0 ]; then
      if [ "$3" -gt 0 ]; then
        if [ "$4" -gt 0 ]; then
          if [ "$5" -gt 0 ]; then
            echo ok
          fi
        fi
      fi
    fi
  fi
}

_orphan_sh() {
  echo "$1"
}

_wrap_sh() {
  real_sh "$@"
}

red_sh() {
  if [ "$1" -gt 0 ]; then
    return 0
  else
    return 1
  fi
}

same_sh() {
  if [ "$1" -gt 0 ]; then
    echo same
  else
    echo same
  fi
}
`,
				pathB: "lib/b.sh",
				srcB: `calc_block() {
  local total=0
  for v in "$@"; do
    if [ "$v" -lt 0 ]; then
      return 1
    fi
    if [ "$v" -gt 10 ]; then
      total=$((total + 10))
    else
      total=$((total + v))
    fi
  done
  echo "$total"
}
`,
				wantHotspot: "deep_sh",
				wantUnused:  "_orphan_sh",
				wantRules:   allRedRules,
			},
			"PowerShell": {
				pathA: "src/A.ps1",
				srcA: `function Calc-Block($a, $b, $c) {
    $total = 0
    for ($i = 0; $i -lt $a; $i++) {
        if ($i -lt $b) {
            $total += $i * 2
        } else {
            $total += $i + $c
        }
        if ($total -gt 1000) {
            return $total
        }
    }
    return $total
}

function Deep-PS($a, $b, $c, $d, $e) {
    if ($a -gt 0) { if ($b -gt 0) { if ($c -gt 0) { if ($d -gt 0) { if ($e -gt 0) { return 1 } } } } }
    return 0
}

function _Orphan-PS($x) { return $x + 1 }
function _Wrap-PS($a, $b) { return Real-PS $a $b }
function Red-PS($x) { if ($x -gt 0) { return $true } else { return $false } }
function Same-PS($x) { if ($x -gt 0) { return $x + 1 } else { return $x + 1 } }
`,
				pathB: "src/B.ps1",
				srcB: `function Calc-Block($a, $b, $c) {
    $total = 0
    for ($i = 0; $i -lt $a; $i++) {
        if ($i -lt $b) {
            $total += $i * 2
        } else {
            $total += $i + $c
        }
        if ($total -gt 1000) {
            return $total
        }
    }
    return $total
}
`,
				wantHotspot: "Deep-PS",
				wantUnused:  "_Orphan-PS",
				wantRules:   allRedRules,
			},
			"R": {
				pathA: "R/a.R",
				srcA: `calc_block <- function(a, b, c) {
  total <- 0
  for (i in seq_len(a)) {
    if (i < b) {
      total <- total + i * 2
    } else {
      total <- total + i + c
    }
    if (total > 1000) {
      return(total)
    }
  }
  return(total)
}

deep_r <- function(a, b, c, d, e) {
  if (a > 0) { if (b > 0) { if (c > 0) { if (d > 0) { if (e > 0) { return(1) } } } } }
  return(0)
}

._orphan_r <- function(x) { return(x + 1) }
._wrap_r <- function(a, b) { return(real_r(a, b)) }
red_r <- function(x) { if (x > 0) { return(TRUE) } else { return(FALSE) } }
same_r <- function(x) { if (x > 0) { return(x + 1) } else { return(x + 1) } }
`,
				pathB: "R/b.R",
				srcB: `calc_block <- function(a, b, c) {
  total <- 0
  for (i in seq_len(a)) {
    if (i < b) {
      total <- total + i * 2
    } else {
      total <- total + i + c
    }
    if (total > 1000) {
      return(total)
    }
  }
  return(total)
}
`,
				wantHotspot: "deep_r",
				wantUnused:  "._orphan_r",
				wantRules:   allRedRules,
			},
			"VB.NET": {
				pathA: "src/A.vb",
				srcA: `Public Class A
    Public Function CalcBlock(a As Integer, b As Integer, c As Integer) As Integer
        Dim total As Integer = 0
        For i As Integer = 0 To a
            If i < b Then
                total += i * 2
            Else
                total += i + c
            End If
            If total > 1000 Then
                Return total
            End If
        Next
        Return total
    End Function

    Public Function DeepVB(a As Integer, b As Integer, c As Integer, d As Integer, e As Integer) As Integer
        If a > 0 Then
            If b > 0 Then
                If c > 0 Then
                    If d > 0 Then
                        If e > 0 Then
                            Return 1
                        End If
                    End If
                End If
            End If
        End If
        Return 0
    End Function

    Private Function OrphanVB(x As Integer) As Integer
        Return x + 1
    End Function

    Private Function WrapVB(a As Integer, b As Integer) As Integer
        Return RealVB(a, b)
    End Function

    Public Function RedVB(x As Integer) As Boolean
        If x > 0 Then
            Return True
        Else
            Return False
        End If
    End Function

    Public Function SameVB(x As Integer) As Integer
        If x > 0 Then
            Return x + 1
        Else
            Return x + 1
        End If
    End Function
End Class
`,
				pathB: "src/B.vb",
				srcB: `Public Class B
    Public Function CalcBlock(a As Integer, b As Integer, c As Integer) As Integer
        Dim total As Integer = 0
        For i As Integer = 0 To a
            If i < b Then
                total += i * 2
            Else
                total += i + c
            End If
            If total > 1000 Then
                Return total
            End If
        Next
        Return total
    End Function
End Class
`,
				wantHotspot: "DeepVB",
				wantUnused:  "OrphanVB",
				wantRules:   allRedRules,
			},
			"SQL": {
				pathA: "db/a.sql",
				srcA: `SELECT u.id, u.email, o.total, o.status
FROM users u
INNER JOIN orders o ON o.user_id = u.id
WHERE o.status = 'paid'
  AND o.total > 100
  AND u.active = 1
GROUP BY u.id, u.email, o.total, o.status
HAVING COUNT(o.id) > 2
ORDER BY o.total DESC
LIMIT 50;
`,
				pathB: "db/b.sql",
				srcB: `SELECT u.id, u.email, o.total, o.status
FROM users u
INNER JOIN orders o ON o.user_id = u.id
WHERE o.status = 'paid'
  AND o.total > 100
  AND u.active = 1
GROUP BY u.id, u.email, o.total, o.status
HAVING COUNT(o.id) > 2
ORDER BY o.total DESC
LIMIT 50;
`,
			},
			"COBOL": {
				pathA: "src/A.cbl",
				srcA: `       IDENTIFICATION DIVISION.
       PROGRAM-ID. PAYROLL-A.
       PROCEDURE DIVISION.
       CALC-TAX.
           IF WS-A > 0
               IF WS-B > 0
                   IF WS-C > 0
                       IF WS-D > 0
                           IF WS-E > 0
                               ADD 1 TO WS-TOTAL
                               COMPUTE WS-OUT = WS-TOTAL * 2
                               DISPLAY WS-OUT
                           END-IF
                       END-IF
                   END-IF
               END-IF
           END-IF
           STOP RUN.
`,
				pathB: "src/B.cbl",
				srcB: `       IDENTIFICATION DIVISION.
       PROGRAM-ID. PAYROLL-B.
       PROCEDURE DIVISION.
       CALC-TAX.
           IF WS-A > 0
               IF WS-B > 0
                   IF WS-C > 0
                       IF WS-D > 0
                           IF WS-E > 0
                               ADD 1 TO WS-TOTAL
                               COMPUTE WS-OUT = WS-TOTAL * 2
                               DISPLAY WS-OUT
                           END-IF
                       END-IF
                   END-IF
               END-IF
           END-IF
           STOP RUN.
`,
				wantHotspot: "CALC-TAX",
			},
			"Terraform/OpenTofu": {
				pathA: "infra/a.tf",
				srcA: `locals {
  bucket_name = format("%s-%s-audit", var.env, var.service)
  common_tags = merge(var.base_tags, {
    env     = var.env
    service = var.service
    tier    = "core"
    owner   = "platform"
    region  = var.region
  })
}

resource "aws_s3_bucket" "logs" {
  bucket = local.bucket_name
  tags   = local.common_tags
}
`,
				pathB: "infra/b.tf",
				srcB: `locals {
  bucket_name = format("%s-%s-audit", var.env, var.service)
  common_tags = merge(var.base_tags, {
    env     = var.env
    service = var.service
    tier    = "core"
    owner   = "platform"
    region  = var.region
  })
}

resource "aws_s3_bucket" "logs" {
  bucket = local.bucket_name
  tags   = local.common_tags
}
`,
			},
			"OPA/Rego": {
				pathA: "policy/a.rego",
				srcA: `package authz
import rego.v1

allow if {
  input.method == "GET"
  input.user.active == true
  input.user.role == "admin"
  input.resource.tenant == input.user.tenant
  input.resource.archived == false
  count(input.scopes) > 0
  input.request.tls == true
}

deep_rego(xs) if {
  every a in xs {
    every b in a {
      every c in b {
        every d in c {
          every e in d {
            e > 0
          }
        }
      }
    }
  }
}

_orphan_rego(x) if {
  x > 0
}
`,
				pathB: "policy/b.rego",
				srcB: `package authz_b
import rego.v1

allow if {
  input.method == "GET"
  input.user.active == true
  input.user.role == "admin"
  input.resource.tenant == input.user.tenant
  input.resource.archived == false
  count(input.scopes) > 0
  input.request.tls == true
}
`,
				wantHotspot: "deep_rego",
				wantUnused:  "_orphan_rego",
			},
			"Helm": {
				pathA: "charts/a.tpl",
				srcA: `{{- define "app.env" -}}
{{- $env := (default "prod" .Values.env) }}
{{- $region := (default "us" .Values.region) }}
{{- $tier := (default "core" .Values.tier) }}
{{- if (eq $env "prod") }}
{{- $replicas := (default 3 .Values.replicas) }}
{{- if (gt $replicas 1) }}
{{- $mode := (printf "%s-%s-%s" $env $region $tier) }}
- name: MODE
  value: {{ $mode | quote }}
{{- else }}
{{- $mode := (printf "%s-single" $env) }}
- name: MODE
  value: {{ $mode | quote }}
{{- end }}
{{- end }}
{{- end -}}
`,
				pathB: "charts/b.tpl",
				srcB: `{{- define "app.env" -}}
{{- $env := (default "prod" .Values.env) }}
{{- $region := (default "us" .Values.region) }}
{{- $tier := (default "core" .Values.tier) }}
{{- if (eq $env "prod") }}
{{- $replicas := (default 3 .Values.replicas) }}
{{- if (gt $replicas 1) }}
{{- $mode := (printf "%s-%s-%s" $env $region $tier) }}
- name: MODE
  value: {{ $mode | quote }}
{{- else }}
{{- $mode := (printf "%s-single" $env) }}
- name: MODE
  value: {{ $mode | quote }}
{{- end }}
{{- end }}
{{- end -}}
`,
			},
			// Companion formats
			"Web Markup & Components": {
				pathA: "web/a.html",
				srcA: `<section class="card" id="summary-card" data-env="prod" data-tier="core">
  <header class="card-header" role="banner">
    <h2 class="title" data-testid="card-title">Summary Report</h2>
    <span class="badge" data-state="ready" aria-live="polite">OK</span>
  </header>
  <div class="card-body" data-section="details">
    <p class="desc" data-kind="info">Status details for active account</p>
    <input type="text" name="filter" value="" placeholder="Search items" />
    <button type="button" class="btn-primary" data-action="submit">Confirm</button>
    <button type="button" class="btn-secondary" data-action="cancel">Cancel</button>
  </div>
</section>
`,
				pathB: "web/b.html",
				srcB: `<section class="card" id="summary-card" data-env="prod" data-tier="core">
  <header class="card-header" role="banner">
    <h2 class="title" data-testid="card-title">Summary Report</h2>
    <span class="badge" data-state="ready" aria-live="polite">OK</span>
  </header>
  <div class="card-body" data-section="details">
    <p class="desc" data-kind="info">Status details for active account</p>
    <input type="text" name="filter" value="" placeholder="Search items" />
    <button type="button" class="btn-primary" data-action="submit">Confirm</button>
    <button type="button" class="btn-secondary" data-action="cancel">Cancel</button>
  </div>
</section>
`,
			},
			"Web Stylesheets": {
				pathA: "styles/a.scss",
				srcA: `@mixin card-layout($mode, $pad) {
  @if $mode == "wide" {
    width: calc(100% - $pad);
    padding: var(--card-pad);
  } @else {
    width: min(100%, 480px);
    padding: calc($pad / 2);
  }
  @if $pad > 8px {
    margin: auto;
    border-radius: var(--radius-md);
  }
}
`,
				pathB: "styles/b.scss",
				srcB: `@mixin card-layout($mode, $pad) {
  @if $mode == "wide" {
    width: calc(100% - $pad);
    padding: var(--card-pad);
  } @else {
    width: min(100%, 480px);
    padding: calc($pad / 2);
  }
  @if $pad > 8px {
    margin: auto;
    border-radius: var(--radius-md);
  }
}
`,
			},
			"GDScript": {
				pathA: "game/a.gd",
				srcA: `func calc_block(items, limit):
	var total = 0
	for val in items:
		if val < 0:
			return 0
		if val > limit:
			total = total + limit
		else:
			total = total + val
		if total > 1000:
			return total
	return total

func deep_gd(a, b, c, d, e):
	if a:
		if b:
			if c:
				if d:
					if e:
						return 1
	return 0

func _orphan_gd(x):
	return x + 1

func _wrap_gd(a, b):
	return real_gd(a, b)

func red_gd(x):
	if x > 0:
		return true
	else:
		return false

func same_gd(x):
	if x > 0:
		return x + 1
	else:
		return x + 1
`,
				pathB: "game/b.gd",
				srcB: `func calc_block(items, limit):
	var total = 0
	for val in items:
		if val < 0:
			return 0
		if val > limit:
			total = total + limit
		else:
			total = total + val
		if total > 1000:
			return total
	return total
`,
				wantHotspot: "deep_gd",
				wantUnused:  "_orphan_gd",
				wantRules:   allRedRules,
			},
			"Game Engine & Shaders": {
				pathA: "shaders/a.glsl",
				srcA: `float calc_block(int a, int b, float c) {
    float total = 0.0;
    for (int i = 0; i < a; i++) {
        if (i < b) {
            total += float(i) * 2.0;
        } else {
            total += float(i) + c;
        }
        if (total > 1000.0) {
            return total;
        }
    }
    return total;
}

float deep_glsl(int a, int b, int c, int d, int e) {
    if (a > 0) { if (b > 0) { if (c > 0) { if (d > 0) { if (e > 0) { return 1.0; } } } } }
    return 0.0;
}

bool red_glsl(int x) { if (x > 0) { return true; } else { return false; } }
float same_glsl(float x) { if (x > 0.0) { return x + 1.0; } else { return x + 1.0; } }
`,
				pathB: "shaders/b.glsl",
				srcB: `float calc_block(int a, int b, float c) {
    float total = 0.0;
    for (int i = 0; i < a; i++) {
        if (i < b) {
            total += float(i) * 2.0;
        } else {
            total += float(i) + c;
        }
        if (total > 1000.0) {
            return total;
        }
    }
    return total;
}
`,
				wantHotspot: "deep_glsl",
				wantRules:   []string{simplify.RuleRedundantBoolReturn, simplify.RuleIdenticalIfElseBranch},
			},
			"Desktop UI": {
				pathA: "ui/a.qml",
				srcA: `Item {
    id: panelCard
    width: 320
    height: 240
    function computeLayout(availWidth, availHeight) {
        var margin = 16
        if (availWidth > 640) {
            return Math.min(availWidth - margin * 2, 480)
        } else {
            return Math.max(availWidth - margin, 200)
        }
    }
}
`,
				pathB: "ui/b.qml",
				srcB: `Item {
    id: panelCard
    width: 320
    height: 240
    function computeLayout(availWidth, availHeight) {
        var margin = 16
        if (availWidth > 640) {
            return Math.min(availWidth - margin * 2, 480)
        } else {
            return Math.max(availWidth - margin, 200)
        }
    }
}
`,
			},
		}

		baseDir := t.TempDir()
		allCaps := make([]simplify.SimplifyLanguageCapability, 0, len(simplify.SimplifyLanguageRegistry)+len(simplify.SimplifyCompanionRegistry))
		allCaps = append(allCaps, simplify.SimplifyLanguageRegistry...)
		allCaps = append(allCaps, simplify.SimplifyCompanionRegistry...)

		for idx, cap := range allCaps {
			if cap.ClonesStatus != prescreens.LanguageSupported {
				continue
			}
			fx, ok := fixtures[cap.Name]
			if !ok {
				t.Fatalf("missing simplify_parity fixture for %q", cap.Name)
			}
			repoDir := filepath.Join(baseDir, fmt.Sprintf("s%02d", idx))
			for _, f := range [][2]string{{fx.pathA, fx.srcA}, {fx.pathB, fx.srcB}} {
				full := filepath.Join(repoDir, filepath.FromSlash(f[0]))
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(f[1]), 0o644); err != nil {
					t.Fatal(err)
				}
			}

			rep, err := simplify.Analyze(repoDir, simplify.Options{
				ScopeKind: simplify.ScopeBaseline,
				MinLines:  8,
				MinTokens: 30,
			})
			if err != nil {
				t.Fatalf("simplify.Analyze(%s): %v", cap.Name, err)
			}

			if len(rep.CloneClusters) == 0 {
				t.Errorf("simplify(%s): expected >=1 CloneCluster, got 0", cap.Name)
			}

			if cap.ComplexityStatus == prescreens.LanguageSupported {
				found := false
				for _, h := range rep.ComplexityHotspots {
					if h.Symbol == fx.wantHotspot {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("simplify(%s): missing ComplexityHotspot %q; got %+v", cap.Name, fx.wantHotspot, rep.ComplexityHotspots)
				}
			}

			if cap.UnusedStatus == prescreens.LanguageSupported {
				found := false
				for _, u := range rep.UnusedHelperCandidates {
					if u.Symbol == fx.wantUnused {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("simplify(%s): missing UnusedHelperCandidate %q; got %+v", cap.Name, fx.wantUnused, rep.UnusedHelperCandidates)
				}
			}

			if cap.RedundancyStatus == prescreens.LanguageSupported {
				gotRules := make(map[string]bool, len(rep.RedundancyPatterns))
				for _, p := range rep.RedundancyPatterns {
					gotRules[p.RuleID] = true
				}
				for _, wantRule := range fx.wantRules {
					if !gotRules[wantRule] {
						t.Errorf("simplify(%s): missing RedundancyPattern rule %q; got %+v", cap.Name, wantRule, rep.RedundancyPatterns)
					}
				}
			}
		}
	})
}
