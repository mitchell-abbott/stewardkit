package prescreens

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/testutil"
)

const sampleGoHelperA = `package calc

func ComputeInvoiceTotal(prices []int, discountPct int, taxRate int) int {
	subtotal := 0
	for _, price := range prices {
		if price > 0 {
			subtotal += price
		}
	}
	if discountPct > 0 && discountPct < 100 {
		subtotal = subtotal - (subtotal*discountPct)/100
	}
	tax := (subtotal * taxRate) / 100
	return subtotal + tax
}
`

const sampleGoHelperACommented = `package calc

// ComputeInvoiceTotal mirrors the invoice pricing formula with extra comments.
func ComputeInvoiceTotal(prices []int, discountPct int, taxRate int) int {
	/* accumulate positive line items */
	subtotal := 0
	for _, price := range prices {
		if price > 0 {
			subtotal += price
		}
	}
	// apply percentage discount when valid
	if discountPct > 0 && discountPct < 100 {
		subtotal = subtotal - (subtotal*discountPct)/100
	}
	tax := (subtotal * taxRate) / 100
	return subtotal + tax
}
`

const sampleGoHelperRenamed = `package billing

func EvaluateOrderAmount(amounts []int, rebateRate int, levyPct int) int {
	runningSum := 0
	for _, unitCost := range amounts {
		if unitCost > 0 {
			runningSum += unitCost
		}
	}
	if rebateRate > 0 && rebateRate < 100 {
		runningSum = runningSum - (runningSum*rebateRate)/100
	}
	levy := (runningSum * levyPct) / 100
	return runningSum + levy
}
`

func TestDedupType1ExactClonesSameFileDiffVsDiffAndDiffVsRepo(t *testing.T) {
	t.Parallel()

	t.Run("diff_vs_existing_repo_exact_ignoring_comments", func(t *testing.T) {
		repo := t.TempDir()
		writeTestFile(t, filepath.Join(repo, "internal", "calc", "existing.go"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(repo, "internal", "calc", "added.go"), sampleGoHelperACommented)

		diff := buildAddedDiff("internal/calc/added.go", sampleGoHelperACommented)
		hits := ScanDiffDedup(repo, diff, "", false, DedupConfig{})
		if len(hits) != 1 {
			t.Fatalf("expected 1 exact clone finding, got %d: %+v", len(hits), hits)
		}
		h := hits[0]
		if h.Category != CategoryDedup || h.RuleID != DedupRuleType1Exact || h.Severity != SeverityWarn {
			t.Fatalf("unexpected finding metadata: %+v", h)
		}
		if h.Path != "internal/calc/added.go" || h.Line == nil || *h.Line < 1 {
			t.Fatalf("finding should anchor on diff file internal/calc/added.go, got %+v", h)
		}
		if !strings.Contains(h.Summary, "Type-1 exact duplicate") || !strings.Contains(h.Summary, "internal/calc/existing.go:") {
			t.Fatalf("summary missing expected Type-1 target info: %q", h.Summary)
		}
	})

	t.Run("diff_vs_diff_coalesced_to_single_finding", func(t *testing.T) {
		repo := t.TempDir()
		writeTestFile(t, filepath.Join(repo, "internal", "alpha", "a.go"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(repo, "internal", "beta", "b.go"), sampleGoHelperA)

		diff := buildAddedDiff("internal/alpha/a.go", sampleGoHelperA) +
			buildAddedDiff("internal/beta/b.go", sampleGoHelperA)
		hits := ScanDiffDedup(repo, diff, "", false, DedupConfig{})
		if len(hits) != 1 {
			t.Fatalf("expected mirror diff-vs-diff pair coalesced to 1 finding, got %d: %+v", len(hits), hits)
		}
		if hits[0].RuleID != DedupRuleType1Exact {
			t.Fatalf("expected %s, got %+v", DedupRuleType1Exact, hits[0])
		}
		if !strings.Contains(hits[0].Summary, "internal/beta/b.go:") {
			t.Fatalf("expected summary to reference peer file internal/beta/b.go, got %q", hits[0].Summary)
		}
	})

	t.Run("same_file_non_overlapping_exact_clone", func(t *testing.T) {
		repo := t.TempDir()
		fnBody := strings.TrimPrefix(sampleGoHelperA, "package calc\n\n")
		combined := "package calc\n\n" + fnBody + "\n// second copy\n" + fnBody
		writeTestFile(t, filepath.Join(repo, "internal", "calc", "same.go"), combined)

		// Simulate only the second copy being added in the diff.
		lines := strings.Split(strings.TrimSuffix(combined, "\n"), "\n")
		startAdded := len(strings.Split(strings.TrimSuffix(sampleGoHelperA, "\n"), "\n")) + 1
		var diffBuilder strings.Builder
		diffBuilder.WriteString("diff --git a/internal/calc/same.go b/internal/calc/same.go\n")
		diffBuilder.WriteString("--- a/internal/calc/same.go\n+++ b/internal/calc/same.go\n")
		diffBuilder.WriteString("@@ -1,1 +" + itoa(startAdded) + "," + itoa(len(lines)-startAdded+1) + " @@\n")
		for ln := startAdded; ln <= len(lines); ln++ {
			diffBuilder.WriteByte('+')
			diffBuilder.WriteString(lines[ln-1])
			diffBuilder.WriteByte('\n')
		}

		hits := ScanDiffDedup(repo, diffBuilder.String(), "", false, DedupConfig{})
		if len(hits) != 1 {
			t.Fatalf("expected 1 same-file clone finding, got %d: %+v", len(hits), hits)
		}
		if hits[0].RuleID != DedupRuleType1Exact || hits[0].Line == nil || *hits[0].Line < startAdded {
			t.Fatalf("expected same-file finding anchored on added copy (>= line %d), got %+v", startAdded, hits[0])
		}
		if !strings.Contains(hits[0].Summary, "internal/calc/same.go:") {
			t.Fatalf("expected summary pointing to earlier span in same file, got %q", hits[0].Summary)
		}
	})

	t.Run("case_variant_priority_path_never_double_loads_or_self_clones", func(t *testing.T) {
		repo := t.TempDir()
		writeTestFile(t, filepath.Join(repo, "internal", "calc", "added.go"), sampleGoHelperA)

		// Case-variant priority path in diff must never double-load or emit a self-clone.
		diffUpper := buildAddedDiff("Internal/Calc/Added.go", sampleGoHelperA)
		if hits := ScanDiffDedup(repo, diffUpper, "", true, DedupConfig{}); len(hits) != 0 {
			t.Fatalf("case-variant priority path (caseInsensitive=true) emitted self-clone: %+v", hits)
		}
		if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
			if hits := ScanDiffDedup(repo, diffUpper, "", false, DedupConfig{}); len(hits) != 0 {
				t.Fatalf("case-variant priority path (os.SameFile) emitted self-clone: %+v", hits)
			}
		}

		// Adding a real peer file detects exactly 1 clone against existing.go, never self.
		writeTestFile(t, filepath.Join(repo, "internal", "calc", "existing.go"), sampleGoHelperA)
		hits := ScanDiffDedup(repo, diffUpper, "", true, DedupConfig{})
		if len(hits) != 1 || !strings.Contains(hits[0].Summary, "internal/calc/existing.go:") {
			t.Fatalf("expected 1 clone referencing internal/calc/existing.go, got %+v", hits)
		}
	})

	t.Run("case_insensitive_lookup_merges_collisions_in_o1", func(t *testing.T) {
		addedByPath := map[string]map[int]bool{
			"Src/Foo.go": {1: true, 2: true},
			"src/foo.go": {10: true, 11: true},
			"src/bar.go": {5: true},
		}
		lower := buildLowerAddedByPath(addedByPath)
		merged := lookupAddedLinesForFile("SRC/FOO.GO", addedByPath, lower, true)
		if len(merged) != 4 || !merged[1] || !merged[2] || !merged[10] || !merged[11] {
			t.Fatalf("expected merged 4 lines for case-colliding path, got %v", merged)
		}
		// Original maps must not be mutated.
		if len(addedByPath["Src/Foo.go"]) != 2 || len(addedByPath["src/foo.go"]) != 2 {
			t.Fatalf("buildLowerAddedByPath mutated source addedByPath maps: %v", addedByPath)
		}
		if exact := lookupAddedLinesForFile("SRC/FOO.GO", addedByPath, lower, false); exact != nil {
			t.Fatalf("case-sensitive lookup should return nil for mismatched case, got %v", exact)
		}
	})

	t.Run("clone_after_degenerate_prefix_recovered_by_bidirectional_extension", func(t *testing.T) {
		repo := t.TempDir()
		var prefix strings.Builder
		prefix.WriteString("package deg\n\nvar pad = []int{\n")
		for i := 0; i < 40; i++ {
			prefix.WriteString("\t1, 2, 3, 4,\n")
		}
		prefix.WriteString("}\n\n")
		fnBody := strings.TrimPrefix(sampleGoHelperA, "package calc\n\n")
		src := prefix.String() + fnBody

		writeTestFile(t, filepath.Join(repo, "pkg", "a.go"), src)
		writeTestFile(t, filepath.Join(repo, "pkg", "b.go"), src)
		diff := buildAddedDiff("pkg/b.go", src)
		hits := ScanDiffDedup(repo, diff, "", false, DedupConfig{})
		if len(hits) != 1 || hits[0].Path != "pkg/b.go" {
			t.Fatalf("expected clone after degenerate prefix to be recovered by ScanDiffDedup, got %+v", hits)
		}
		clusters := ScanRepoDedupClusters(repo, DedupConfig{})
		if len(clusters) != 1 {
			t.Fatalf("expected 1 cluster after degenerate prefix from ScanRepoDedupClusters, got %+v", clusters)
		}
	})

	t.Run("clone_after_saturated_hash_bucket_recovered_by_bidirectional_extension", func(t *testing.T) {
		repo := t.TempDir()
		sharedPrefix := `func SharedPrefix(items []int, limit int) int {
	total := 0
	for _, v := range items {
		if v > 0 && v < limit {
			total += v
		}
	}
	if total > limit {
		total = limit
	}
	return total
}
`
		fnBody := strings.TrimPrefix(sampleGoHelperA, "package calc\n\n")
		// 35 files share the identical prefix, saturating its 32-entry hash bucket;
		// only the last 2 files also share fnBody immediately after the prefix.
		for i := 0; i < 33; i++ {
			name := "pkg/filler_" + itoa(i) + ".go"
			src := "package filler\n\n" + sharedPrefix + "\nfunc unique_" + itoa(i) + "() int { return " + itoa(i) + " }\n"
			writeTestFile(t, filepath.Join(repo, filepath.FromSlash(name)), src)
		}
		targetSrc := "package filler\n\n" + sharedPrefix + "\n" + fnBody
		writeTestFile(t, filepath.Join(repo, "pkg", "z_pair_a.go"), targetSrc)
		writeTestFile(t, filepath.Join(repo, "pkg", "z_pair_b.go"), targetSrc)

		diff := buildAddedDiff("pkg/z_pair_b.go", targetSrc)
		hits := ScanDiffDedup(repo, diff, "", false, DedupConfig{})
		foundPair := false
		for _, h := range hits {
			if h.Path == "pkg/z_pair_b.go" && strings.Contains(h.Summary, "pkg/z_pair_a.go:") {
				foundPair = true
				break
			}
		}
		if !foundPair {
			t.Fatalf("expected clone after saturated hash bucket to match pkg/z_pair_a.go, got %+v", hits)
		}
	})

	t.Run("same_file_adjacent_clones_sharing_single_boundary_line", func(t *testing.T) {
		repo := t.TempDir()
		fnBody := strings.TrimSpace(strings.TrimPrefix(sampleGoHelperA, "package calc\n\n"))
		// Join closing '}' of copy 1 and opening 'func' of copy 2 on the exact same boundary line.
		combined := "package calc\n\n" + fnBody + "; " + fnBody + "\n"
		writeTestFile(t, filepath.Join(repo, "internal", "calc", "boundary.go"), combined)

		diff := buildAddedDiff("internal/calc/boundary.go", combined)
		hits := ScanDiffDedup(repo, diff, "", false, DedupConfig{})
		if len(hits) != 1 || hits[0].Path != "internal/calc/boundary.go" {
			t.Fatalf("expected same-file clone sharing single boundary line to be trimmed and detected, got %+v", hits)
		}
		clusters := ScanRepoDedupClusters(repo, DedupConfig{})
		if len(clusters) != 1 || len(clusters[0].Occurrences) != 2 {
			t.Fatalf("expected 1 repo cluster with 2 occurrences across shared boundary line, got %+v", clusters)
		}
		if clusters[0].Occurrences[0].EndLine >= clusters[0].Occurrences[1].StartLine {
			t.Fatalf("expected non-overlapping trimmed boundary lines, got %+v", clusters[0].Occurrences)
		}
	})

	t.Run("repo_clusters_dedup_overlapping_peers_before_exact_and_token_count", func(t *testing.T) {
		repo := t.TempDir()
		chunkExact := `	if acc > 0 && acc < limit {
		acc = acc + step*2
		total += acc
	}
`
		chunkRenamed := `	if altAcc > 0 && altAcc < altLim {
		altAcc = altAcc + altStep*2
		altTot += altAcc
	}
`
		tailExact := `	for _, item := range items {
		if item > 0 {
			total += item
		}
	}
	return total
`
		srcA := "package overlap\n\nfunc RunA(acc, limit, step, total int, items []int) int {\n\t_ = 1\n" +
			chunkExact + chunkExact + chunkExact + tailExact + "}\n"
		// b.go starts with a distinct statement followed by chunkRenamed immediately before
		// the exact full copy so BOTH the earlier shorter Type-2 match and the longer Type-1
		// exact match compete as overlapping peers at the exact same posA in a.go.
		srcB := "package overlap\n\nfunc RunB(altAcc, altLim, altStep, altTot, acc, limit, step, total int, items []int) int {\n\tvar marker string\n\t_ = marker\n" +
			chunkRenamed + chunkExact + chunkExact + chunkExact + tailExact + "}\n"

		writeTestFile(t, filepath.Join(repo, "pkg", "a.go"), srcA)
		writeTestFile(t, filepath.Join(repo, "pkg", "b.go"), srcB)

		clusters := ScanRepoDedupClusters(repo, DedupConfig{MinLines: 8, MinTokens: 40})
		if len(clusters) != 1 {
			t.Fatalf("expected 1 deduplicated cluster, got %d: %+v", len(clusters), clusters)
		}
		cl := clusters[0]
		if cl.CloneType != CloneType1Exact {
			t.Fatalf("expected CloneType1Exact after dropping shorter overlapping Type-2 peer, got %+v", cl)
		}
		wantExactTokens := len(tokenizeSource(chunkExact+chunkExact+chunkExact+tailExact+"}\n", dedupExtStyles[".go"], nil))
		if cl.TokenCount != wantExactTokens {
			t.Fatalf("expected full exact peer token count %d, got %d (%+v)", wantExactTokens, cl.TokenCount, cl)
		}
	})
}

func TestDedupType2NormalizedMultiLanguage(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		existing string
		added    string
		srcA     string
		srcB     string
	}{
		{
			name:     "go_renamed_identifiers",
			existing: "internal/calc/base.go",
			added:    "internal/billing/copy.go",
			srcA:     sampleGoHelperA,
			srcB:     sampleGoHelperRenamed,
		},
		{
			name:     "python_with_docstrings_and_comments",
			existing: "src/pricing.py",
			added:    "src/checkout.py",
			srcA: `"""Pricing helper."""
def calculate_discount(items, coupon_pct, region_tax):
    # Sum positive item prices
    total = 0
    for entry in items:
        if entry > 0:
            total += entry
    if coupon_pct > 0 and coupon_pct < 100:
        total = total - (total * coupon_pct) // 100
    tax = (total * region_tax) // 100
    label = "standard"
    return total + tax, label
`,
			srcB: `def compute_rebate(orders, promo_rate, state_levy):
    """Different docstring ignored cleanly."""
    running = 0
    for line_item in orders:
        if line_item > 0:
            running += line_item
    if promo_rate > 0 and promo_rate < 100:
        running = running - (running * promo_rate) // 100
    levy = (running * state_levy) // 100
    tag = "vip"
    return running + levy, tag
`,
		},
		{
			name:     "typescript_renamed_identifiers_and_literals",
			existing: "web/src/cart.ts",
			added:    "web/src/order.ts",
			srcA: `export function summarizeCart(prices: number[], coupon: number, vat: number): number {
  let subtotal = 0;
  for (const amount of prices) {
    if (amount > 0) {
      subtotal += amount;
    }
  }
  if (coupon > 0 && coupon < 100) {
    subtotal = subtotal - Math.floor((subtotal * coupon) / 100);
  }
  const tax = Math.floor((subtotal * vat) / 100);
  return subtotal + tax;
}
`,
			srcB: `export function evaluateOrder(costs: number[], rebate: number, duty: number): number {
  let running = 0;
  for (const itemCost of costs) {
    if (itemCost > 0) {
      running += itemCost;
    }
  }
  if (rebate > 0 && rebate < 100) {
    running = running - Math.floor((running * rebate) / 100);
  }
  const levy = Math.floor((running * duty) / 100);
  return running + levy;
}
`,
		},
		{
			name:     "rust_with_lifetimes_and_char_literals",
			existing: "crates/core/src/parse.rs",
			added:    "crates/core/src/scan.rs",
			srcA: `pub fn split_non_empty<'a>(input: &'a str, sep: char) -> Vec<&'a str> {
    let mut out = Vec::new();
    for segment in input.split(sep) {
        let trimmed = segment.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            out.push(trimmed);
        }
    }
    if out.is_empty() {
        out.push("default");
    }
    return out;
}
`,
			srcB: `pub fn collect_tokens<'b>(source: &'b str, delim: char) -> Vec<&'b str> {
    let mut items = Vec::new();
    for chunk in source.split(delim) {
        let cleaned = chunk.trim();
        if !cleaned.is_empty() && !cleaned.starts_with(';') {
            items.push(cleaned);
        }
    }
    if items.is_empty() {
        items.push("fallback");
    }
    return items;
}
`,
		},
		{
			name:     "sql_case_folded_keywords_and_renamed_columns",
			existing: "db/queries/active_users.sql",
			added:    "db/queries/active_accounts.sql",
			srcA: `-- Active user revenue report
SELECT
    u.user_id,
    u.email_addr,
    o.order_id,
    o.net_total,
    p.method_code
FROM users u
INNER JOIN orders o ON o.user_id = u.user_id
INNER JOIN payments p ON p.order_id = o.order_id
WHERE u.is_active = 1
  AND o.status = 'settled'
  AND o.net_total >= 100
ORDER BY o.net_total DESC;
`,
			srcB: `/* Active account billing report */
select
    a.acct_id,
    a.contact_mail,
    inv.invoice_id,
    inv.gross_amt,
    t.channel_key
from accounts a
inner join invoices inv on inv.acct_id = a.acct_id
inner join transfers t on t.invoice_id = inv.invoice_id
where a.is_enabled = 1
  and inv.state = 'paid'
  and inv.gross_amt >= 250
order by inv.gross_amt desc;
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := t.TempDir()
			writeTestFile(t, filepath.Join(repo, filepath.FromSlash(tc.existing)), tc.srcA)
			writeTestFile(t, filepath.Join(repo, filepath.FromSlash(tc.added)), tc.srcB)

			diff := buildAddedDiff(tc.added, tc.srcB)
			hits := ScanDiffDedup(repo, diff, "", false, DedupConfig{})
			if len(hits) != 1 {
				t.Fatalf("expected 1 Type-2 finding for %s, got %d: %+v", tc.name, len(hits), hits)
			}
			if hits[0].RuleID != DedupRuleType2Normalized || hits[0].Severity != SeverityWarn {
				t.Fatalf("expected %s WARN for %s, got %+v", DedupRuleType2Normalized, tc.name, hits[0])
			}
			if hits[0].Path != tc.added || !strings.Contains(hits[0].Summary, tc.existing+":") {
				t.Fatalf("unexpected location/summary for %s: %+v", tc.name, hits[0])
			}
		})
	}

	t.Run("rust_char_literal_escaped_quote_backslash_unicode_and_lifetime", func(t *testing.T) {
		t.Parallel()
		litCases := []struct {
			src     string
			wantEnd int
			wantOK  bool
		}{
			{`'\''`, 4, true},
			{`'\\'`, 4, true},
			{`'\n'`, 4, true},
			{`'\u{10FFFF}'`, 12, true},
			{`'a'`, 3, true},
			{`'a str`, 0, false},
			{"'\\\n'", 0, false},
		}
		for _, lc := range litCases {
			gotEnd, gotOK := scanRustCharLiteral(lc.src, 0)
			if gotOK != lc.wantOK || gotEnd != lc.wantEnd {
				t.Errorf("scanRustCharLiteral(%q) = (%d, %v), want (%d, %v)", lc.src, gotEnd, gotOK, lc.wantEnd, lc.wantOK)
			}
		}

		// Verify escaped quote '\'' inside Rust code does not swallow following tokens.
		rsA := `pub fn parse_escaped<'a>(chars: &'a [char], fallback: char) -> usize {
    let mut hits = 0;
    for &ch in chars {
        if ch == '\'' || ch == '\\' || ch == '\u{10FFFF}' {
            hits += 1;
        } else if ch == fallback {
            hits += 2;
        }
    }
    if hits > 0 {
        return hits;
    }
    return 0;
}
`
		rsB := `pub fn count_special<'b>(buf: &'b [char], marker: char) -> usize {
    let mut total = 0;
    for &sym in buf {
        if sym == '\'' || sym == '\\' || sym == '\u{10FFFF}' {
            total += 1;
        } else if sym == marker {
            total += 2;
        }
    }
    if total > 0 {
        return total;
    }
    return 0;
}
`
		repo := t.TempDir()
		writeTestFile(t, filepath.Join(repo, "src", "esc_a.rs"), rsA)
		writeTestFile(t, filepath.Join(repo, "src", "esc_b.rs"), rsB)
		hits := ScanDiffDedup(repo, buildAddedDiff("src/esc_b.rs", rsB), "", false, DedupConfig{})
		if len(hits) != 1 || hits[0].RuleID != DedupRuleType2Normalized {
			t.Fatalf("expected 1 Rust Type-2 clone with escaped char literals, got %+v", hits)
		}
	})
}

func TestDedupProdVsTestPartitionAndThresholds(t *testing.T) {
	t.Parallel()

	partitionCases := []struct {
		path string
		want string
	}{
		{"internal/prescreens/dedup.go", PartitionProd},
		{"internal/prescreens/dedup_test.go", PartitionTest},
		{"cmd/stewardkit/main.go", PartitionProd},
		{"src/service.py", PartitionProd},
		{"src/test_service.py", PartitionTest},
		{"tests/helpers.py", PartitionTest},
		{"web/src/Button.tsx", PartitionProd},
		{"web/src/Button.test.tsx", PartitionTest},
		{"web/src/Button.spec.ts", PartitionTest},
		{"web/__tests__/setup.ts", PartitionTest},
		{"java/UserService.java", PartitionProd},
		{"java/UserServiceTest.java", PartitionTest},
		{"dotnet/BillingTests.cs", PartitionTest},
		{"scala/AuthSpec.scala", PartitionTest},
		{"ruby/auth_spec.rb", PartitionTest},
		{"scripts/cli.bats", PartitionTest},
	}
	for _, tc := range partitionCases {
		if got := ClassifyDedupPartition(tc.path); got != tc.want {
			t.Errorf("ClassifyDedupPartition(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}

	// 1. Cross-partition prod vs test NEVER matches, even with identical 20-line code.
	repo := t.TempDir()
	writeTestFile(t, filepath.Join(repo, "internal", "calc", "prod.go"), sampleGoHelperA)
	writeTestFile(t, filepath.Join(repo, "internal", "calc", "prod_test.go"), sampleGoHelperA)
	crossDiff := buildAddedDiff("internal/calc/prod_test.go", sampleGoHelperA)
	if hits := ScanDiffDedup(repo, crossDiff, "", false, DedupConfig{MinLines: 8, TestMinLines: 8, MinTokens: 40}); len(hits) != 0 {
		t.Fatalf("expected 0 cross-partition prod-vs-test findings, got %+v", hits)
	}

	// 2. Test partition enforces TestMinLines (15) while Prod enforces MinLines (8).
	shortTest := `package calc

func helperFixture(items []int, factor int) int {
	total := 0
	for _, item := range items {
		if item > 0 {
			total += item * factor
		}
	}
	if total > 100 {
		total -= 10
	}
	return total
}
`
	longTest := `package calc

func longFixtureSetup(items []int, discount int, taxRate int, capLimit int) int {
	subtotal := 0
	for _, item := range items {
		if item > 0 {
			subtotal += item
		}
	}
	if discount > 0 && discount < 100 {
		subtotal = subtotal - (subtotal*discount)/100
	}
	tax := (subtotal * taxRate) / 100
	total := subtotal + tax
	if capLimit > 0 && total > capLimit {
		total = capLimit
	}
	if total < 0 {
		return 0
	}
	return total
}
`
	repoTest := t.TempDir()
	writeTestFile(t, filepath.Join(repoTest, "internal", "calc", "a_test.go"), shortTest)
	writeTestFile(t, filepath.Join(repoTest, "internal", "calc", "b_test.go"), shortTest)
	shortDiff := buildAddedDiff("internal/calc/b_test.go", shortTest)
	if hits := ScanDiffDedup(repoTest, shortDiff, "", false, DedupConfig{}); len(hits) != 0 {
		t.Fatalf("expected 12-line test clone below test_min_lines=15 to be suppressed, got %+v", hits)
	}

	writeTestFile(t, filepath.Join(repoTest, "internal", "calc", "c_test.go"), longTest)
	writeTestFile(t, filepath.Join(repoTest, "internal", "calc", "d_test.go"), longTest)
	longDiff := buildAddedDiff("internal/calc/d_test.go", longTest)
	hits := ScanDiffDedup(repoTest, longDiff, "", false, DedupConfig{})
	if len(hits) != 1 || hits[0].Path != "internal/calc/d_test.go" {
		t.Fatalf("expected 1 test clone >= test_min_lines=15, got %+v", hits)
	}
}

func TestDedupAntiNoiseBuiltInSkipsAndIgnoreGlobs(t *testing.T) {
	t.Parallel()

	t.Run("imports_const_struct_and_small_blocks_suppressed", func(t *testing.T) {
		repo := t.TempDir()
		importBlock := `package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

type BigRecord struct {
	FieldOne   string
	FieldTwo   string
	FieldThree string
	FieldFour  string
	FieldFive  string
	FieldSix   string
	FieldSeven string
	FieldEight string
	FieldNine  string
	FieldTen   string
}

const (
	CodeA = 101
	CodeB = 102
	CodeC = 103
	CodeD = 104
	CodeE = 105
	CodeF = 106
	CodeG = 107
	CodeH = 108
	CodeI = 109
	CodeJ = 110
	CodeK = 111
	CodeL = 112
	CodeM = 113
	CodeN = 114
	CodeO = 115
	CodeP = 116
)
`
		writeTestFile(t, filepath.Join(repo, "pkg", "a.go"), importBlock)
		writeTestFile(t, filepath.Join(repo, "pkg", "b.go"), importBlock)
		diff := buildAddedDiff("pkg/b.go", importBlock)
		if hits := ScanDiffDedup(repo, diff, "", false, DedupConfig{MinTokens: 25}); len(hits) != 0 {
			t.Fatalf("expected imports/struct/const declarations to be suppressed, got %+v", hits)
		}
	})

	t.Run("builtin_generated_vendored_binary_and_custom_ignore_globs", func(t *testing.T) {
		repo := t.TempDir()
		writeTestFile(t, filepath.Join(repo, "internal", "calc", "base.go"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(repo, "vendor", "lib", "dup.go"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(repo, "node_modules", "pkg", "dup.js"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(repo, "internal", "proto", "api.pb.go"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(repo, "internal", "gen", "custom.go"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(repo, "internal", "binary", "nul.go"), sampleGoHelperA+"\x00binary")
		writeTestFile(t, filepath.Join(repo, "bin", "dup.go"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(repo, "obj", "dup.cs"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(repo, "deps", "dup.ex"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(repo, "out", "dup.js"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(repo, "docs", "notes.md"), sampleGoHelperA)

		diff := buildAddedDiff("vendor/lib/dup.go", sampleGoHelperA) +
			buildAddedDiff("internal/proto/api.pb.go", sampleGoHelperA) +
			buildAddedDiff("internal/gen/custom.go", sampleGoHelperA) +
			buildAddedDiff("internal/binary/nul.go", sampleGoHelperA+"\x00binary") +
			buildAddedDiff("bin/dup.go", sampleGoHelperA) +
			buildAddedDiff("obj/dup.cs", sampleGoHelperA) +
			buildAddedDiff("deps/dup.ex", sampleGoHelperA) +
			buildAddedDiff("out/dup.js", sampleGoHelperA) +
			buildAddedDiff("docs/notes.md", sampleGoHelperA)

		hits := ScanDiffDedup(repo, diff, "", false, DedupConfig{
			IgnoreGlobs: []string{"internal/gen/**"},
		})
		if len(hits) != 0 {
			t.Fatalf("expected all skipped/generated/binary/ignored files suppressed, got %+v", hits)
		}

		// Removing ignore glob detects internal/gen/custom.go against internal/calc/base.go.
		hitsUnignored := ScanDiffDedup(repo, buildAddedDiff("internal/gen/custom.go", sampleGoHelperA), "", false, DedupConfig{})
		if len(hitsUnignored) != 1 || hitsUnignored[0].Path != "internal/gen/custom.go" {
			t.Fatalf("expected 1 hit when ignore glob is absent, got %+v", hitsUnignored)
		}
	})

	t.Run("zero_eligible_diff_fast_path", func(t *testing.T) {
		mdDiff := buildAddedDiff("README.md", "# Docs\nSome markdown prose.\n")
		hits := ScanDiffDedup("/nonexistent/should/not/be/walked", mdDiff, "", false, DedupConfig{})
		if hits == nil || len(hits) != 0 {
			t.Fatalf("expected non-nil empty slice on fast path, got %#v", hits)
		}
	})
}

func TestDedupSecretRedactionAndRunnerContract(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	fakeToken := "ghp_" + strings.Repeat("D3dUpS3cR", 4)
	srcWithSecret := `package auth

func ValidateSession(tokens []string, retries int, limit int) int {
	fallback := "` + fakeToken + `"
	count := 0
	for _, tok := range tokens {
		if tok != "" && tok != fallback {
			count += 1
		}
	}
	if retries > 0 && retries < limit {
		count = count + retries
	}
	return count
}
`
	writeTestFile(t, filepath.Join(repo, "internal", "auth", "a.go"), srcWithSecret)
	writeTestFile(t, filepath.Join(repo, "internal", "auth", "b.go"), srcWithSecret)
	diff := buildAddedDiff("internal/auth/b.go", srcWithSecret)

	// 1. RunStaticPrescreens enabled -> dedup_prescreen WARN (never FAIL), snippet redacted.
	rep := RunStaticPrescreens(repo, Options{
		DiffText:             diff,
		ChangedPaths:         []string{"internal/auth/b.go"},
		EnableSecretScan:     Bool(false),
		EnablePythonCompat:   Bool(false),
		EnablePerfPrescreen:  Bool(false),
		EnableDedupPrescreen: Bool(true),
	})
	if checks.HasFailures(rep.Checks) {
		t.Fatalf("advisory dedup_prescreen must NEVER fail checks: %+v", rep.Checks)
	}
	if len(rep.DedupFindings) != 1 {
		t.Fatalf("expected 1 dedup finding, got %d: %+v", len(rep.DedupFindings), rep.DedupFindings)
	}
	dedupChk := rep.Checks[3]
	if dedupChk.Name != "dedup_prescreen" || dedupChk.Status != checks.StatusWarn {
		t.Fatalf("expected dedup_prescreen WARN, got %+v", dedupChk)
	}

	rawJSON, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("json.Marshal(rep): %v", err)
	}
	if strings.Contains(string(rawJSON), fakeToken) || strings.Contains(rep.DedupFindings[0].Snippet, fakeToken) {
		t.Fatalf("raw secret token leaked in dedup finding or JSON: %s", string(rawJSON))
	}
	dict := rep.ToDict()
	dictDedup, ok := dict["dedup_findings"].([]map[string]any)
	if !ok || len(dictDedup) != 1 {
		t.Fatalf("ToDict missing dedup_findings: %#v", dict["dedup_findings"])
	}

	// 2. EnableDedupPrescreen = false skips dedup_prescreen cleanly.
	skipRep := RunStaticPrescreens(repo, Options{
		DiffText:             diff,
		ChangedPaths:         []string{"internal/auth/b.go"},
		EnableDedupPrescreen: Bool(false),
	})
	skipChk := skipRep.Checks[3]
	if skipChk.Name != "dedup_prescreen" || skipChk.Status != checks.StatusPass ||
		skipChk.Detail != "skipped (simplify.dedup_prescreen = false)" {
		t.Fatalf("unexpected skipped dedup_prescreen check: %+v", skipChk)
	}
	if len(skipRep.DedupFindings) != 0 {
		t.Fatalf("expected 0 dedup findings when disabled, got %+v", skipRep.DedupFindings)
	}

	// 3. ScanRepoDedupClusters returns deterministic clusters with redacted snippets.
	clusters := ScanRepoDedupClusters(repo, DedupConfig{})
	if len(clusters) != 1 {
		t.Fatalf("expected 1 repo clone cluster, got %d: %+v", len(clusters), clusters)
	}
	cl := clusters[0]
	if cl.CloneType != CloneType1Exact || cl.Partition != PartitionProd || len(cl.Occurrences) != 2 {
		t.Fatalf("unexpected cluster: %+v", cl)
	}
	if strings.Contains(cl.Snippet, fakeToken) {
		t.Fatalf("raw secret token leaked in CloneCluster.Snippet: %q", cl.Snippet)
	}

	// 4. Secret-in-filename defense-in-depth redaction across Summary, Detail, MarshalJSON, ToDict, and CloneCluster.MarshalJSON.
	t.Run("secret_filename_redaction", func(t *testing.T) {
		secRepo := t.TempDir()
		secretPeer := "internal/auth/peer_" + fakeToken + ".go"
		secretAdded := "internal/auth/added_" + fakeToken + ".go"
		writeTestFile(t, filepath.Join(secRepo, filepath.FromSlash(secretPeer)), sampleGoHelperA)
		writeTestFile(t, filepath.Join(secRepo, filepath.FromSlash(secretAdded)), sampleGoHelperA)

		secDiff := buildAddedDiff(secretAdded, sampleGoHelperA)
		secRep := RunStaticPrescreens(secRepo, Options{
			DiffText:             secDiff,
			ChangedPaths:         []string{secretAdded},
			EnableSecretScan:     Bool(false),
			EnablePythonCompat:   Bool(false),
			EnablePerfPrescreen:  Bool(false),
			EnableDedupPrescreen: Bool(true),
		})
		if len(secRep.DedupFindings) != 1 {
			t.Fatalf("expected 1 dedup finding, got %+v", secRep.DedupFindings)
		}
		if strings.Contains(secRep.DedupFindings[0].Summary, fakeToken) {
			t.Fatalf("ScanDiffDedup leaked secret-in-filename in Summary: %q", secRep.DedupFindings[0].Summary)
		}
		if strings.Contains(secRep.Checks[3].Detail, fakeToken) {
			t.Fatalf("advisoryPrescreenCheck leaked secret-in-filename in Detail: %q", secRep.Checks[3].Detail)
		}

		// Direct MarshalJSON and ToDict defense-in-depth on unredacted Path/Summary/Detail/Snippet.
		rawFinding := PrescreenFinding{
			Category: CategoryDedup,
			RuleID:   DedupRuleType1Exact,
			Severity: SeverityWarn,
			Path:     secretAdded,
			Line:     intPtr(3),
			Summary:  "duplicate at " + secretPeer + ":3-15",
			Snippet:  `token := "` + fakeToken + `"`,
		}
		fBytes, err := json.Marshal(rawFinding)
		if err != nil {
			t.Fatalf("json.Marshal(rawFinding): %v", err)
		}
		if strings.Contains(string(fBytes), fakeToken) {
			t.Fatalf("PrescreenFinding.MarshalJSON leaked secret in Path/Summary/Snippet: %s", string(fBytes))
		}
		fDict := rawFinding.ToDict()
		if pathStr, _ := fDict["path"].(string); strings.Contains(pathStr, fakeToken) {
			t.Fatalf("PrescreenFinding.ToDict leaked secret in path: %q", pathStr)
		}
		if sumStr, _ := fDict["summary"].(string); strings.Contains(sumStr, fakeToken) {
			t.Fatalf("PrescreenFinding.ToDict leaked secret in summary: %q", sumStr)
		}

		rawRep := PrescreenReport{
			Findings:       []PrescreenFinding{rawFinding},
			SecretFindings: []PrescreenFinding{},
			CompatFindings: []PrescreenFinding{},
			PerfFindings:   []PrescreenFinding{},
			DedupFindings:  []PrescreenFinding{rawFinding},
			Checks: []checks.CheckResult{{
				Name:   "dedup_prescreen",
				Status: checks.StatusWarn,
				Detail: "1 advisory duplication warning(s) (e.g., " + secretAdded + ":3 [dedup_type1_exact])",
			}},
		}
		repDict := rawRep.ToDict()
		repChecks := repDict["checks"].([]map[string]any)
		if det, _ := repChecks[0]["detail"].(string); strings.Contains(det, fakeToken) {
			t.Fatalf("PrescreenReport.ToDict leaked secret in check detail: %q", det)
		}

		rawCluster := CloneCluster{
			CloneType:  CloneType1Exact,
			Partition:  PartitionProd,
			TokenCount: 60,
			LineCount:  12,
			Occurrences: []CloneOccurrence{
				{Path: secretPeer, StartLine: 1, EndLine: 12, TokenCount: 60},
				{Path: secretAdded, StartLine: 1, EndLine: 12, TokenCount: 60},
			},
			Snippet: `secret := "` + fakeToken + `"`,
		}
		cBytes, err := json.Marshal(rawCluster)
		if err != nil {
			t.Fatalf("json.Marshal(rawCluster): %v", err)
		}
		if strings.Contains(string(cBytes), fakeToken) {
			t.Fatalf("CloneCluster.MarshalJSON leaked secret in Occurrence.Path or Snippet: %s", string(cBytes))
		}
		// Ensure MarshalJSON did not mutate caller's original Occurrences slice.
		if rawCluster.Occurrences[0].Path != secretPeer {
			t.Fatalf("CloneCluster.MarshalJSON mutated caller Occurrences slice")
		}
	})

	// 5. Round 2 S3-R1-6: CompactSnippet and ExtractRedactedSnippet redact secrets straddling byte 197 and 3-line PEM blocks.
	t.Run("snippet_redacts_straddling_token_and_multiline_pem", func(t *testing.T) {
		straddleLine := strings.Repeat("x", 190) + " " + fakeToken + " tail"
		gotStraddle := ExtractRedactedSnippet([]string{straddleLine}, 1, 1)
		if strings.Contains(gotStraddle, fakeToken) || strings.Contains(gotStraddle, "D3dUpS3cR") {
			t.Fatalf("ExtractRedactedSnippet leaked secret straddling byte 197: %q", gotStraddle)
		}
		if gotCompact := CompactSnippet(straddleLine); strings.Contains(gotCompact, fakeToken) || strings.Contains(gotCompact, "D3dUpS3cR") {
			t.Fatalf("CompactSnippet leaked secret straddling byte 197: %q", gotCompact)
		}

		pemLines := []string{
			"-----BEGIN " + "RSA PRIVATE KEY-----",
			"MIIEowIBAAKCAQEAs3cr3tP3mB0dyM4t3r14l1234567890abcdef",
			"-----END " + "RSA PRIVATE KEY-----",
		}
		gotPEM := ExtractRedactedSnippet(pemLines, 1, 3)
		if strings.Contains(gotPEM, "MIIEowIBAAKCAQEA") || strings.Contains(gotPEM, "s3cr3tP3mB0dy") {
			t.Fatalf("ExtractRedactedSnippet leaked 3-line PEM body: %q", gotPEM)
		}
		if !strings.Contains(gotPEM, "REDACTED") {
			t.Fatalf("expected REDACTED marker in 3-line PEM snippet, got %q", gotPEM)
		}
	})

	// 6. Round 2 S3-R1-13: ScanRepoDedupClustersWithOptions streams ExtraFileMatcher (.gd), runs OnWalkComplete, and reports truncation.
	t.Run("scan_repo_dedup_clusters_with_options_hooks_and_gd", func(t *testing.T) {
		optRepo := t.TempDir()
		writeTestFile(t, filepath.Join(optRepo, "pkg", "a.go"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(optRepo, "pkg", "b.go"), sampleGoHelperA)
		gdCode := "func deep_gd(a):\n\tif a:\n\t\treturn 1\n\treturn 0\n"
		writeTestFile(t, filepath.Join(optRepo, "game", "player.gd"), gdCode)
		writeTestFile(t, filepath.Join(optRepo, "game", "player_copy.gd"), gdCode)

		var visited []string
		walkCompleted := false
		clusters, truncated := ScanRepoDedupClustersWithOptions(optRepo, DedupConfig{}, RepoDedupScanOptions{
			ExtraFileMatcher: func(relPath string) bool {
				return strings.HasSuffix(strings.ToLower(relPath), ".gd")
			},
			OnFile: func(relPath, partition, content string) {
				if walkCompleted {
					t.Errorf("OnFile invoked after OnWalkComplete for %s", relPath)
				}
				visited = append(visited, relPath)
			},
			OnWalkComplete: func() {
				walkCompleted = true
			},
		})
		if !walkCompleted {
			t.Fatalf("expected OnWalkComplete callback to run")
		}
		if truncated {
			t.Fatalf("expected truncated=false on small repo")
		}
		hasGD := false
		for _, p := range visited {
			if p == "game/player.gd" {
				hasGD = true
			}
		}
		if !hasGD {
			t.Fatalf("expected ExtraFileMatcher to visit game/player.gd via OnFile, got visited=%v", visited)
		}
		// Tier 1 clone clusters must contain only pkg/{a,b}.go, never .gd files.
		if len(clusters) != 1 {
			t.Fatalf("expected exactly 1 Go clone cluster (no .gd clones), got %+v", clusters)
		}
		for _, occ := range clusters[0].Occurrences {
			if strings.HasSuffix(occ.Path, ".gd") {
				t.Fatalf("ExtraFileMatcher .gd file leaked into Tier 1 CloneClusters: %+v", clusters)
			}
		}

		// Oversized eligible source file triggers truncated=true.
		oversizedRepo := t.TempDir()
		writeTestFile(t, filepath.Join(oversizedRepo, "pkg", "huge.go"), "package big\n// "+strings.Repeat("a", int(dedupMaxFileBytes)+16)+"\n")
		_, wasTrunc := ScanRepoDedupClustersWithOptions(oversizedRepo, DedupConfig{}, RepoDedupScanOptions{})
		if !wasTrunc {
			t.Fatalf("expected oversized eligible source file to set truncated=true")
		}
	})

	// 7. Round 3 S3-R2-2: Zero-copy streaming ExtractRedactedSnippet and extractRedactedSnippetFromFile
	// on 512 KiB single-line inputs + secret straddling 8 KiB work boundary.
	t.Run("extract_redacted_snippet_streaming_512kb_and_8kb_straddle", func(t *testing.T) {
		straddleTok := "ghp_" + strings.Repeat("S3tR4dDlE", 4)
		cases := []struct {
			name string
			line string
		}{
			{
				name: "512kb_leading_secret",
				line: "tok := \"" + straddleTok + "\"; " + strings.Repeat("x", 512*1024),
			},
			{
				name: "512kb_8kb_space_collapsed_secret",
				line: "hdr" + strings.Repeat(" ", 8180) + straddleTok + " " + strings.Repeat("y", 512*1024),
			},
			{
				name: "512kb_8kb_straddle_cutoff",
				line: strings.Repeat("a", 8180) + " " + straddleTok + " " + strings.Repeat("b", 512*1024),
			},
		}
		for _, tc := range cases {
			t0 := time.Now()
			gotSlice := ExtractRedactedSnippet([]string{tc.line}, 1, 1)
			gotSparse := extractRedactedSnippetFromFile(&tokenizedFile{
				sparseLines: []sparseSourceLine{{line: 1, text: tc.line}},
			}, 1, 1)
			if dt := time.Since(t0); dt > testutil.LinearBudget(2*time.Second) {
				t.Fatalf("%s: streaming snippet extraction took %v (want <= %v)", tc.name, dt, testutil.LinearBudget(2*time.Second))
			}
			if gotSlice != gotSparse {
				t.Fatalf("%s: ExtractRedactedSnippet != extractRedactedSnippetFromFile:\n  slice=%q\n  sparse=%q", tc.name, gotSlice, gotSparse)
			}
			if gotSlice == "" {
				t.Fatalf("%s: expected non-empty snippet", tc.name)
			}
			if strings.Contains(gotSlice, straddleTok) || strings.Contains(gotSlice, "S3tR4dDlE") {
				t.Fatalf("%s: leaked secret in streaming snippet: %q", tc.name, gotSlice)
			}
			if tc.name == "512kb_8kb_straddle_cutoff" && strings.Contains(gotSlice, "ghp_") {
				t.Fatalf("%s: leaked partial token prefix at 8 KiB cutoff: %q", tc.name, gotSlice)
			}
		}
	})
}

func TestDedupSecurityContainmentAndAdversarialLinearTime(t *testing.T) {
	t.Parallel()

	t.Run("symlink_containment_skips_escaping_files_and_dirs", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX symlink test skipped on Windows")
		}
		tmp := t.TempDir()
		outside := filepath.Join(tmp, "outside")
		repo := filepath.Join(tmp, "repo")
		writeTestFile(t, filepath.Join(outside, "escape.go"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(outside, "sub", "nested.go"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(repo, "internal", "real.go"), sampleGoHelperA)

		if err := os.MkdirAll(filepath.Join(repo, "internal"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "escape.go"), filepath.Join(repo, "internal", "link_file.go")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if err := os.Symlink(filepath.Join(outside, "sub"), filepath.Join(repo, "internal", "link_dir")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}

		diff := buildAddedDiff("internal/real.go", sampleGoHelperA) +
			buildAddedDiff("internal/link_file.go", sampleGoHelperA)
		if hits := ScanDiffDedup(repo, diff, "", false, DedupConfig{}); len(hits) != 0 {
			t.Fatalf("symlinked file/dir outside repo must be skipped, got %+v", hits)
		}
		if clusters := ScanRepoDedupClusters(repo, DedupConfig{}); len(clusters) != 0 {
			t.Fatalf("ScanRepoDedupClusters must skip symlinks, got %+v", clusters)
		}
	})

	t.Run("adversarial_50kib_repetitive_code_linear_time", func(t *testing.T) {
		repo := t.TempDir()
		// 1. 50 KiB degenerate flat assignment spam -> 0 false positives, linear time.
		flatSpam := "package spam\n\nfunc init() {\n" + strings.Repeat("\tx = 1\n", 8500) + "}\n"
		writeTestFile(t, filepath.Join(repo, "pkg", "flat.go"), flatSpam)
		flatDiff := buildAddedDiff("pkg/flat.go", flatSpam)

		t0 := time.Now()
		flatHits := ScanDiffDedup(repo, flatDiff, "", false, DedupConfig{})
		dtFlat := time.Since(t0)
		if len(flatHits) != 0 {
			t.Fatalf("expected 0 findings on degenerate flat spam, got %d", len(flatHits))
		}
		if dtFlat > testutil.LinearBudget(10*time.Second) {
			t.Fatalf("50 KiB flat spam took too long (possible non-linear blowup): %v", dtFlat)
		}

		// 2. 50 KiB highly periodic real functions -> bounded linear time even under -race.
		fnBody := strings.TrimPrefix(sampleGoHelperA, "package calc\n\n")
		var periodic strings.Builder
		periodic.WriteString("package periodic\n\n")
		for periodic.Len() < 52*1024 {
			periodic.WriteString(fnBody)
			periodic.WriteByte('\n')
		}
		periodicSrc := periodic.String()
		writeTestFile(t, filepath.Join(repo, "pkg", "periodic.go"), periodicSrc)
		periodicDiff := buildAddedDiff("pkg/periodic.go", periodicSrc)

		t1 := time.Now()
		pHits := ScanDiffDedup(repo, periodicDiff, "", false, DedupConfig{})
		dtPeriodic := time.Since(t1)
		if len(pHits) == 0 || len(pHits) > maxFindingsPerCategory {
			t.Fatalf("expected bounded findings (1..%d) on periodic clone file, got %d", maxFindingsPerCategory, len(pHits))
		}
		if dtPeriodic > testutil.LinearBudget(10*time.Second) {
			t.Fatalf("50 KiB periodic clone file took too long: %v", dtPeriodic)
		}
		t.Logf("50 KiB flat=%v, 50 KiB periodic=%v (hits=%d)", dtFlat, dtPeriodic, len(pHits))
	})

	t.Run("diff_guided_streaming_discards_non_matching_untouched_files", func(t *testing.T) {
		repo := t.TempDir()
		// 60 unrelated untouched source files that do not match the diff.
		for i := 0; i < 60; i++ {
			var b strings.Builder
			b.WriteString("package filler\n\nfunc Unrelated")
			b.WriteString(itoa(i))
			b.WriteString("(x int) int {\n\tacc := x\n")
			for j := 0; j < 10; j++ {
				if (i+j)%3 == 0 {
					b.WriteString("\tif acc > 0 { acc += 1 }\n")
				} else if (i+j)%3 == 1 {
					b.WriteString("\tfor acc < 5 { acc += 2 }\n")
				} else {
					b.WriteString("\tswitch acc { case 1: acc = 3 default: acc = 4 }\n")
				}
			}
			b.WriteString("\treturn acc\n}\n")
			writeTestFile(t, filepath.Join(repo, "pkg", "u_"+itoa(i)+".go"), b.String())
		}
		writeTestFile(t, filepath.Join(repo, "internal", "calc", "existing.go"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(repo, "internal", "calc", "added.go"), sampleGoHelperA)

		diff := buildAddedDiff("internal/calc/added.go", sampleGoHelperA)
		t0 := time.Now()
		hits := ScanDiffDedup(repo, diff, "", false, DedupConfig{})
		if dt := time.Since(t0); dt > testutil.LinearBudget(5*time.Second) {
			t.Fatalf("diff-guided streaming took too long: %v", dt)
		}
		if len(hits) != 1 || hits[0].Path != "internal/calc/added.go" || !strings.Contains(hits[0].Summary, "internal/calc/existing.go:") {
			t.Fatalf("expected 1 cross-file clone against existing.go, got %+v", hits)
		}
	})

	t.Run("sparse_synthetic_missing_diff_files_bounded_and_fast", func(t *testing.T) {
		var sparseDiff strings.Builder
		for i := 0; i < 3000; i++ {
			p := "virtual/missing_" + itoa(i) + ".go"
			sparseDiff.WriteString("diff --git a/" + p + " b/" + p + "\n")
			sparseDiff.WriteString("--- /dev/null\n+++ b/" + p + "\n")
			sparseDiff.WriteString("@@ -0,0 +20000,1 @@\n+x := 1\n")
		}
		t0 := time.Now()
		hits := ScanDiffDedup("", sparseDiff.String(), "", false, DedupConfig{})
		if dt := time.Since(t0); dt > testutil.LinearBudget(5*time.Second) {
			t.Fatalf("3000 sparse +20000,1 missing-file hunks took too long: %v", dt)
		}
		if len(hits) != 0 {
			t.Fatalf("expected 0 findings from 1-line missing hunks, got %d", len(hits))
		}
	})

	t.Run("synthetic_bare_cr_preserves_line_alignment", func(t *testing.T) {
		repo := t.TempDir()
		writeTestFile(t, filepath.Join(repo, "internal", "calc", "existing.go"), sampleGoHelperA)

		lines := strings.Split(strings.TrimSuffix(sampleGoHelperA, "\n"), "\n")
		// Inject a bare '\r' inside an added line of a synthetic missing file at line 20000+.
		var diffBuilder strings.Builder
		diffBuilder.WriteString("diff --git a/virtual/bare_cr.go b/virtual/bare_cr.go\n")
		diffBuilder.WriteString("--- /dev/null\n+++ b/virtual/bare_cr.go\n")
		diffBuilder.WriteString("@@ -0,0 +20000," + itoa(len(lines)) + " @@\n")
		for idx, ln := range lines {
			diffBuilder.WriteByte('+')
			if idx == 3 {
				diffBuilder.WriteString(ln + "\r// bare cr comment")
			} else {
				diffBuilder.WriteString(ln)
			}
			diffBuilder.WriteByte('\n')
		}

		hits := ScanDiffDedup(repo, diffBuilder.String(), "", false, DedupConfig{})
		if len(hits) != 1 || hits[0].Path != "virtual/bare_cr.go" {
			t.Fatalf("expected 1 synthetic bare-CR clone finding, got %+v", hits)
		}
		if hits[0].Line == nil || *hits[0].Line < 20000 || *hits[0].Line > 20005 {
			t.Fatalf("bare-CR shifted synthetic token line numbers: got line=%v", hits[0].Line)
		}
		if hits[0].Snippet == "" {
			t.Fatalf("expected non-empty sparse snippet for synthetic file")
		}
	})

	t.Run("rejected_nul_and_invalid_utf8_charge_io_budget", func(t *testing.T) {
		repo := t.TempDir()
		nulContent := strings.Repeat("a", 1024) + "\x00" + strings.Repeat("b", 1024)
		badUTF8 := strings.Repeat("c", 1024) + "\xff\xfe" + strings.Repeat("d", 1024)
		writeTestFile(t, filepath.Join(repo, "pkg", "nul.go"), nulContent)
		writeTestFile(t, filepath.Join(repo, "pkg", "badutf8.go"), badUTF8)

		rootHandle, err := os.OpenRoot(repo)
		if err != nil {
			t.Fatal(err)
		}
		defer rootHandle.Close()

		state := newDedupLoadState(false)
		if _, ok := loadRepoFile(rootHandle, "pkg/nul.go", "pkg/nul.go", nil, state, nil, nil, true, true, false, nil, nil, false); ok {
			t.Fatalf("expected NUL-byte file to be rejected")
		}
		if _, ok := loadRepoFile(rootHandle, "pkg/badutf8.go", "pkg/badutf8.go", nil, state, nil, nil, true, true, false, nil, nil, false); ok {
			t.Fatalf("expected invalid-UTF-8 file to be rejected")
		}
		if state.FileCount != 2 {
			t.Fatalf("expected rejected reads to charge fileCount=2, got %d", state.FileCount)
		}
		wantBytes := int64(len(nulContent) + len(badUTF8))
		if state.TotalBytes != wantBytes {
			t.Fatalf("expected rejected reads to charge totalBytes=%d, got %d", wantBytes, state.TotalBytes)
		}
	})

	t.Run("wide_directory_cap_and_non_test_pruning", func(t *testing.T) {
		repo := t.TempDir()
		writeTestFile(t, filepath.Join(repo, "internal", "prod.go"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(repo, "tests", "sub", "skip_test.go"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(repo, "testdata", "fixture.go"), sampleGoHelperA)

		rootHandle, err := os.OpenRoot(repo)
		if err != nil {
			t.Fatal(err)
		}
		defer rootHandle.Close()

		// 1. !needTest prunes tests/ and testdata/ without descending into them.
		pruneState := newDedupLoadState(false)
		var loaded []string
		walkRepoSourceFilesStreaming(rootHandle, pruneState, nil, nil, true, false, false, nil, nil, func(tf tokenizedFile) {
			loaded = append(loaded, tf.path)
		})
		if len(loaded) != 1 || loaded[0] != "internal/prod.go" {
			t.Fatalf("expected only internal/prod.go when needTest=false, got %v", loaded)
		}
		if pruneState.VisitedDirs != 2 {
			t.Fatalf("expected visitedDirs=2 (root + internal, pruning tests/ & testdata/), got %d", pruneState.VisitedDirs)
		}

		// 2. Bounded ReadDir stops at dedupMaxVisitedEntries on wide directories.
		wideRepo := t.TempDir()
		for i := 0; i < 40; i++ {
			writeTestFile(t, filepath.Join(wideRepo, "f_"+itoa(i)+".go"), sampleGoHelperA)
		}
		wideRoot, err := os.OpenRoot(wideRepo)
		if err != nil {
			t.Fatal(err)
		}
		defer wideRoot.Close()

		capState := newDedupLoadState(false)
		capState.VisitedEntries = dedupMaxVisitedEntries - 5
		count := 0
		walkRepoSourceFilesStreaming(wideRoot, capState, nil, nil, true, true, false, nil, nil, func(tf tokenizedFile) {
			count++
		})
		if capState.VisitedEntries != dedupMaxVisitedEntries || count > 5 {
			t.Fatalf("expected ReadDir cap at 5 remaining entries, got visitedEntries=%d loaded=%d", capState.VisitedEntries, count)
		}
	})

	t.Run("periodic_512kib_prefix_trailing_clone", func(t *testing.T) {
		repo := t.TempDir()
		// Build a ~460 KiB periodic non-structural prefix starting at posB == 0
		// (>=4 distinct tokens per window, zero structural tokens, <65536 tokens so
		// the trailing clone is tokenized), followed by a real clone at the bottom.
		var prefix strings.Builder
		prefix.WriteString("package big\n\nvar data = []any{\n")
		for prefix.Len() < 460*1024 {
			prefix.WriteString("\tperiodic_identifier_alpha, \"periodic_string_payload_value_01\", periodic_identifier_beta, \"periodic_string_payload_value_02\",\n")
		}
		prefix.WriteString("}\n\n")
		fnBody := strings.TrimPrefix(sampleGoHelperA, "package calc\n\n")
		bigSrc := prefix.String() + fnBody

		writeTestFile(t, filepath.Join(repo, "pkg", "existing.go"), sampleGoHelperA)
		writeTestFile(t, filepath.Join(repo, "pkg", "huge_peer.go"), bigSrc)
		writeTestFile(t, filepath.Join(repo, "pkg", "huge_added.go"), bigSrc)

		diff := buildAddedDiff("pkg/huge_added.go", bigSrc)
		t0 := time.Now()
		hits := ScanDiffDedup(repo, diff, "", false, DedupConfig{})
		dt := time.Since(t0)
		if dt > testutil.LinearBudget(10*time.Second) {
			t.Fatalf("480 KiB periodic non-structural prefix took too long: %v", dt)
		}
		if len(hits) == 0 {
			t.Fatalf("trailing real clone at bottom of 480 KiB periodic file was starved/missed")
		}
		t.Logf("480 KiB periodic non-structural prefix + trailing clone: %v (hits=%d)", dt, len(hits))
	})
}

func TestCloneClusterAndOccurrenceJSONNoEscapeAndNonNil(t *testing.T) {
	t.Parallel()

	classicPAT := "ghp_" + "1234567890abcdef1234567890abcdef1234"
	htmlExpr := "<script>a & b > c</script>"

	// 1. Zero-value CloneCluster must serialize Occurrences as [] (never null).
	var zeroCluster CloneCluster
	zeroRaw, err := zeroCluster.MarshalJSON()
	if err != nil {
		t.Fatalf("zero CloneCluster.MarshalJSON: %v", err)
	}
	if !strings.Contains(string(zeroRaw), `"occurrences":[]`) || strings.Contains(string(zeroRaw), ":null") {
		t.Fatalf("zero CloneCluster.MarshalJSON emitted null or missing empty array: %s", string(zeroRaw))
	}
	viaStdlib, err := json.Marshal(zeroCluster)
	if err != nil {
		t.Fatalf("json.Marshal(zero CloneCluster): %v", err)
	}
	if !strings.Contains(string(viaStdlib), `"occurrences":[]`) || strings.Contains(string(viaStdlib), ":null") {
		t.Fatalf("json.Marshal(zero CloneCluster) emitted null: %s", string(viaStdlib))
	}

	// 2. Populated CloneCluster preserves <script>&>, redacts secrets, and never mutates caller.
	cluster := CloneCluster{
		CloneType:  CloneType1Exact,
		Partition:  PartitionProd,
		TokenCount: 42,
		LineCount:  6,
		Occurrences: []CloneOccurrence{
			{Path: "pkg/" + htmlExpr + "_" + classicPAT + ".go", StartLine: 1, EndLine: 6, TokenCount: 42},
		},
		Snippet: "if x " + htmlExpr + " { key := " + classicPAT + " }",
	}
	for _, encoded := range []struct {
		label string
		fn    func() ([]byte, error)
	}{
		{"CloneCluster.MarshalJSON", func() ([]byte, error) { return cluster.MarshalJSON() }},
		{"MarshalJSONNoEscape(CloneCluster)", func() ([]byte, error) { return MarshalJSONNoEscape(cluster) }},
	} {
		b, merr := encoded.fn()
		if merr != nil {
			t.Fatalf("%s failed: %v", encoded.label, merr)
		}
		s := string(b)
		if strings.Contains(s, `\u003c`) || strings.Contains(s, `\u003e`) || strings.Contains(s, `\u0026`) {
			t.Errorf("%s HTML-escaped output: %s", encoded.label, s)
		}
		if !strings.Contains(s, htmlExpr) {
			t.Errorf("%s missing unescaped %q: %s", encoded.label, htmlExpr, s)
		}
		if strings.Contains(s, classicPAT) {
			t.Errorf("%s leaked secret: %s", encoded.label, s)
		}
		if !strings.Contains(s, "ghp_***REDACTED***") {
			t.Errorf("%s missing redaction marker: %s", encoded.label, s)
		}
	}
	if !strings.Contains(cluster.Occurrences[0].Path, classicPAT) || !strings.Contains(cluster.Snippet, classicPAT) {
		t.Fatalf("CloneCluster.MarshalJSON mutated caller fields")
	}

	// 3. Standalone CloneOccurrence.MarshalJSON preserves <script>&> and redacts secrets.
	occ := CloneOccurrence{Path: "pkg/" + htmlExpr + "_" + classicPAT + ".go", StartLine: 10, EndLine: 20, TokenCount: 30}
	occRaw, err := occ.MarshalJSON()
	if err != nil {
		t.Fatalf("CloneOccurrence.MarshalJSON: %v", err)
	}
	occStr := string(occRaw)
	if strings.Contains(occStr, `\u003c`) || strings.Contains(occStr, `\u003e`) || strings.Contains(occStr, `\u0026`) {
		t.Fatalf("CloneOccurrence.MarshalJSON HTML-escaped output: %s", occStr)
	}
	if !strings.Contains(occStr, htmlExpr) || strings.Contains(occStr, classicPAT) || !strings.Contains(occStr, "ghp_***REDACTED***") {
		t.Fatalf("CloneOccurrence.MarshalJSON redaction/no-escape mismatch: %s", occStr)
	}
}
