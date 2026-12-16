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
		writeTestFile(t, filepath.Join(repo, "internal", "bin", "nul.go"), sampleGoHelperA+"\x00binary")
		writeTestFile(t, filepath.Join(repo, "docs", "notes.md"), sampleGoHelperA)

		diff := buildAddedDiff("vendor/lib/dup.go", sampleGoHelperA) +
			buildAddedDiff("internal/proto/api.pb.go", sampleGoHelperA) +
			buildAddedDiff("internal/gen/custom.go", sampleGoHelperA) +
			buildAddedDiff("internal/bin/nul.go", sampleGoHelperA+"\x00binary") +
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
		if dtFlat > 10*time.Second {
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
		if dtPeriodic > 10*time.Second {
			t.Fatalf("50 KiB periodic clone file took too long: %v", dtPeriodic)
		}
		t.Logf("50 KiB flat=%v, 50 KiB periodic=%v (hits=%d)", dtFlat, dtPeriodic, len(pHits))
	})
}
