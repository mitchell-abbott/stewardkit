package prescreens

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitchell-abbott/stewardkit/internal/checks"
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
	if entries[3].Path != "café\tname.py" || entries[3].Line != 1 || entries[3].Text != "x = 1" {
		t.Fatalf("entry 3 C-quoted octal/tab decode mismatch: %+v", entries[3])
	}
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

	// Dogfood: verify StewardKit's own Python sources under src/stewardkit have 0 false positives!
	kitRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err == nil {
		srcDir := filepath.Join(kitRoot, "src", "stewardkit")
		if info, statErr := os.Stat(srcDir); statErr == nil && info.IsDir() {
			var pyFiles []string
			_ = filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, wErr error) error {
				if wErr != nil || d.IsDir() {
					return nil
				}
				if strings.HasSuffix(d.Name(), ".py") {
					rel, rErr := filepath.Rel(kitRoot, p)
					if rErr == nil {
						pyFiles = append(pyFiles, filepath.ToSlash(rel))
					}
				}
				return nil
			})
			skMin, skFindings := CheckPythonCompat(kitRoot, pyFiles, nil)
			if skMin == nil || *skMin != (PythonVersion{3, 11}) {
				t.Fatalf("stewardkit min version = %v, want 3.11", skMin)
			}
			if len(skFindings) != 0 {
				t.Fatalf("stewardkit src/stewardkit produced unexpected compat findings: %+v", skFindings)
			}
		}
	}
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
	if time.Since(t0) > 250*time.Millisecond {
		t.Fatalf("HasNestedQuantifier pathological inputs too slow: %v", time.Since(t0))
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
	if len(rep.Checks) != 3 {
		t.Fatalf("expected 3 checks, got %d", len(rep.Checks))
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
		rep.Checks[2].Detail != "skipped (bar.performance_audit = false)" {
		t.Fatalf("unexpected perf_prescreen check: %+v", rep.Checks[2])
	}
	if len(rep.PerfFindings) != 0 || len(rep.SecretFindings) != 1 {
		t.Fatalf("unexpected finding counts: secret=%d perf=%d", len(rep.SecretFindings), len(rep.PerfFindings))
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
	if dt := time.Since(t0); dt > 2*time.Second {
		t.Fatalf("50k nested f-strings took too long (possible non-linear blowup): %v", dt)
	} else {
		t.Logf("50k nested f-strings: %v", dt)
	}

	// 2. 5,000 lines of unclosed `type a[` in PEP 701 scanner: zero O(N^2) blowup.
	unclosedTypes := strings.Repeat("type a[\n", 5000)
	t1 := time.Now()
	_ = ScanPEP701Violations(unclosedTypes, "adv_type.py", PythonVersion{3, 11})
	if dt := time.Since(t1); dt > 2*time.Second {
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
	if dt := time.Since(t2); dt > 2*time.Second {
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
	if dt := time.Since(t3); dt > 2*time.Second {
		t.Fatalf("100KB repeated prefix secret scan/redaction took too long: %v", dt)
	} else {
		t.Logf("100KB repeated prefix secret scan+redact: %v", dt)
	}

	// 5. Large multiline PEM block redaction (10,000 lines): linear time, zero leaks.
	pemLines := make([]string, 0, 10002)
	pemLines = append(pemLines, "+-----BEGIN PRIVATE KEY-----")
	for i := 0; i < 10000; i++ {
		pemLines = append(pemLines, "+MIIEsecretLinePayload1234567890")
	}
	pemLines = append(pemLines, "+-----END PRIVATE KEY-----")
	bigPEM := strings.Join(pemLines, "\n") + "\n"
	t4 := time.Now()
	redPEM := RedactSecretsInText(bigPEM)
	if strings.Contains(redPEM, "MIIEsecretLinePayload") {
		t.Fatalf("large PEM block leaked key material")
	}
	if dt := time.Since(t4); dt > 2*time.Second {
		t.Fatalf("10k-line PEM redaction took too long: %v", dt)
	} else {
		t.Logf("10k-line PEM redaction: %v", dt)
	}
}
