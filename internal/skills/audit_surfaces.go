package skills

import (
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/testparsers"
)

// SecurityTrigger represents a deterministic security-sensitive surface trigger
// detected from diff paths or added diff hunks.
type SecurityTrigger struct {
	Category string   `json:"category"`
	Path     string   `json:"path"`
	Reasons  []string `json:"reasons"`
}

// MarshalJSON serializes SecurityTrigger with SetEscapeHTML(false), guaranteed
// non-nil Reasons (`[]`, never `null`), and defense-in-depth secret redaction.
func (t SecurityTrigger) MarshalJSON() ([]byte, error) {
	type securityTriggerAlias SecurityTrigger
	return prescreens.MarshalJSONNoEscape(securityTriggerAlias{
		Category: prescreens.RedactSecretsInText(t.Category),
		Path:     prescreens.RedactSecretsInText(t.Path),
		Reasons:  prescreens.RedactStringSlice(t.Reasons),
	})
}

// PerformanceTrigger represents a deterministic performance-sensitive surface
// trigger detected from diff paths or added diff hunks.
type PerformanceTrigger struct {
	Category string   `json:"category"`
	Path     string   `json:"path"`
	Reasons  []string `json:"reasons"`
}

// MarshalJSON serializes PerformanceTrigger with SetEscapeHTML(false),
// guaranteed non-nil Reasons (`[]`, never `null`), and defense-in-depth secret
// redaction.
func (t PerformanceTrigger) MarshalJSON() ([]byte, error) {
	type performanceTriggerAlias PerformanceTrigger
	return prescreens.MarshalJSONNoEscape(performanceTriggerAlias{
		Category: prescreens.RedactSecretsInText(t.Category),
		Path:     prescreens.RedactSecretsInText(t.Path),
		Reasons:  prescreens.RedactStringSlice(t.Reasons),
	})
}

// AuditSurfaceOptions configures DetectAuditSurfaces and EvaluateAuditSurfaces.
type AuditSurfaceOptions struct {
	RepoSubpath           string
	IncludeSecurity       bool
	IncludePerformance    bool
	CaseInsensitivePaths  bool
	SecurityAuditMode     string   // "", "auto", "always", "off"
	PerformanceAuditMode  string   // "", "auto", "always", "off"
	SecurityAuditPaths    []string // optional repo-relative path/glob patterns
	PerformanceAuditPaths []string // optional repo-relative path/glob patterns
	ForceSecurityAudit    bool     // --security-audit CLI force override
	ForcePerformanceAudit bool     // --performance-audit CLI force override
}

// AuditSurfaceEvaluation summarizes effective audit enablement, requirement,
// and deterministic triggers for security and performance review passes.
type AuditSurfaceEvaluation struct {
	SecurityAuditEnabled     bool                 `json:"security_audit_enabled"`
	SecurityAuditRequired    bool                 `json:"security_audit_required"`
	SecurityTriggers         []SecurityTrigger    `json:"security_triggers"`
	PerformanceAuditEnabled  bool                 `json:"performance_audit_enabled"`
	PerformanceAuditRequired bool                 `json:"performance_audit_required"`
	PerformanceTriggers      []PerformanceTrigger `json:"performance_triggers"`
}

// MarshalJSON serializes AuditSurfaceEvaluation with SetEscapeHTML(false) and
// guaranteed non-nil slices (`[]`, never `null`).
func (e AuditSurfaceEvaluation) MarshalJSON() ([]byte, error) {
	sec := e.SecurityTriggers
	if sec == nil {
		sec = []SecurityTrigger{}
	}
	perf := e.PerformanceTriggers
	if perf == nil {
		perf = []PerformanceTrigger{}
	}
	type auditSurfaceEvaluationAlias AuditSurfaceEvaluation
	return prescreens.MarshalJSONNoEscape(auditSurfaceEvaluationAlias{
		SecurityAuditEnabled:     e.SecurityAuditEnabled,
		SecurityAuditRequired:    e.SecurityAuditRequired,
		SecurityTriggers:         sec,
		PerformanceAuditEnabled:  e.PerformanceAuditEnabled,
		PerformanceAuditRequired: e.PerformanceAuditRequired,
		PerformanceTriggers:      perf,
	})
}

type hunkPatternRule struct {
	reason  string
	needle  string
	pattern *regexp.Regexp
}

type hunkCategoryRules struct {
	category string
	rules    []hunkPatternRule
}

// SecurityHunkRule defines a single linear-time extension/path-scoped
// high-signal security-sink hunk rule with an O(N) Needle pre-filter.
type SecurityHunkRule struct {
	Category        string
	Reason          string
	Needle          string
	CaseInsensitive bool
	Pattern         *regexp.Regexp
}

// Matches reports whether text matches the security hunk rule.
func (r SecurityHunkRule) Matches(text string) bool {
	if r.Needle != "" {
		if r.CaseInsensitive {
			if !strings.Contains(strings.ToLower(text), r.Needle) {
				return false
			}
		} else if !strings.Contains(text, r.Needle) {
			return false
		}
	}
	return r.Pattern != nil && r.Pattern.MatchString(text)
}

// LanguageSecuritySpec declares extension/path-scoped security-sink hunk rules
// for one canonical language in testparsers.SupportedLanguageNames() order.
type LanguageSecuritySpec struct {
	Name       string
	Extensions []string
	PathGlobs  []string
	HunkRules  []SecurityHunkRule
}

func secRule(category, reason, needle, pattern string) SecurityHunkRule {
	return SecurityHunkRule{
		Category: category,
		Reason:   reason,
		Needle:   needle,
		Pattern:  regexp.MustCompile(pattern),
	}
}

func secRuleCI(category, reason, lowerNeedle, pattern string) SecurityHunkRule {
	return SecurityHunkRule{
		Category:        category,
		Reason:          reason,
		Needle:          lowerNeedle,
		CaseInsensitive: true,
		Pattern:         regexp.MustCompile(pattern),
	}
}

// LanguageSecuritySpecs defines extension/path-scoped high-signal security-sink
// hunk rules for ALL 27 canonical languages in exact testparsers.SupportedLanguageNames() order.
var LanguageSecuritySpecs = []LanguageSecuritySpec{
	{
		Name:       "Python",
		Extensions: []string{".py", ".pyi"},
		HunkRules: []SecurityHunkRule{
			secRule("crypto_deserialization", "added line matches Python marshal.loads()", "marshal.loads", `\bmarshal\.loads\s*\(`),
			secRule("crypto_deserialization", "added line matches Python yaml.unsafe_load()", "yaml.unsafe_load", `\byaml\.unsafe_load\s*\(`),
			secRule("shell_exec", "added line matches Python ctypes FFI call", "ctypes.", `\bctypes\.`),
		},
	},
	{
		Name:       "JS/TS/TSX",
		Extensions: []string{".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches Node child_process execution", "child_process", `\bchild_process\b`),
			secRule("shell_exec", "added line matches synchronous execSync/spawnSync()", "Sync", `\b(?:exec|spawn)Sync\s*\(`),
			secRule("auth_crypto_secrets", "added line matches React dangerouslySetInnerHTML sink", "dangerouslySetInnerHTML", `\bdangerouslySetInnerHTML\b`),
			secRule("shell_exec", "added line matches Node vm.runIn* code execution", "vm.runIn", `\bvm\.runIn(?:NewContext|ThisContext|Context)\s*\(`),
		},
	},
	{
		Name:       "Go",
		Extensions: []string{".go"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches Go exec.Command()", "exec.Command", `\bexec\.Command(?:Context)?\s*\(`),
			secRule("crypto_deserialization", "added line matches Go TLS InsecureSkipVerify", "InsecureSkipVerify", `\bInsecureSkipVerify\b`),
			secRule("filesystem_symlink", "added line matches Go os.Symlink()", "os.Symlink", `\bos\.Symlink\s*\(`),
			secRule("shell_exec", "added line matches Go unsafe.Pointer", "unsafe.Pointer", `\bunsafe\.Pointer\b`),
		},
	},
	{
		Name:       "Rust",
		Extensions: []string{".rs"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches Rust Command::new() process spawn", "Command::new", `\bCommand::new\s*\(`),
			secRule("shell_exec", "added line matches Rust unsafe block or fn", "unsafe", `\bunsafe\s*(?:\{|fn\b)`),
			secRule("filesystem_symlink", "added line matches Rust unix/windows symlink creation", "symlink", `\bf?s::symlink(?:_file|_dir)?\s*\(`),
		},
	},
	{
		Name:       "Java",
		Extensions: []string{".java"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches Java Runtime.getRuntime().exec()", "Runtime.getRuntime", `\bRuntime\.getRuntime\s*\(`),
			secRule("shell_exec", "added line matches Java ProcessBuilder()", "ProcessBuilder", `\bnew\s+ProcessBuilder\s*\(`),
			secRule("crypto_deserialization", "added line matches Java ObjectInputStream deserialization", "ObjectInputStream", `\bObjectInputStream\b`),
			secRule("crypto_deserialization", "added line matches custom X509TrustManager", "X509TrustManager", `\bX509TrustManager\b`),
		},
	},
	{
		Name:       "Kotlin",
		Extensions: []string{".kt", ".kts"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches Kotlin Runtime.getRuntime()", "Runtime.getRuntime", `\bRuntime\.getRuntime\s*\(`),
			secRule("shell_exec", "added line matches Kotlin ProcessBuilder()", "ProcessBuilder", `\bProcessBuilder\s*\(`),
			secRule("crypto_deserialization", "added line matches Kotlin ObjectInputStream deserialization", "ObjectInputStream", `\bObjectInputStream\b`),
			secRuleCI("network_api", "added line matches Android WebView javaScriptEnabled = true", "javascriptenabled", `\b(?:setJavaScriptEnabled\s*\(\s*true|javaScriptEnabled\s*=\s*true)\b`),
		},
	},
	{
		Name:       "C#",
		Extensions: []string{".cs"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches C# Process.Start()", "Process.Start", `\bProcess\.Start\s*\(`),
			secRule("crypto_deserialization", "added line matches insecure .NET BinaryFormatter", "BinaryFormatter", `\bBinaryFormatter\b`),
			secRule("crypto_deserialization", "added line matches custom TLS ServerCertificateCustomValidationCallback", "ServerCertificateCustomValidationCallback", `\bServerCertificateCustomValidationCallback\b`),
			secRule("network_api", "added line matches raw SqlCommand execution", "SqlCommand", `\bnew\s+SqlCommand\s*\(`),
		},
	},
	{
		Name:       "Swift",
		Extensions: []string{".swift"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches Swift Process/NSTask launch", "(", `\b(?:Process|NSTask)\s*\(`),
			secRule("network_api", "added line matches WebKit evaluateJavaScript()", "evaluateJavaScript", `\.evaluateJavaScript\s*\(`),
			secRule("crypto_deserialization", "added line matches Security SecTrustEvaluate", "SecTrustEvaluate", `\bSecTrustEvaluate\b`),
		},
	},
	{
		Name:       "PHP",
		Extensions: []string{".php", ".phtml"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches PHP shell_exec/passthru/proc_open()", "(", `\b(?:shell_exec|passthru|proc_open|system)\s*\(`),
			secRule("crypto_deserialization", "added line matches PHP unserialize()", "unserialize", `\bunserialize\s*\(`),
		},
	},
	{
		Name:       "Zig",
		Extensions: []string{".zig"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches Zig std.process.Child spawn", "process.Child", `\bstd\.process\.Child\b`),
			secRule("shell_exec", "added line matches Zig raw pointer cast (@ptrCast/@intFromPtr)", "@", `@(?:ptrCast|intFromPtr|alignCast)\s*\(`),
			secRule("shell_exec", "added line matches Zig posix.execve()", "execve", `\bexecve[A-Za-z]*\s*\(`),
		},
	},
	{
		Name:       "C/C++",
		Extensions: []string{".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches C/C++ system() or popen()", "(", `\b(?:system|popen)\s*\(`),
			secRule("crypto_deserialization", "added line matches unsafe C string/buffer API (strcpy/sprintf/gets)", "(", `\b(?:strcpy|strcat|sprintf|gets)\s*\(`),
		},
	},
	{
		Name:       "Dart",
		Extensions: []string{".dart"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches Dart Process.run/start()", "Process.", `\bProcess\.(?:run|runSync|start)\s*\(`),
			secRule("crypto_deserialization", "added line matches Dart HttpClient badCertificateCallback", "badCertificateCallback", `\bbadCertificateCallback\b`),
		},
	},
	{
		Name:       "Gleam",
		Extensions: []string{".gleam"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches Gleam shellout.command()", "shellout.command", `\bshellout\.command\s*\(`),
			secRule("crypto_deserialization", "added line matches BEAM binary_to_term deserialization", "binary_to_term", `\bbinary_to_term\b`),
		},
	},
	{
		Name:       "Elixir",
		Extensions: []string{".ex", ".exs"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches Elixir System.cmd() or :os.cmd()", ".cmd", `(?:\bSystem|:os)\.cmd\s*\(`),
			secRule("crypto_deserialization", "added line matches Elixir :erlang.binary_to_term()", "binary_to_term", `:erlang\.binary_to_term\s*\(`),
			secRule("shell_exec", "added line matches Elixir Code.eval_string/quoted/file()", "Code.eval_", `\bCode\.eval_(?:string|quoted|file)\s*\(`),
		},
	},
	{
		Name:       "Scala",
		Extensions: []string{".scala", ".sc"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches Scala Process() or ProcessBuilder()", "Process", `\b(?:Process|ProcessBuilder)\s*\(`),
			secRule("shell_exec", "added line matches Scala Runtime.getRuntime()", "Runtime.getRuntime", `\bRuntime\.getRuntime\s*\(`),
			secRule("crypto_deserialization", "added line matches Scala ObjectInputStream deserialization", "ObjectInputStream", `\bObjectInputStream\b`),
		},
	},
	{
		Name:       "Ruby",
		Extensions: []string{".rb", ".rake", ".gemspec"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches Ruby Open3/system() command execution", "(", `(?:\bOpen3\.[A-Za-z0-9_]+|\bsystem)\s*\(`),
			secRule("crypto_deserialization", "added line matches Ruby Marshal.load() or YAML.load()", ".load", `\b(?:Marshal|YAML)\.load\s*\(`),
			secRule("shell_exec", "added line matches Ruby instance_eval/class_eval", "_eval", `\b(?:instance|class|module)_eval\b`),
		},
	},
	{
		Name:       "Lua",
		Extensions: []string{".lua"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches Lua os.execute() or io.popen()", "(", `\b(?:os\.execute|io\.popen)\s*\(`),
			secRule("shell_exec", "added line matches Lua loadstring/dofile() dynamic code load", "(", `\b(?:loadstring|dofile|loadfile)\s*\(`),
		},
	},
	{
		Name:       "Perl",
		Extensions: []string{".pl", ".pm", ".t"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches Perl system() or qx// command execution", "", `(?:\bsystem\s*\(|\bqx\s*[/({])`),
			secRule("crypto_deserialization", "added line matches Perl Storable::thaw/retrieve() deserialization", "Storable::", `\bStorable::(?:thaw|retrieve)\s*\(`),
		},
	},
	{
		Name:       "Bats",
		Extensions: []string{".bats", ".sh", ".bash", ".zsh"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches shell curl/wget pipe-to-shell", "|", `\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b`),
			secRule("shell_exec", "added line matches shell eval command execution", "eval", `\beval\s+`),
			secRule("filesystem_symlink", "added line matches world-writable chmod 777", "chmod", `\bchmod\s+(?:-R\s+)?0?777\b`),
		},
	},
	{
		Name:       "PowerShell",
		Extensions: []string{".ps1", ".psm1", ".psd1"},
		HunkRules: []SecurityHunkRule{
			secRuleCI("shell_exec", "added line matches PowerShell Invoke-Expression / iex", "invoke-expression", `(?i)\bInvoke-Expression\b`),
			secRuleCI("shell_exec", "added line matches PowerShell iex alias", "iex", `(?i)\biex\s+`),
			secRuleCI("shell_exec", "added line matches PowerShell Start-Process", "start-process", `(?i)\bStart-Process\b`),
			secRuleCI("auth_crypto_secrets", "added line matches PowerShell ConvertTo-SecureString -AsPlainText", "asplaintext", `(?i)\bConvertTo-SecureString\b.*-AsPlainText\b`),
		},
	},
	{
		Name:       "R",
		Extensions: []string{".r", ".R", ".Rmd"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches R system/system2/shell() command execution", "(", `\b(?:system2?|shell)\s*\(`),
			secRule("shell_exec", "added line matches R eval(parse(...)) dynamic evaluation", "parse", `\beval\s*\(\s*parse\s*\(`),
		},
	},
	{
		Name:       "VB.NET",
		Extensions: []string{".vb"},
		HunkRules: []SecurityHunkRule{
			secRuleCI("shell_exec", "added line matches VB.NET Process.Start() or Shell()", "(", `(?i)\b(?:Process\.Start|Shell)\s*\(`),
			secRuleCI("crypto_deserialization", "added line matches insecure .NET BinaryFormatter", "binaryformatter", `(?i)\bBinaryFormatter\b`),
			secRuleCI("network_api", "added line matches raw VB.NET SqlCommand", "sqlcommand", `(?i)\bNew\s+SqlCommand\s*\(`),
		},
	},
	{
		Name:       "SQL",
		Extensions: []string{".sql"},
		HunkRules: []SecurityHunkRule{
			secRuleCI("auth_crypto_secrets", "added line matches SQL privilege GRANT/CREATE USER/ALTER ROLE", "", `(?i)\b(?:GRANT\s+ALL|GRANT\s+[A-Z_, ]+\s+ON|CREATE\s+USER|ALTER\s+ROLE)\b`),
			secRuleCI("shell_exec", "added line matches SQL dynamic EXECUTE IMMEDIATE or xp_cmdshell", "", `(?i)\b(?:EXECUTE\s+IMMEDIATE|xp_cmdshell)\b`),
		},
	},
	{
		Name:       "COBOL",
		Extensions: []string{".cbl", ".cob", ".cpy", ".cut"},
		HunkRules: []SecurityHunkRule{
			secRuleCI("shell_exec", "added line matches COBOL CALL 'SYSTEM' shell invocation", "system", `(?i)\bCALL\s+['"]SYSTEM['"]`),
			secRuleCI("network_api", "added line matches COBOL embedded EXEC SQL / EXEC CICS", "exec", `(?i)\bEXEC\s+(?:SQL|CICS)\b`),
		},
	},
	{
		Name:       "Terraform/OpenTofu",
		Extensions: []string{".tf", ".tfvars", ".tofu", ".hcl"},
		HunkRules: []SecurityHunkRule{
			secRule("shell_exec", "added line matches Terraform/OpenTofu local-exec provisioner", "local-exec", `\bprovisioner\s+"local-exec"`),
			secRule("network_api", "added line matches wide-open 0.0.0.0/0 CIDR block", "0.0.0.0/0", `0\.0\.0\.0/0`),
			secRule("auth_crypto_secrets", "added line matches wildcard IAM Principal/Action '*'", `"*"`, `(?i)\b(?:principal|actions?|resources?)\s*[:=]\s*(?:\[\s*)?"\*"`),
		},
	},
	{
		Name:       "OPA/Rego",
		Extensions: []string{".rego"},
		HunkRules: []SecurityHunkRule{
			secRule("network_api", "added line matches OPA/Rego outbound http.send()", "http.send", `\bhttp\.send\s*\(`),
			secRule("auth_crypto_secrets", "added line matches permissive default allow := true rule", "allow", `\bdefault\s+allow\s*:?=\s*true\b`),
		},
	},
	{
		Name:       "Helm",
		Extensions: []string{".tpl"},
		PathGlobs: []string{
			"charts/**/*.yaml",
			"charts/**/*.yml",
			"templates/**/*.yaml",
			"templates/**/*.yml",
			"Chart.yaml",
		},
		HunkRules: []SecurityHunkRule{
			secRule("auth_crypto_secrets", "added line matches privileged Kubernetes container securityContext", "privileged", `\bprivileged\s*:\s*true\b`),
			secRule("auth_crypto_secrets", "added line matches Kubernetes hostNetwork/hostPID/allowPrivilegeEscalation: true", "true", `\b(?:hostNetwork|hostPID|hostIPC|allowPrivilegeEscalation)\s*:\s*true\b`),
			secRule("auth_crypto_secrets", "added line matches Kubernetes runAsUser: 0 (root)", "runAsUser", `\brunAsUser\s*:\s*0\b`),
			secRule("network_api", "added line matches Helm lookup() cluster API query", "lookup", `\blookup\s+["'\$\.\(]`),
		},
	},
}

var (
	extToSecurityRules map[string][]SecurityHunkRule
	helmSecurityRules  []SecurityHunkRule
)

func init() {
	extToSecurityRules = make(map[string][]SecurityHunkRule, 64)
	for _, spec := range LanguageSecuritySpecs {
		seenExt := make(map[string]bool, len(spec.Extensions))
		for _, rawExt := range spec.Extensions {
			ext := strings.ToLower(rawExt)
			if seenExt[ext] {
				continue
			}
			seenExt[ext] = true
			extToSecurityRules[ext] = append(extToSecurityRules[ext], spec.HunkRules...)
		}
		if spec.Name == "Helm" {
			helmSecurityRules = append(helmSecurityRules, spec.HunkRules...)
		}
	}
}

func isHelmChartYAMLPath(norm string) bool {
	lowerNorm := strings.ToLower(norm)
	parts := posixParts(lowerNorm)
	if len(parts) == 0 {
		return false
	}
	lowerName := parts[len(parts)-1]
	if lowerName == "chart.yaml" {
		return true
	}
	if !(strings.HasSuffix(lowerName, ".yaml") || strings.HasSuffix(lowerName, ".yml")) {
		return false
	}
	dirParts := parts[:len(parts)-1]
	return slices.Contains(dirParts, "charts") || slices.Contains(dirParts, "templates")
}

func securityHunkRulesForPath(relPath string) []SecurityHunkRule {
	norm := normalizeMatchPath(relPath)
	if norm == "" {
		return nil
	}
	parts := posixParts(norm)
	if len(parts) == 0 {
		return nil
	}
	suffix := strings.ToLower(perfspecs.PosixSuffix(parts[len(parts)-1]))
	rules := extToSecurityRules[suffix]
	if isHelmChartYAMLPath(norm) {
		if len(rules) == 0 {
			return helmSecurityRules
		}
		combined := make([]SecurityHunkRule, 0, len(rules)+len(helmSecurityRules))
		combined = append(combined, rules...)
		combined = append(combined, helmSecurityRules...)
		return combined
	}
	return rules
}

var (
	indexSymlinkModeRE = regexp.MustCompile(`^index [0-9a-f]+\.\.[0-9a-f]+ 120000$`)
	diffHunkHeaderRE   = regexp.MustCompile(`^@@\s+-\d{1,12}(?:,\d{1,12})?\s+\+\d{1,12}(?:,\d{1,12})?\s+@@`)
	loopHeaderRE       = regexp.MustCompile(`(?i)^(?:async\s+)?(?:for|foreach|while|loop|until|perform\s+varying|\{\{-?\s*range)\b`)
	cobolLoopHeaderRE  = regexp.MustCompile(`(?i)^perform\s+varying\b`)
	sortCallRE         = regexp.MustCompile(`(?:\.sort|\bsorted)\s*\(`)

	// removedSafetyGuardRules detects deleted ("-") diff lines that remove
	// confinement, symlink, validation, redaction, rate-limit, crypto, or auth
	// safety guards across StewardKit's canonical languages.
	removedSafetyGuardRules = []SecurityHunkRule{
		secRule("removed_safety_guard", "deleted line removes os.OpenRoot containment guard", "OpenRoot", `\bos\.OpenRoot\b`),
		secRule("removed_safety_guard", "deleted line removes EnsureContained containment guard", "EnsureContained", `\bEnsureContained\b`),
		secRule("removed_safety_guard", "deleted line removes root-contained file I/O guard", "Root", `\b(?:OpenInRoot|OpenRegularInOpenRoot|ReadRegularUTF8In(?:Open)?Root|WriteFileAtomicInRoot)\b`),
		secRule("removed_safety_guard", "deleted line removes symlink/junction guard", "Symlink", `\b(?:Is(?:Info)?SymlinkOrJunction|CheckSymlinks)\b`),
		secRule("removed_safety_guard", "deleted line removes O_NOFOLLOW/reparse-point guard", "_", `\b(?:O_NOFOLLOW|FILE_FLAG_OPEN_REPARSE_POINT)\b`),
		secRule("removed_safety_guard", "deleted line removes ValidateRelPath guard", "ValidateRelPath", `\bValidateRelPath\b`),
		secRule("removed_safety_guard", "deleted line removes ValidateGitRef guard", "ValidateGitRef", `\bValidateGitRef\b`),
		secRule("removed_safety_guard", "deleted line removes ResolveSafeExecutable guard", "ResolveSafeExecutable", `\bResolveSafeExecutable\b`),
		secRule("removed_safety_guard", "deleted line removes ModeExcluded fail-closed guard", "ModeExcluded", `\bModeExcluded\b`),
		secRuleCI("removed_safety_guard", "deleted line removes input validation guard", "validate", `(?i)\bvalidate_?input\b`),
		secRule("removed_safety_guard", "deleted line removes secret redaction guard", "Redact", `\b(?:RedactSecrets(?:InText)?|RedactDocumentLine)\b`),
		secRule("removed_safety_guard", "deleted line removes SetEscapeHTML encoding guard", "SetEscapeHTML", `\bSetEscapeHTML\b`),
		secRuleCI("removed_safety_guard", "deleted line removes sanitize guard", "sanitize", `(?i)\bsanitize[A-Za-z0-9_]*\s*\(`),
		secRule("removed_safety_guard", "deleted line removes io.LimitReader size cap guard", "LimitReader", `\bLimitReader\b`),
		secRule("removed_safety_guard", "deleted line removes constant-time comparison guard", "", `\b(?:ConstantTimeCompare|compare_digest|timingSafeEqual)\b`),
		secRuleCI("removed_safety_guard", "deleted line removes rate-limit guard", "limit", `(?i)\brate_?limit(?:er)?\b`),
		secRuleCI("removed_safety_guard", "deleted line removes authorization guard", "auth", `(?i)\b(?:require_?auth|authorize(?:d|Request|User)?)\s*\(`),
		secRuleCI("removed_safety_guard", "deleted line removes auth/permission decorator or attribute", "", `(?i)(?:@(?:login_required|permission_required|requires_auth|PreAuthorize|Secured|RolesAllowed)\b|\[Authorize(?:\b|\())`),
		secRuleCI("removed_safety_guard", "deleted line removes token/signature verification guard", "verify", `(?i)\bverify_?(?:token|jwt|signature|hmac)\s*\(`),
		secRuleCI("removed_safety_guard", "deleted line removes permission check guard", "permission", `(?i)\b(?:check|has|require)_?permissions?\s*\(`),
		secRuleCI("removed_safety_guard", "deleted line removes CSRF protection guard", "csrf", `(?i)\b(?:csrf_?protect|verify_?csrf|check_?csrf|csrf_?token|csrfProtect|ValidateAntiForgeryToken)\b`),
		secRule("removed_safety_guard", "deleted line removes TLS MinVersion guard", "VersionTLS", `\bMinVersion\s*:\s*tls\.VersionTLS`),
	}

	authCryptoTokens = map[string]bool{
		"auth":         true,
		"authn":        true,
		"authz":        true,
		"oauth":        true,
		"oauth2":       true,
		"security":     true,
		"appsec":       true,
		"crypto":       true,
		"cryptography": true,
		"secret":       true,
		"secrets":      true,
		"token":        true,
		"tokens":       true,
		"session":      true,
		"sessions":     true,
		"permission":   true,
		"permissions":  true,
		"rbac":         true,
		"acl":          true,
		"jwt":          true,
		"key":          true,
		"keys":         true,
		"apikey":       true,
		"cert":         true,
		"certs":        true,
		"certificate":  true,
		"certificates": true,
	}

	dependencyFilenames = map[string]bool{
		"pyproject.toml":      true,
		"uv.lock":             true,
		"poetry.lock":         true,
		"pipfile":             true,
		"pipfile.lock":        true,
		"package.json":        true,
		"package-lock.json":   true,
		"yarn.lock":           true,
		"pnpm-lock.yaml":      true,
		"bun.lock":            true,
		"bun.lockb":           true,
		"cargo.toml":          true,
		"cargo.lock":          true,
		"go.mod":              true,
		"go.sum":              true,
		"pom.xml":             true,
		"build.gradle":        true,
		"build.gradle.kts":    true,
		"settings.gradle":     true,
		"settings.gradle.kts": true,
		"gradle.lockfile":     true,
		"package.swift":       true,
		"package.resolved":    true,
		"composer.json":       true,
		"composer.lock":       true,
		"build.zig":           true,
		"build.zig.zon":       true,
		"cmakelists.txt":      true,
		"conanfile.txt":       true,
		"conanfile.py":        true,
		"vcpkg.json":          true,
		"pubspec.yaml":        true,
		"pubspec.lock":        true,
		"gleam.toml":          true,
		"manifest.toml":       true,
		"mix.exs":             true,
		"mix.lock":            true,
		"build.sbt":           true,
		"gemfile":             true,
		"gemfile.lock":        true,
		"cpanfile":            true,
		"makefile.pl":         true,
		"build.pl":            true,
		"renv.lock":           true,
		"chart.yaml":          true,
		"chart.lock":          true,
		".terraform.lock.hcl": true,
		"versions.tf":         true,
	}

	perfSkippedDirs = map[string]bool{
		"tests":     true,
		"test":      true,
		"__tests__": true,
		"docs":      true,
	}

	perfDBQueryTokens = map[string]bool{
		"query":      true,
		"queries":    true,
		"repo":       true,
		"repository": true,
		"store":      true,
		"cache":      true,
		"index":      true,
		"migration":  true,
		"schema":     true,
	}

	perfParserPipelineTokens = map[string]bool{
		"parser":     true,
		"lexer":      true,
		"scanner":    true,
		"tokenizer":  true,
		"worker":     true,
		"pipeline":   true,
		"codec":      true,
		"serializer": true,
		"renderer":   true,
	}

	perfUIShaderExts = map[string]bool{
		".tsx":      true,
		".jsx":      true,
		".vue":      true,
		".svelte":   true,
		".wgsl":     true,
		".glsl":     true,
		".hlsl":     true,
		".gdshader": true,
	}

	hunkSecurityRules = []hunkCategoryRules{
		{
			category: "shell_exec",
			rules: []hunkPatternRule{
				{"added line matches subprocess", "subprocess", regexp.MustCompile(`\bsubprocess\b`)},
				{"added line matches os.system", "os.system", regexp.MustCompile(`\bos\.system\b`)},
				{"added line matches os.popen", "os.popen", regexp.MustCompile(`\bos\.popen\b`)},
				{"added line matches shell=True", "shell", regexp.MustCompile(`\bshell\s*=\s*True\b`)},
				{"added line matches eval(", "eval", regexp.MustCompile(`\beval\s*\(`)},
				{"added line matches exec(", "exec", regexp.MustCompile(`\bexec\s*\(`)},
				{"added line matches shutil.which", "shutil.which", regexp.MustCompile(`\bshutil\.which\b`)},
			},
		},
		{
			category: "filesystem_symlink",
			rules: []hunkPatternRule{
				{"added line matches O_NOFOLLOW", "O_NOFOLLOW", regexp.MustCompile(`\bO_NOFOLLOW\b`)},
				{"added line matches symlink", "symlink", regexp.MustCompile(`\bsymlink(?:_to)?\b`)},
				{"added line matches isjunction", "isjunction", regexp.MustCompile(`\bisjunction\b`)},
				{"added line matches assert_contained_path", "assert_contained_path", regexp.MustCompile(`\bassert_contained_path\b`)},
				{"added line matches chmod", "chmod", regexp.MustCompile(`\bchmod\b`)},
				{"added line matches chown", "chown", regexp.MustCompile(`\bchown\b`)},
				{"added line matches os.open", "os.open", regexp.MustCompile(`\bos\.open\b`)},
				{"added line matches tempfile", "tempfile", regexp.MustCompile(`\btempfile\b`)},
			},
		},
		{
			category: "network_api",
			rules: []hunkPatternRule{
				{"added line matches urllib", "urllib", regexp.MustCompile(`\burllib\b`)},
				{"added line matches http.client", "http.client", regexp.MustCompile(`\bhttp\.client\b`)},
				{"added line matches requests.", "requests.", regexp.MustCompile(`\brequests\.`)},
				{"added line matches httpx.", "httpx.", regexp.MustCompile(`\bhttpx\.`)},
				{"added line matches aiohttp", "aiohttp", regexp.MustCompile(`\baiohttp\b`)},
				{"added line matches fetch(", "fetch", regexp.MustCompile(`\bfetch\s*\(`)},
				{"added line matches gh api", "api", regexp.MustCompile(`\bgh\s+api\b`)},
			},
		},
		{
			category: "ci_permissions_secrets",
			rules: []hunkPatternRule{
				{"added line matches create-github-app-token", "create-github-app-token", regexp.MustCompile(`create-github-app-token`)},
				{"added line matches permissions:", "permissions", regexp.MustCompile(`\bpermissions\s*:`)},
				{"added line matches secrets.", "secrets.", regexp.MustCompile(`\bsecrets\.`)},
				{"added line matches GITHUB_TOKEN", "GITHUB_TOKEN", regexp.MustCompile(`\bGITHUB_TOKEN\b`)},
				{"added line matches id-token:", "id-token", regexp.MustCompile(`\bid-token\s*:`)},
			},
		},
		{
			category: "crypto_deserialization",
			rules: []hunkPatternRule{
				{"added line matches pickle", "pickle", regexp.MustCompile(`\bpickle\b`)},
				{"added line matches yaml.load", "yaml.load", regexp.MustCompile(`\byaml\.load\b`)},
				{"added line matches hashlib", "hashlib", regexp.MustCompile(`\bhashlib\b`)},
				{"added line matches hmac", "hmac", regexp.MustCompile(`\bhmac\b`)},
				{"added line matches ssl.", "ssl.", regexp.MustCompile(`\bssl\.`)},
				{"added line matches jwt", "jwt", regexp.MustCompile(`\bjwt\b`)},
			},
		},
	}

	hunkPerformanceRules = []hunkCategoryRules{
		{
			category: "nested_loops_complexity",
			rules: []hunkPatternRule{
				{"added line matches itertools.product(", "itertools.product", regexp.MustCompile(`\bitertools\.product\s*\(`)},
			},
		},
		{
			category: "regex_scanning",
			rules: []hunkPatternRule{
				{"added line matches re.compile(", "re.compile", regexp.MustCompile(`\bre\.compile\s*\(`)},
				{"added line matches re.search(", "re.search", regexp.MustCompile(`\bre\.search\s*\(`)},
				{"added line matches re.match(", "re.match", regexp.MustCompile(`\bre\.match\s*\(`)},
				{"added line matches re.findall(", "re.findall", regexp.MustCompile(`\bre\.findall\s*\(`)},
				{"added line matches re.finditer(", "re.finditer", regexp.MustCompile(`\bre\.finditer\s*\(`)},
				{"added line matches re.sub(", "re.sub", regexp.MustCompile(`\bre\.sub\s*\(`)},
				{"added line matches Regex::new(", "Regex::new", regexp.MustCompile(`\bRegex::new\s*\(`)},
				{"added line matches regexp.MustCompile(", "regexp.MustCompile", regexp.MustCompile(`\bregexp\.MustCompile\s*\(`)},
			},
		},
		{
			category: "filesystem_io",
			rules: []hunkPatternRule{
				{"added line matches os.walk", "os.walk", regexp.MustCompile(`\bos\.walk\s*\(`)},
				{"added line matches rglob", "rglob", regexp.MustCompile(`\brglob\s*\(`)},
				{"added line matches glob", ".glob", regexp.MustCompile(`\.glob\s*\(`)},
				{"added line matches os.scandir", "os.scandir", regexp.MustCompile(`\bos\.scandir\s*\(`)},
				{"added line matches read_text", ".read_text", regexp.MustCompile(`\.read_text\s*\(`)},
				{"added line matches read_bytes", ".read_bytes", regexp.MustCompile(`\.read_bytes\s*\(`)},
				{"added line matches fs.readFileSync", "fs.readFileSync", regexp.MustCompile(`\bfs\.readFileSync\s*\(`)},
				{"added line matches os.ReadFile", "os.ReadFile", regexp.MustCompile(`\bos\.ReadFile\s*\(`)},
			},
		},
		{
			category: "db_orm_query",
			rules: []hunkPatternRule{
				{"added line matches SELECT ", "SELECT", regexp.MustCompile(`\bSELECT\s+`)},
				{"added line matches JOIN ", "JOIN", regexp.MustCompile(`\bJOIN\s+`)},
				{"added line matches .execute(", ".execute", regexp.MustCompile(`\.execute\s*\(`)},
				{"added line matches .executemany(", ".executemany", regexp.MustCompile(`\.executemany\s*\(`)},
				{"added line matches .fetchall(", ".fetchall", regexp.MustCompile(`\.fetchall\s*\(`)},
				{"added line matches .objects.", ".objects.", regexp.MustCompile(`\.objects\.`)},
				{"added line matches .query(", ".query", regexp.MustCompile(`\.query\s*\(`)},
			},
		},
		{
			category: "network_subprocess",
			rules: []hunkPatternRule{
				{"added line matches subprocess.run(", "subprocess.run", regexp.MustCompile(`\bsubprocess\.run\s*\(`)},
				{"added line matches subprocess.Popen(", "subprocess.Popen", regexp.MustCompile(`\bsubprocess\.Popen\s*\(`)},
				{"added line matches requests.", "requests.", regexp.MustCompile(`\brequests\.`)},
				{"added line matches httpx.", "httpx.", regexp.MustCompile(`\bhttpx\.`)},
				{"added line matches urllib.", "urllib.", regexp.MustCompile(`\burllib\.`)},
				{"added line matches fetch(", "fetch", regexp.MustCompile(`\bfetch\s*\(`)},
			},
		},
		{
			category: "serialization_compression",
			rules: []hunkPatternRule{
				{"added line matches json.loads(", "json.loads", regexp.MustCompile(`\bjson\.loads\s*\(`)},
				{"added line matches json.dumps(", "json.dumps", regexp.MustCompile(`\bjson\.dumps\s*\(`)},
				{"added line matches csv.reader(", "csv.reader", regexp.MustCompile(`\bcsv\.reader\s*\(`)},
				{"added line matches gzip.", "gzip.", regexp.MustCompile(`\bgzip\.`)},
				{"added line matches zlib.", "zlib.", regexp.MustCompile(`\bzlib\.`)},
				{"added line matches tarfile.", "tarfile.", regexp.MustCompile(`\btarfile\.`)},
				{"added line matches zipfile.", "zipfile.", regexp.MustCompile(`\bzipfile\.`)},
			},
		},
		{
			category: "concurrency_locks",
			rules: []hunkPatternRule{
				{"added line matches threading.", "threading.", regexp.MustCompile(`\bthreading\.`)},
				{"added line matches asyncio.", "asyncio.", regexp.MustCompile(`\basyncio\.`)},
				{"added line matches multiprocessing.", "multiprocessing.", regexp.MustCompile(`\bmultiprocessing\.`)},
				{"added line matches Lock(", "Lock", regexp.MustCompile(`\bLock\s*\(`)},
				{"added line matches RLock(", "RLock", regexp.MustCompile(`\bRLock\s*\(`)},
				{"added line matches Semaphore(", "Semaphore", regexp.MustCompile(`\bSemaphore\s*\(`)},
			},
		},
	}
)

func normalizeMatchPath(relPath string) string {
	norm := filepath.ToSlash(relPath)
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	return strings.TrimLeft(norm, "/")
}

func posixParts(norm string) []string {
	raw := strings.Split(norm, "/")
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		if p != "" && p != "." {
			out = append(out, p)
		}
	}
	return out
}

func isASCIIUpper(b byte) bool {
	return b >= 'A' && b <= 'Z'
}

func isASCIILower(b byte) bool {
	return b >= 'a' && b <= 'z'
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// splitAcronymBoundary inserts '_' between [A-Z] and [A-Z][a-z] in O(N) time.
func splitAcronymBoundary(s string) (string, bool) {
	n := len(s)
	if n < 3 {
		return s, false
	}
	changed := false
	for i := 1; i+1 < n; i++ {
		if isASCIIUpper(s[i-1]) && isASCIIUpper(s[i]) && isASCIILower(s[i+1]) {
			changed = true
			break
		}
	}
	if !changed {
		return s, false
	}
	var b strings.Builder
	b.Grow(n + 4)
	for i := 0; i < n; i++ {
		if i >= 1 && i+1 < n && isASCIIUpper(s[i-1]) && isASCIIUpper(s[i]) && isASCIILower(s[i+1]) {
			b.WriteByte('_')
		}
		b.WriteByte(s[i])
	}
	return b.String(), true
}

// appendCamelAlnumTokens splits [a-z0-9][A-Z] boundaries, lowercases, and extracts
// deduplicated [a-z0-9]+ tokens in a single O(N) pass.
func appendCamelAlnumTokens(s string, seen map[string]bool, out *[]string) {
	var cur []byte
	flush := func() {
		if len(cur) == 0 {
			return
		}
		tok := string(cur)
		if !seen[tok] {
			seen[tok] = true
			*out = append(*out, tok)
		}
		cur = cur[:0]
	}

	n := len(s)
	for i := 0; i < n; i++ {
		ch := s[i]
		if !isASCIIAlnum(ch) {
			flush()
			continue
		}
		if i > 0 && isASCIIUpper(ch) && (isASCIILower(s[i-1]) || (s[i-1] >= '0' && s[i-1] <= '9')) {
			flush()
		}
		if isASCIIUpper(ch) {
			ch += 'a' - 'A'
		}
		cur = append(cur, ch)
	}
	flush()
}

func extractPathTokens(parts []string) []string {
	var tokens []string
	seen := make(map[string]bool)
	for _, part := range parts {
		if split, changed := splitAcronymBoundary(part); changed {
			appendCamelAlnumTokens(split, seen, &tokens)
		}
		appendCamelAlnumTokens(part, seen, &tokens)
	}
	return tokens
}

func detectPathSecurityCategories(relPath string) [][2]string {
	norm := normalizeMatchPath(relPath)
	if norm == "" {
		return nil
	}
	parts := posixParts(norm)
	if len(parts) == 0 {
		return nil
	}
	name := parts[len(parts)-1]
	lowerName := strings.ToLower(name)
	lowerNorm := strings.ToLower(norm)

	var hits [][2]string
	if strings.HasPrefix(lowerNorm, ".github/workflows/") || strings.HasPrefix(lowerNorm, ".github/actions/") {
		hits = append(hits, [2]string{"ci_workflow", "path under .github/workflows or .github/actions"})
	}
	if strings.HasPrefix(lowerNorm, "scripts/") ||
		strings.HasPrefix(lowerName, "dockerfile") ||
		strings.HasPrefix(lowerName, "docker-compose") ||
		strings.HasSuffix(lowerName, ".tf") ||
		strings.HasSuffix(lowerName, ".tfvars") ||
		strings.HasSuffix(lowerName, ".tofu") ||
		strings.HasSuffix(lowerName, ".hcl") ||
		strings.HasSuffix(lowerName, ".rego") ||
		strings.HasSuffix(lowerName, ".tpl") ||
		strings.HasSuffix(lowerName, ".sh") ||
		strings.HasSuffix(lowerName, ".bash") ||
		strings.HasSuffix(lowerName, ".zsh") ||
		strings.HasSuffix(lowerName, ".ps1") ||
		isHelmChartYAMLPath(norm) ||
		lowerName == "makefile" ||
		strings.HasPrefix(lowerName, "makefile.") {
		hits = append(hits, [2]string{"build_release_script", "build, container, IaC, or release script path"})
	}
	if dependencyFilenames[lowerName] ||
		name == "DESCRIPTION" ||
		(strings.HasPrefix(lowerName, "requirements") && strings.HasSuffix(lowerName, ".txt")) ||
		strings.HasSuffix(lowerName, ".csproj") ||
		strings.HasSuffix(lowerName, ".vbproj") ||
		strings.HasSuffix(lowerName, ".fsproj") ||
		strings.HasSuffix(lowerName, ".rockspec") ||
		strings.HasSuffix(lowerName, ".psd1") ||
		strings.HasSuffix(lowerName, ".gemspec") {
		hits = append(hits, [2]string{"dependencies_packaging", "dependency or packaging manifest (" + name + ")"})
	}
	if lowerName == ".stewardkit.toml" {
		hits = append(hits, [2]string{"workflow_policy_config", "workflow policy/tests.command config"})
	}

	var matchedTokens []string
	for _, tok := range extractPathTokens(parts) {
		if authCryptoTokens[tok] {
			matchedTokens = append(matchedTokens, tok)
		}
	}
	if len(matchedTokens) > 0 {
		hits = append(hits, [2]string{
			"auth_crypto_secrets",
			"path matches auth/crypto/secrets token(s): " + strings.Join(matchedTokens, ", "),
		})
	}
	return hits
}

func isPerfSkippedParts(norm string, partsLower []string, lowerName string) bool {
	if len(partsLower) == 0 {
		return true
	}
	if norm != "" && testparsers.MatchesTestPath(norm) {
		return true
	}
	for _, part := range partsLower[:len(partsLower)-1] {
		if perfSkippedDirs[part] {
			return true
		}
	}
	if strings.HasSuffix(lowerName, ".md") ||
		strings.HasSuffix(lowerName, ".markdown") ||
		strings.HasSuffix(lowerName, ".rst") {
		return true
	}
	if norm != "" {
		origParts := posixParts(norm)
		if len(origParts) > 0 && testparsers.UnsupportedTestFileRe.MatchString(origParts[len(origParts)-1]) {
			return true
		}
	}
	if strings.HasPrefix(lowerName, "test_") {
		return true
	}
	return strings.Contains(lowerName, "_test.") ||
		strings.Contains(lowerName, ".test.") ||
		strings.Contains(lowerName, ".spec.")
}

func isPerfSkippedPath(relPath string) bool {
	norm := normalizeMatchPath(relPath)
	if norm == "" {
		return true
	}
	partsLower := posixParts(strings.ToLower(norm))
	if len(partsLower) == 0 {
		return true
	}
	return isPerfSkippedParts(norm, partsLower, partsLower[len(partsLower)-1])
}

func detectPathPerformanceCategories(relPath string) [][2]string {
	norm := normalizeMatchPath(relPath)
	if norm == "" {
		return nil
	}
	parts := posixParts(norm)
	if len(parts) == 0 {
		return nil
	}
	partsLower := make([]string, len(parts))
	for i, p := range parts {
		partsLower[i] = strings.ToLower(p)
	}
	name := parts[len(parts)-1]
	lowerName := partsLower[len(partsLower)-1]
	if isPerfSkippedParts(norm, partsLower, lowerName) {
		return nil
	}
	lowerNorm := strings.ToLower(norm)
	suffix := strings.ToLower(perfspecs.PosixSuffix(name))

	var hits [][2]string
	tokens := extractPathTokens(parts)

	if strings.HasSuffix(lowerName, ".sql") {
		hits = append(hits, [2]string{"database_query", "SQL file (" + name + ")"})
	}
	if strings.HasPrefix(lowerNorm, "migrations/") || slices.Contains(partsLower[:len(partsLower)-1], "migrations") {
		hits = append(hits, [2]string{"database_query", "database migration path"})
	}
	var dbTokens []string
	for _, tok := range tokens {
		if perfDBQueryTokens[tok] {
			dbTokens = append(dbTokens, tok)
		}
	}
	if len(dbTokens) > 0 {
		hits = append(hits, [2]string{
			"database_query",
			"path matches database/cache/query token(s): " + strings.Join(dbTokens, ", "),
		})
	}

	var parserTokens []string
	for _, tok := range tokens {
		if perfParserPipelineTokens[tok] {
			parserTokens = append(parserTokens, tok)
		}
	}
	if len(parserTokens) > 0 {
		hits = append(hits, [2]string{
			"parser_pipeline",
			"path matches parser/pipeline/worker token(s): " + strings.Join(parserTokens, ", "),
		})
	}

	if perfUIShaderExts[suffix] {
		hits = append(hits, [2]string{"ui_shader_render", "UI/shader render file (" + suffix + ")"})
	}

	seenCats := make(map[string]bool, len(hits))
	for _, h := range hits {
		seenCats[h[0]] = true
	}
	for _, item := range perfspecs.PathCategoriesForPath(norm) {
		if !seenCats[item[0]] {
			seenCats[item[0]] = true
			hits = append(hits, item)
		}
	}
	return hits
}

func scanLeadingIndent(line string) (indent int, idx int) {
	n := len(line)
	for idx < n {
		switch line[idx] {
		case ' ':
			indent++
			idx++
		case '\t':
			indent = ((indent / 4) + 1) * 4
			idx++
		default:
			goto afterIndent
		}
	}
afterIndent:
	for idx < n {
		r, size := utf8.DecodeRuneInString(line[idx:])
		if !unicode.IsSpace(r) {
			break
		}
		idx += size
	}
	return indent, idx
}

func decodeDiffCQuotedPath(raw string) (string, bool) {
	if len(raw) < 2 || raw[0] != '"' {
		return "", false
	}
	buf := make([]byte, 0, len(raw))
	i := 1
	n := len(raw)
	for i < n {
		ch := raw[i]
		if ch == '"' {
			return string(buf), true
		}
		if ch != '\\' {
			buf = append(buf, ch)
			i++
			continue
		}
		if i+1 >= n {
			return "", false
		}
		esc := raw[i+1]
		switch esc {
		case 'a':
			buf = append(buf, '\a')
			i += 2
		case 'b':
			buf = append(buf, '\b')
			i += 2
		case 't':
			buf = append(buf, '\t')
			i += 2
		case 'n':
			buf = append(buf, '\n')
			i += 2
		case 'v':
			buf = append(buf, '\v')
			i += 2
		case 'f':
			buf = append(buf, '\f')
			i += 2
		case 'r':
			buf = append(buf, '\r')
			i += 2
		case '"', '\\':
			buf = append(buf, esc)
			i += 2
		default:
			if esc >= '0' && esc <= '7' && i+3 < n &&
				raw[i+2] >= '0' && raw[i+2] <= '7' &&
				raw[i+3] >= '0' && raw[i+3] <= '7' {
				val := (int(esc-'0') << 6) | (int(raw[i+2]-'0') << 3) | int(raw[i+3]-'0')
				if val <= 0xff {
					buf = append(buf, byte(val))
					i += 4
					continue
				}
			}
			buf = append(buf, esc)
			i += 2
		}
	}
	return "", false
}

func parseDiffHeaderPath(rawTarget, stripPrefix, repoSubpath string, caseInsensitive bool) string {
	target := rawTarget
	if target == "" {
		return ""
	}
	if target[0] == '"' {
		if decoded, ok := decodeDiffCQuotedPath(target); ok {
			target = decoded
		}
	} else if tab := strings.IndexByte(target, '\t'); tab >= 0 {
		target = target[:tab]
	}
	if target == "" || target == "/dev/null" {
		return ""
	}
	if len(target) >= 2 && target[0] == '"' && target[len(target)-1] == '"' {
		if decoded, ok := decodeDiffCQuotedPath(target); ok {
			target = decoded
		} else {
			target = target[1 : len(target)-1]
		}
	}
	gitPath := strings.TrimPrefix(target, stripPrefix)
	rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
	if inside {
		if rel == "." {
			return ""
		}
		return rel
	}
	if repoSubpath != "" {
		return ""
	}
	return gitPath
}

func parseDiffPlusPath(rawLine, repoSubpath string, caseInsensitive bool) string {
	return parseDiffHeaderPath(rawLine[4:], "b/", repoSubpath, caseInsensitive)
}

func parseDiffMinusPath(rawLine, repoSubpath string, caseInsensitive bool) string {
	return parseDiffHeaderPath(rawLine[4:], "a/", repoSubpath, caseInsensitive)
}

func normalizeAuditMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "always":
		return "always"
	case "off":
		return "off"
	default:
		return "auto"
	}
}

func isRemovedGuardSkippedDocPath(relPath string) bool {
	lower := strings.ToLower(normalizeMatchPath(relPath))
	return strings.HasSuffix(lower, ".md") ||
		strings.HasSuffix(lower, ".markdown") ||
		strings.HasSuffix(lower, ".rst") ||
		strings.HasSuffix(lower, ".txt")
}

// matchAuditPathSegments matches pathSegs against patSegs where "**" matches
// zero or more path segments and all other segments use path.Match, using O(M*N)
// iterative DP with zero exponential backtracking.
func matchAuditPathSegments(patSegs, pathSegs []string) bool {
	m := len(patSegs)
	n := len(pathSegs)
	dp := make([]bool, n+1)
	dp[0] = true
	for i := 0; i < m; i++ {
		next := make([]bool, n+1)
		p := patSegs[i]
		if p == "**" {
			seen := false
			for j := 0; j <= n; j++ {
				if dp[j] {
					seen = true
				}
				next[j] = seen
			}
		} else {
			for j := 0; j < n; j++ {
				if !dp[j] {
					continue
				}
				if matched, err := path.Match(p, pathSegs[j]); err == nil && matched {
					next[j+1] = true
				}
			}
		}
		dp = next
	}
	return dp[n]
}

// matchAuditPathPattern matches a repo-relative file path against a configured
// bar.security_audit_paths / bar.performance_audit_paths entry.
// Supports exact paths, directory prefixes (when pattern contains no glob
// metacharacters), basename globs without '/' (e.g. "*.sql"), and multi-segment
// globs including "**".
func matchAuditPathPattern(relPath, pattern string, caseInsensitive bool) bool {
	normPath := normalizeMatchPath(relPath)
	normPat := strings.TrimRight(normalizeMatchPath(pattern), "/")
	if normPath == "" || normPat == "" {
		return false
	}
	if caseInsensitive {
		normPath = strings.ToLower(normPath)
		normPat = strings.ToLower(normPat)
	}
	hasGlob := strings.ContainsAny(normPat, "*?[")
	if !hasGlob {
		return normPath == normPat || strings.HasPrefix(normPath, normPat+"/")
	}
	if !strings.Contains(normPat, "/") {
		base := path.Base(normPath)
		matched, err := path.Match(normPat, base)
		return err == nil && matched
	}
	return matchAuditPathSegments(posixParts(normPat), posixParts(normPath))
}

func extractDiffHeaderDstPath(rawLine, repoSubpath string, caseInsensitive bool) string {
	rest := strings.TrimPrefix(rawLine, "diff --git ")
	if rest == "" {
		return ""
	}
	gitPath := ""
	if len(rest) >= 5 && len(rest)%2 == 1 && strings.HasPrefix(rest, "a/") {
		mid := len(rest) / 2
		if rest[mid] == ' ' && rest[mid+1:mid+3] == "b/" && rest[2:mid] == rest[mid+3:] {
			gitPath = rest[mid+3:]
		}
	}
	if gitPath == "" {
		if strings.HasSuffix(rest, `"`) {
			if idx := strings.LastIndex(rest, ` "b/`); idx >= 0 {
				gitPath = rest[idx+4 : len(rest)-1]
			}
		}
		if gitPath == "" {
			if idx := strings.LastIndex(rest, " b/"); idx >= 0 {
				gitPath = rest[idx+3:]
			} else if idx := strings.LastIndexByte(rest, ' '); idx >= 0 {
				cand := rest[idx+1:]
				if len(cand) >= 2 && cand[0] == '"' && cand[len(cand)-1] == '"' {
					cand = cand[1 : len(cand)-1]
				}
				gitPath = strings.TrimPrefix(cand, "b/")
			}
		}
	}
	if gitPath == "" {
		return ""
	}
	rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
	if inside {
		return rel
	}
	return gitPath
}

type diffRecordKind uint8

const (
	diffRecSymlink diffRecordKind = iota + 1
	diffRecAdded
	diffRecDeleted
	diffRecContext
	diffRecFilePath
)

func walkDiffRecords(diffText, repoSubpath string, caseInsensitive bool, fn func(kind diffRecordKind, path string, hunkIdx int, text string)) {
	if diffText == "" {
		return
	}
	currentPath := ""
	currentOldPath := ""
	headerFallbackPath := ""
	inHunk := false
	inBinary := false
	hunkIndex := 0
	pendingSymlinkMode := false

	pos := 0
	totalLen := len(diffText)
	for pos <= totalLen {
		nl := strings.IndexByte(diffText[pos:], '\n')
		var end, nextPos int
		if nl < 0 {
			end = totalLen
			nextPos = totalLen + 1
		} else {
			end = pos + nl
			nextPos = end + 1
		}
		rawLine := diffText[pos:end]
		if len(rawLine) > 0 && rawLine[len(rawLine)-1] == '\r' {
			rawLine = rawLine[:len(rawLine)-1]
		}
		pos = nextPos

		if strings.HasPrefix(rawLine, "diff --git ") {
			if pendingSymlinkMode {
				target := currentPath
				if target == "" {
					target = headerFallbackPath
				}
				if target != "" {
					fn(diffRecSymlink, target, hunkIndex, "")
				}
				pendingSymlinkMode = false
			}
			inHunk = false
			inBinary = false
			currentPath = ""
			currentOldPath = ""
			headerFallbackPath = extractDiffHeaderDstPath(rawLine, repoSubpath, caseInsensitive)
			continue
		}
		if inBinary {
			continue
		}
		if !inHunk && (strings.HasPrefix(rawLine, "Binary files ") || rawLine == "GIT binary patch") {
			inBinary = true
			currentPath = ""
			currentOldPath = ""
			continue
		}
		if !inHunk && (rawLine == "new file mode 120000" || rawLine == "new mode 120000" || indexSymlinkModeRE.MatchString(rawLine)) {
			pendingSymlinkMode = true
			continue
		}
		if !inHunk {
			if src, ok := strings.CutPrefix(rawLine, "rename from "); ok {
				if p := parseDiffHeaderPath(src, "", repoSubpath, caseInsensitive); p != "" {
					currentOldPath = p
					fn(diffRecFilePath, p, hunkIndex, "")
				}
				continue
			}
			if dest, ok := strings.CutPrefix(rawLine, "rename to "); ok {
				if p := parseDiffHeaderPath(dest, "", repoSubpath, caseInsensitive); p != "" {
					headerFallbackPath = p
					fn(diffRecFilePath, p, hunkIndex, "")
				}
				continue
			}
			if dest, ok := strings.CutPrefix(rawLine, "copy to "); ok {
				if p := parseDiffHeaderPath(dest, "", repoSubpath, caseInsensitive); p != "" {
					headerFallbackPath = p
					fn(diffRecFilePath, p, hunkIndex, "")
				}
				continue
			}
		}
		if !inHunk && strings.HasPrefix(rawLine, "--- ") {
			currentOldPath = parseDiffMinusPath(rawLine, repoSubpath, caseInsensitive)
			if currentOldPath != "" {
				fn(diffRecFilePath, currentOldPath, hunkIndex, "")
			}
			continue
		}
		if !inHunk && strings.HasPrefix(rawLine, "+++ ") {
			currentPath = parseDiffPlusPath(rawLine, repoSubpath, caseInsensitive)
			if currentPath != "" {
				fn(diffRecFilePath, currentPath, hunkIndex, "")
			}
			if pendingSymlinkMode && currentPath != "" {
				fn(diffRecSymlink, currentPath, hunkIndex, "")
				pendingSymlinkMode = false
			}
			continue
		}
		if strings.HasPrefix(rawLine, "@@ ") {
			if diffHunkHeaderRE.MatchString(rawLine) {
				inHunk = true
				hunkIndex++
			}
			continue
		}
		if !inHunk {
			continue
		}
		if strings.HasPrefix(rawLine, "+") {
			if currentPath != "" {
				fn(diffRecAdded, currentPath, hunkIndex, rawLine[1:])
			}
		} else if strings.HasPrefix(rawLine, "-") {
			delPath := currentPath
			if delPath == "" {
				delPath = currentOldPath
			}
			if delPath != "" {
				fn(diffRecDeleted, delPath, hunkIndex, rawLine[1:])
			}
		} else if strings.HasPrefix(rawLine, " ") {
			if currentPath != "" {
				fn(diffRecContext, currentPath, hunkIndex, rawLine[1:])
			}
		}
	}

	if pendingSymlinkMode {
		target := currentPath
		if target == "" {
			target = headerFallbackPath
		}
		if target != "" {
			fn(diffRecSymlink, target, hunkIndex, "")
		}
	}
}

// EvaluateAuditSurfaces deterministically evaluates security and performance
// audit enablement, requirement, and surface triggers honoring tri-state modes
// ("auto", "always", "off"), configured *_audit_paths globs, deleted-line safety
// guard removal scanning, and explicit CLI force overrides.
func EvaluateAuditSurfaces(
	paths []string,
	diffText string,
	opts AuditSurfaceOptions,
) AuditSurfaceEvaluation {
	secMode := normalizeAuditMode(opts.SecurityAuditMode)
	perfMode := normalizeAuditMode(opts.PerformanceAuditMode)
	secActive := opts.ForceSecurityAudit || (opts.IncludeSecurity && secMode != "off")
	perfActive := opts.ForcePerformanceAudit || (opts.IncludePerformance && perfMode != "off")

	if !secActive && !perfActive {
		return AuditSurfaceEvaluation{
			SecurityTriggers:    []SecurityTrigger{},
			PerformanceTriggers: []PerformanceTrigger{},
		}
	}

	caseInsensitive := opts.CaseInsensitivePaths || runtime.GOOS == "windows"

	type triggerKey struct {
		category string
		path     string
	}

	secGrouped := make(map[triggerKey][]string)
	perfGrouped := make(map[triggerKey][]string)

	addSec := func(category, p, reason string) {
		k := triggerKey{category: category, path: p}
		bucket := secGrouped[k]
		if !slices.Contains(bucket, reason) {
			secGrouped[k] = append(bucket, reason)
		}
	}
	addPerf := func(category, p, reason string) {
		k := triggerKey{category: category, path: p}
		bucket := perfGrouped[k]
		if !slices.Contains(bucket, reason) {
			perfGrouped[k] = append(bucket, reason)
		}
	}

	if opts.ForceSecurityAudit {
		addSec("forced_by_cli", "(cli)", "forced via --security-audit flag")
	}
	if opts.ForcePerformanceAudit {
		addPerf("forced_by_cli", "(cli)", "forced via --performance-audit flag")
	}

	hasChanges := len(paths) > 0 || strings.TrimSpace(diffText) != ""
	if secActive && secMode == "always" && hasChanges {
		addSec("configured_always_mode", "(config)", `bar.security_audit_mode = "always"`)
	}
	if perfActive && perfMode == "always" && hasChanges {
		addPerf("configured_always_mode", "(config)", `bar.performance_audit_mode = "always"`)
	}

	matchConfiguredPaths := func(relPath string) {
		if relPath == "" {
			return
		}
		if secActive && len(opts.SecurityAuditPaths) > 0 {
			for _, pat := range opts.SecurityAuditPaths {
				if matchAuditPathPattern(relPath, pat, caseInsensitive) {
					addSec("configured_audit_path", relPath, "path matches configured bar.security_audit_paths pattern: "+pat)
				}
			}
		}
		if perfActive && len(opts.PerformanceAuditPaths) > 0 {
			for _, pat := range opts.PerformanceAuditPaths {
				if matchAuditPathPattern(relPath, pat, caseInsensitive) {
					addPerf("configured_audit_path", relPath, "path matches configured bar.performance_audit_paths pattern: "+pat)
				}
			}
		}
	}

	seenConfigured := make(map[string]bool, len(paths))
	for _, relPath := range paths {
		if relPath == "" {
			continue
		}
		seenConfigured[relPath] = true
		matchConfiguredPaths(relPath)
		if secActive {
			for _, hit := range detectPathSecurityCategories(relPath) {
				addSec(hit[0], relPath, hit[1])
			}
		}
		if perfActive {
			for _, hit := range detectPathPerformanceCategories(relPath) {
				addPerf(hit[0], relPath, hit[1])
			}
		}
	}

	if diffText != "" {
		lastSecPath := ""
		hasLastSecPath := false
		var activeLangSecRules []SecurityHunkRule
		var secCommentSyntax prescreens.CommentSyntax
		lastDelSecPath := ""
		hasLastDelSecPath := false
		skipDelGuardPath := false
		var delSecCommentSyntax prescreens.CommentSyntax
		lastPerfPath := ""
		hasLastPerfPath := false
		skipPerfPath := false
		perfIsCOBOL := false
		var activeLangPerfRules []perfspecs.PerfHunkRule
		var perfCommentSyntax prescreens.CommentSyntax

		type hunkKey struct {
			path string
			idx  int
		}
		var lastHunkKey hunkKey
		hasLastHunkKey := false
		var loopIndentStack []int
		const sortInLoopReason = "added line sorts inside loop"

		walkDiffRecords(diffText, opts.RepoSubpath, caseInsensitive, func(kind diffRecordKind, currentPath string, hunkIdx int, text string) {
			switch kind {
			case diffRecFilePath:
				if currentPath != "" && !seenConfigured[currentPath] {
					seenConfigured[currentPath] = true
					matchConfiguredPaths(currentPath)
				}
				return

			case diffRecSymlink:
				if secActive {
					addSec("filesystem_symlink", currentPath, "git diff introduces symlink mode 120000")
				}
				return

			case diffRecDeleted:
				if !secActive {
					return
				}
				if !hasLastDelSecPath || currentPath != lastDelSecPath {
					lastDelSecPath = currentPath
					hasLastDelSecPath = true
					skipDelGuardPath = isRemovedGuardSkippedDocPath(currentPath)
					if skipDelGuardPath {
						delSecCommentSyntax = 0
					} else {
						delSecCommentSyntax = prescreens.CommentSyntaxForPath(currentPath)
					}
				}
				if skipDelGuardPath {
					return
				}
				if delCode, isComment := prescreens.StripLeadingComments(text, delSecCommentSyntax); !isComment {
					for _, rule := range removedSafetyGuardRules {
						k := triggerKey{category: rule.Category, path: currentPath}
						bucket := secGrouped[k]
						if slices.Contains(bucket, rule.Reason) {
							continue
						}
						if rule.Matches(delCode) {
							bucket = append(bucket, rule.Reason)
							secGrouped[k] = bucket
						}
					}
				}
				return

			case diffRecContext:
				if perfActive {
					if !hasLastPerfPath || currentPath != lastPerfPath {
						lastPerfPath = currentPath
						hasLastPerfPath = true
						skipPerfPath = isPerfSkippedPath(currentPath)
						perfCommentSyntax = prescreens.CommentSyntaxForPath(currentPath)
						perfIsCOBOL = perfCommentSyntax&prescreens.CommentCOBOL != 0
						if skipPerfPath {
							activeLangPerfRules = nil
						} else {
							activeLangPerfRules = perfspecs.HunkRulesForPath(currentPath)
						}
					}
					if !skipPerfPath && len(loopIndentStack) > 0 {
						hk := hunkKey{path: currentPath, idx: hunkIdx}
						if !hasLastHunkKey || hk != lastHunkKey {
							lastHunkKey = hk
							hasLastHunkKey = true
							loopIndentStack = loopIndentStack[:0]
						} else {
							indent, _ := scanLeadingIndent(text)
							if _, isComment := prescreens.StripLeadingComments(text, perfCommentSyntax); !isComment {
								for len(loopIndentStack) > 0 && indent <= loopIndentStack[len(loopIndentStack)-1] {
									loopIndentStack = loopIndentStack[:len(loopIndentStack)-1]
								}
							}
						}
					}
				}
				return

			case diffRecAdded:
				if secActive {
					if !hasLastSecPath || currentPath != lastSecPath {
						lastSecPath = currentPath
						hasLastSecPath = true
						activeLangSecRules = securityHunkRulesForPath(currentPath)
						secCommentSyntax = prescreens.CommentSyntaxForPath(currentPath)
					}
					if secCode, isComment := prescreens.StripLeadingComments(text, secCommentSyntax); !isComment {
						for _, cat := range hunkSecurityRules {
							k := triggerKey{category: cat.category, path: currentPath}
							bucket := secGrouped[k]
							for _, rule := range cat.rules {
								if slices.Contains(bucket, rule.reason) {
									continue
								}
								if !strings.Contains(secCode, rule.needle) {
									continue
								}
								if rule.pattern.MatchString(secCode) {
									bucket = append(bucket, rule.reason)
									secGrouped[k] = bucket
								}
							}
						}
						for _, rule := range activeLangSecRules {
							k := triggerKey{category: rule.Category, path: currentPath}
							bucket := secGrouped[k]
							if slices.Contains(bucket, rule.Reason) {
								continue
							}
							if rule.Matches(secCode) {
								bucket = append(bucket, rule.Reason)
								secGrouped[k] = bucket
							}
						}
					}
				}

				if perfActive {
					if !hasLastPerfPath || currentPath != lastPerfPath {
						lastPerfPath = currentPath
						hasLastPerfPath = true
						skipPerfPath = isPerfSkippedPath(currentPath)
						perfCommentSyntax = prescreens.CommentSyntaxForPath(currentPath)
						perfIsCOBOL = perfCommentSyntax&prescreens.CommentCOBOL != 0
						if skipPerfPath {
							activeLangPerfRules = nil
						} else {
							activeLangPerfRules = perfspecs.HunkRulesForPath(currentPath)
						}
					}
					if skipPerfPath {
						return
					}

					hk := hunkKey{path: currentPath, idx: hunkIdx}
					if !hasLastHunkKey || hk != lastHunkKey {
						lastHunkKey = hk
						hasLastHunkKey = true
						loopIndentStack = loopIndentStack[:0]
					}

					indent, _ := scanLeadingIndent(text)
					perfCode, isComment := prescreens.StripLeadingComments(text, perfCommentSyntax)
					if isComment {
						return
					}

					for len(loopIndentStack) > 0 && indent <= loopIndentStack[len(loopIndentStack)-1] {
						loopIndentStack = loopIndentStack[:len(loopIndentStack)-1]
					}
					isLoop := false
					if perfIsCOBOL {
						isLoop = cobolLoopHeaderRE.MatchString(perfCode)
					} else {
						isLoop = loopHeaderRE.MatchString(perfCode)
					}
					if isLoop {
						if len(loopIndentStack) > 0 {
							addPerf("nested_loops_complexity", currentPath, "added nested loop inside hunk")
						}
						loopIndentStack = append(loopIndentStack, indent)
					} else if len(loopIndentStack) > 0 && strings.Contains(perfCode, "sort") {
						k := triggerKey{category: "nested_loops_complexity", path: currentPath}
						if !slices.Contains(perfGrouped[k], sortInLoopReason) && sortCallRE.MatchString(perfCode) {
							addPerf("nested_loops_complexity", currentPath, sortInLoopReason)
						}
					}

					for _, cat := range hunkPerformanceRules {
						k := triggerKey{category: cat.category, path: currentPath}
						bucket := perfGrouped[k]
						for _, rule := range cat.rules {
							if slices.Contains(bucket, rule.reason) {
								continue
							}
							if !strings.Contains(perfCode, rule.needle) {
								continue
							}
							if rule.pattern.MatchString(perfCode) {
								bucket = append(bucket, rule.reason)
								perfGrouped[k] = bucket
							}
						}
					}

					for _, rule := range activeLangPerfRules {
						k := triggerKey{category: rule.Category, path: currentPath}
						bucket := perfGrouped[k]
						if slices.Contains(bucket, rule.Reason) {
							continue
						}
						if rule.Matches(perfCode) {
							bucket = append(bucket, rule.Reason)
							perfGrouped[k] = bucket
						}
					}
				}
			}
		})
	}

	secTriggers := make([]SecurityTrigger, 0, len(secGrouped))
	if secActive {
		keys := make([]triggerKey, 0, len(secGrouped))
		for k := range secGrouped {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].category != keys[j].category {
				return keys[i].category < keys[j].category
			}
			return keys[i].path < keys[j].path
		})
		for _, k := range keys {
			secTriggers = append(secTriggers, SecurityTrigger{
				Category: k.category,
				Path:     k.path,
				Reasons:  secGrouped[k],
			})
		}
	}

	perfTriggers := make([]PerformanceTrigger, 0, len(perfGrouped))
	if perfActive {
		keys := make([]triggerKey, 0, len(perfGrouped))
		for k := range perfGrouped {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if keys[i].category != keys[j].category {
				return keys[i].category < keys[j].category
			}
			return keys[i].path < keys[j].path
		})
		for _, k := range keys {
			perfTriggers = append(perfTriggers, PerformanceTrigger{
				Category: k.category,
				Path:     k.path,
				Reasons:  perfGrouped[k],
			})
		}
	}

	return AuditSurfaceEvaluation{
		SecurityAuditEnabled:     secActive,
		SecurityAuditRequired:    secActive && (opts.ForceSecurityAudit || len(secTriggers) > 0),
		SecurityTriggers:         secTriggers,
		PerformanceAuditEnabled:  perfActive,
		PerformanceAuditRequired: perfActive && (opts.ForcePerformanceAudit || len(perfTriggers) > 0),
		PerformanceTriggers:      perfTriggers,
	}
}

// DetectAuditSurfaces deterministically detects security and/or performance
// surfaces from changed file paths and unified diff text in a single linear pass.
func DetectAuditSurfaces(
	paths []string,
	diffText string,
	opts AuditSurfaceOptions,
) ([]SecurityTrigger, []PerformanceTrigger) {
	eval := EvaluateAuditSurfaces(paths, diffText, opts)
	return eval.SecurityTriggers, eval.PerformanceTriggers
}

// DetectSecuritySurfaces detects security-sensitive surfaces from paths and unified diff text.
func DetectSecuritySurfaces(paths []string, diffText, repoSubpath string) []SecurityTrigger {
	sec, _ := DetectAuditSurfaces(paths, diffText, AuditSurfaceOptions{
		RepoSubpath:     repoSubpath,
		IncludeSecurity: true,
	})
	return sec
}

// DetectPerformanceSurfaces detects performance-sensitive surfaces from paths and unified diff text.
func DetectPerformanceSurfaces(paths []string, diffText, repoSubpath string) []PerformanceTrigger {
	_, perf := DetectAuditSurfaces(paths, diffText, AuditSurfaceOptions{
		RepoSubpath:        repoSubpath,
		IncludePerformance: true,
	})
	return perf
}
