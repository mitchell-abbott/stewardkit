// Package sweepprep implements StewardKit's pre-sweep verification and frozen
// review handoff bundle generator (`stewardkit sweep-prep` and
// `stewardkit sweep-prep --baseline`) with 1:1 parity to StewardKit v0.9.0.
package sweepprep

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/mitchell-abbott/stewardkit/internal/checkbar"
	"github.com/mitchell-abbott/stewardkit/internal/checks"
	"github.com/mitchell-abbott/stewardkit/internal/config"
	"github.com/mitchell-abbott/stewardkit/internal/doctor"
	"github.com/mitchell-abbott/stewardkit/internal/findings"
	"github.com/mitchell-abbott/stewardkit/internal/fsutil"
	"github.com/mitchell-abbott/stewardkit/internal/gitutil"
	"github.com/mitchell-abbott/stewardkit/internal/perfspecs"
	"github.com/mitchell-abbott/stewardkit/internal/prescreens"
	"github.com/mitchell-abbott/stewardkit/internal/simplify"
	"github.com/mitchell-abbott/stewardkit/internal/skills"
	"github.com/mitchell-abbott/stewardkit/internal/sweepreceipt"
)

const (
	maxAutoSymbols             = 20
	maxGrepLinesPerQuery       = 25
	maxGrepLineChars           = 512
	maxGrepRawLineBytes        = 4096
	grepQueryTimeout           = 15 * time.Second
	maxInteractionRefBytes     = 32_768
	maxTestOutputBytes         = 16_384
	maxSymbolLineLen           = 512
	defaultTestTimeoutSec      = 300
	defaultBaselineMaxByte     = 100_000
	maxPEMCarry                = 63
	syntheticPEMHeader         = "-----BEGIN " + "PRIVATE KEY-----\n"
	syntheticPEMRedactedPrefix = "-----BEGIN " + "PRIVATE KEY----- (redacted)\n"
)

var (
	oidHexRE     = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
	hunkHeaderRE = regexp.MustCompile(`^@@\s+-[0-9,]+\s+\+[0-9,]+\s+@@\s*(.*)$`)
	pemHeaderRE  = regexp.MustCompile(
		`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----`,
	)
	pemFooterRE = regexp.MustCompile(
		`-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----`,
	)

	// Strictly linear-time RE2 patterns (zero nested quantifiers) covering all 27 canonical languages.
	// Leading declaration modifiers (public/private/static/async/export/pub(...)/etc.) are stripped
	// in O(N) by stripLeadingDeclModifiers before matching.
	symbolDeclPatterns = []*regexp.Regexp{
		// Python / Elixir / Scala / Ruby def/defp
		regexp.MustCompile(`^defp?\s+(?:self\.)?([A-Za-z_][A-Za-z0-9_]*)\b`),
		// Cross-language class/interface/struct/enum/trait/record/object/protocol/actor/module/defmodule
		regexp.MustCompile(`^(?i:class|interface|struct|structure|enum|trait|record|object|protocol|actor|module|defmodule|defprotocol)\s+([A-Za-z_][A-Za-z0-9_.]*)\b`),
		// JS/TS / PHP / Lua / PowerShell / Shell function/filter
		regexp.MustCompile(`(?i)^(?:function|filter)\s+(?:[A-Za-z_][A-Za-z0-9_]*[.:])?([A-Za-z_][A-Za-z0-9_-]*)\b`),
		// Rust / Go / Zig / Gleam / Swift / Kotlin fn/func/fun
		regexp.MustCompile(`^(?:fn|func|fun)\s+(?:\([^)]{0,64}\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*[(\[<]`),
		// Perl / VB.NET sub/Sub/Function
		regexp.MustCompile(`(?i)^(?:sub|function)\s+([A-Za-z_][A-Za-z0-9_]*)\b`),
		// Shell / Bats POSIX function declaration: name() {
		regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_-]*)\s*\(\s*\)\s*\{`),
		// R function assignment: name <- function( or name = function(
		regexp.MustCompile(`^([A-Za-z_.][A-Za-z0-9_.]*)\s*(?:<-|=)\s*function\s*\(`),
		// SQL DDL: CREATE [OR REPLACE] [TEMP|MATERIALIZED] FUNCTION|PROCEDURE|TABLE|VIEW|TRIGGER
		regexp.MustCompile(`(?i)^create\s+(?:or\s+replace\s+)?(?:temp(?:orary)?\s+)?(?:materialized\s+)?(?:function|procedure|table|view|trigger)\s+(?:if\s+not\s+exists\s+)?(?:[A-Za-z_][A-Za-z0-9_]*\.)?([A-Za-z_][A-Za-z0-9_]*)\b`),
		// COBOL PROGRAM-ID and user SECTION headers
		regexp.MustCompile(`(?i)^program-id\.\s*([A-Za-z][A-Za-z0-9_-]*)`),
		regexp.MustCompile(`(?i)^([A-Za-z][A-Za-z0-9_-]*)\s+section\s*\.`),
		// Terraform / OpenTofu resource/data/module/variable/output blocks
		regexp.MustCompile(`^(?:resource|data)\s+"[^"]{1,128}"\s+"([A-Za-z_][A-Za-z0-9_-]*)"`),
		regexp.MustCompile(`^(?:module|variable|output)\s+"([A-Za-z_][A-Za-z0-9_-]*)"`),
		// OPA / Rego rule heads (distinct from Go short var decls)
		regexp.MustCompile(`^(?:default\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]{0,128}\)\s*(?::=|\bif\b)`),
		regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s+(?:contains\s+[A-Za-z_][A-Za-z0-9_]*\s+)?if\s*\{`),
		// Helm template define
		regexp.MustCompile(`^\{\{-?\s*define\s+"([A-Za-z0-9_.-]+)"\s*-?\}\}`),
		// JS/TS / Go const/type
		regexp.MustCompile(`^(?:const|type)\s+([A-Za-z_][A-Za-z0-9_]*)\s*[=:]`),
	}

	// Java / C# / C++ / Dart typed method/function declarations (checked separately
	// so leading control-flow/statement keywords are rejected before extracting the callee).
	typedMethodDeclRE = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_:<>?,.\[\]*&]{0,64})\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^()]{0,160}\)\s*(?:const\s*)?(?:async\s*)?(?:\{|=>)`)

	nonReturnTypeKeywords = map[string]bool{
		"if": true, "else": true, "elif": true, "for": true, "while": true,
		"until": true, "unless": true, "switch": true, "case": true, "match": true,
		"when": true, "return": true, "yield": true, "await": true, "throw": true,
		"raise": true, "new": true, "delete": true, "with": true, "try": true,
		"catch": true, "do": true, "loop": true, "select": true,
	}

	declModifierWords = map[string]bool{
		"export": true, "pub": true, "public": true, "private": true, "protected": true,
		"internal": true, "open": true, "fileprivate": true, "final": true, "sealed": true,
		"abstract": true, "static": true, "partial": true,
		"async": true, "extern": true, "friend": true, "shared": true,
		"override": true, "overridable": true, "overrides": true, "mustoverride": true,
		"notoverridable": true, "shadows": true, "virtual": true, "mutating": true,
		"suspend": true, "inline": true, "infix": true, "operator": true, "unsafe": true,
		"local": true, "implicit": true, "constexpr": true, "synchronized": true,
		"native": true, "readonly": true,
	}

	// AutoRefSymbolLanguageRegistry declares auto-reference symbol extraction
	// coverage for all 27 canonical languages in exact testparsers.SupportedLanguageNames() order.
	AutoRefSymbolLanguageRegistry = []prescreens.LanguageCapability{
		{Name: "Python", Status: prescreens.LanguageSupported, Extensions: []string{".py", ".pyi"}},
		{Name: "JS/TS/TSX", Status: prescreens.LanguageSupported, Extensions: []string{".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts"}},
		{Name: "Go", Status: prescreens.LanguageSupported, Extensions: []string{".go"}},
		{Name: "Rust", Status: prescreens.LanguageSupported, Extensions: []string{".rs"}},
		{Name: "Java", Status: prescreens.LanguageSupported, Extensions: []string{".java"}},
		{Name: "Kotlin", Status: prescreens.LanguageSupported, Extensions: []string{".kt", ".kts"}},
		{Name: "C#", Status: prescreens.LanguageSupported, Extensions: []string{".cs"}},
		{Name: "Swift", Status: prescreens.LanguageSupported, Extensions: []string{".swift"}},
		{Name: "PHP", Status: prescreens.LanguageSupported, Extensions: []string{".php", ".phtml"}},
		{Name: "Zig", Status: prescreens.LanguageSupported, Extensions: []string{".zig"}},
		{Name: "C/C++", Status: prescreens.LanguageSupported, Extensions: []string{".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}},
		{Name: "Dart", Status: prescreens.LanguageSupported, Extensions: []string{".dart"}},
		{Name: "Gleam", Status: prescreens.LanguageSupported, Extensions: []string{".gleam"}},
		{Name: "Elixir", Status: prescreens.LanguageSupported, Extensions: []string{".ex", ".exs"}},
		{Name: "Scala", Status: prescreens.LanguageSupported, Extensions: []string{".scala", ".sc"}},
		{Name: "Ruby", Status: prescreens.LanguageSupported, Extensions: []string{".rb", ".rake", ".gemspec"}},
		{Name: "Lua", Status: prescreens.LanguageSupported, Extensions: []string{".lua"}},
		{Name: "Perl", Status: prescreens.LanguageSupported, Extensions: []string{".pl", ".pm", ".t"}},
		{Name: "Bats", Status: prescreens.LanguageSupported, Extensions: []string{".bats", ".sh", ".bash", ".zsh"}},
		{Name: "PowerShell", Status: prescreens.LanguageSupported, Extensions: []string{".ps1", ".psm1", ".psd1"}},
		{Name: "R", Status: prescreens.LanguageSupported, Extensions: []string{".r", ".R", ".Rmd"}},
		{Name: "VB.NET", Status: prescreens.LanguageSupported, Extensions: []string{".vb"}},
		{Name: "SQL", Status: prescreens.LanguageSupported, Extensions: []string{".sql"}},
		{Name: "COBOL", Status: prescreens.LanguageSupported, Extensions: []string{".cbl", ".cob", ".cpy", ".cut"}},
		{Name: "Terraform/OpenTofu", Status: prescreens.LanguageSupported, Extensions: []string{".tf", ".tfvars", ".tofu", ".hcl"}},
		{Name: "OPA/Rego", Status: prescreens.LanguageSupported, Extensions: []string{".rego"}},
		{Name: "Helm", Status: prescreens.LanguageSupported, Extensions: []string{".tpl"}},
	}

	trivialSymbols = map[string]bool{
		"main": true, "init": true, "setup": true, "teardown": true,
		"data": true, "item": true, "items": true, "value": true, "values": true,
		"result": true, "results": true, "config": true, "error": true, "errors": true,
		"index": true, "args": true, "kwargs": true, "self": true,
		"true": true, "false": true, "none": true, "null": true,
		"test": true, "tests": true, "mock": true,
		"path": true, "paths": true, "file": true, "files": true,
		"line": true, "lines": true, "text": true, "name": true, "names": true,
		"type": true, "kind": true, "mode": true, "opts": true, "info": true,
		"list": true, "dict": true, "temp": true, "util": true, "utils": true,
		"helper": true, "helpers": true, "default": true, "defaults": true,
		// Control-flow, declaration, and COBOL division boilerplate keywords
		"else": true, "while": true, "switch": true, "catch": true, "return": true,
		"throw": true, "typeof": true, "sizeof": true, "delete": true, "await": true,
		"yield": true, "case": true, "when": true, "match": true, "assert": true,
		"require": true, "print": true, "println": true, "printf": true, "echo": true,
		"local": true, "then": true, "done": true, "begin": true, "select": true,
		"insert": true, "update": true, "create": true, "alter": true, "drop": true,
		"where": true, "from": true, "into": true, "package": true, "import": true,
		"using": true, "include": true, "foreach": true, "until": true,
		"working-storage": true, "linkage": true, "local-storage": true,
		"input-output": true, "configuration": true, "procedure": true,
		"environment": true, "identification": true,
	}

	nonExemptPolicyFilenames = map[string]bool{
		".stewardkit.toml":       true,
		".stewardkit.local.toml": true,
	}
)

// SweepPrepError is returned when PrepareSweep or PrepareBaselineSweep cannot
// validate git/config state, options, or write the handoff bundle safely.
type SweepPrepError struct {
	Msg string
	Err error
}

func (e *SweepPrepError) Error() string {
	return e.Msg
}

func (e *SweepPrepError) Unwrap() error {
	return e.Err
}

// Bool returns a pointer to v for optional boolean option fields.
func Bool(v bool) *bool { return &v }

// String returns a pointer to v for optional string option fields.
func String(v string) *string { return &v }

// Int returns a pointer to v for optional integer option fields.
func Int(v int) *int { return &v }

// ChangedFile represents a single file changed between base_sha and head_sha.
type ChangedFile struct {
	Status  string  `json:"status"`
	Path    string  `json:"path"`
	OldPath *string `json:"old_path"`
	Exempt  bool    `json:"-"`
}

// ChangedFileJSON is the exact JSON schema emitted for reviewable_files / exempt_files.
type ChangedFileJSON struct {
	Status  string  `json:"status"`
	Path    string  `json:"path"`
	OldPath *string `json:"old_path"`
}

// InteractionRef holds a bounded repo-wide git grep lookup bundled for read-only reviewers.
type InteractionRef struct {
	Query     string   `json:"query"`
	Source    string   `json:"source"`
	Matches   []string `json:"matches"`
	Truncated bool     `json:"truncated"`
	TimedOut  bool     `json:"timed_out"`
}

// TestRunResult captures the bounded outcome of an opt-in `--run-tests` execution.
type TestRunResult struct {
	Command       []string `json:"command"`
	ExitCode      *int     `json:"exit_code"`
	Passed        bool     `json:"passed"`
	TimedOut      bool     `json:"timed_out"`
	DurationSec   float64  `json:"duration_sec"`
	OutputExcerpt string   `json:"output_excerpt"`
	Truncated     bool     `json:"truncated"`
}

type testRunResultAlias TestRunResult

func (r TestRunResult) redactedCopy() TestRunResult {
	cmd := make([]string, len(r.Command))
	for i, arg := range r.Command {
		cmd[i] = prescreens.SanitizeSubprocessErrorText(arg)
	}
	var ec *int
	if r.ExitCode != nil {
		v := *r.ExitCode
		ec = &v
	}
	return TestRunResult{
		Command:       cmd,
		ExitCode:      ec,
		Passed:        r.Passed,
		TimedOut:      r.TimedOut,
		DurationSec:   r.DurationSec,
		OutputExcerpt: prescreens.SanitizeSubprocessErrorText(r.OutputExcerpt),
		Truncated:     r.Truncated,
	}
}

// MarshalJSON serializes TestRunResult with SetEscapeHTML(false), a guaranteed
// non-nil Command slice (`[]`, never `null`), and non-mutating defense-in-depth
// secret redaction across Command and OutputExcerpt.
func (r TestRunResult) MarshalJSON() ([]byte, error) {
	return prescreens.MarshalJSONNoEscape(testRunResultAlias(r.redactedCopy()))
}

// PreCommitPriorFindings summarizes the active findings ledger for pre-commit
// fix-verification triage (`stewardkit sweep-prep --pre-commit`).
type PreCommitPriorFindings struct {
	Exists                  bool                   `json:"exists"`
	StorageMode             string                 `json:"storage_mode"`
	File                    string                 `json:"file"`
	OpenCount               int                    `json:"open_count"`
	ClosedCount             int                    `json:"closed_count"`
	OpenFollowupCount       int                    `json:"open_followup_count"`
	DroppedCount            int                    `json:"dropped_count"`
	FollowupCheckinRequired bool                   `json:"followup_checkin_required"`
	MissingDropReasons      []string               `json:"missing_drop_reasons"`
	Items                   []findings.FindingItem `json:"items"`
}

// SweepOptions configures PrepareSweep.
// Nil AutoRefs, IncludeSkills, and IncludePrescreens default to true.
// Nil TestTimeout defaults to 300 seconds.
type SweepOptions struct {
	BaseRef               *string
	OutPath               *string
	SkipChecks            bool
	HomeDir               string
	SkillsHome            string
	DiskUsageFn           doctor.DiskUsageFunc
	PrevSHA               *string
	AllowProtected        bool
	AllowDirty            bool
	GrepPatterns          []string
	AutoRefs              *bool
	IncludeSkills         *bool
	IncludePrescreens     *bool
	RunTests              bool
	TestCmd               *string
	TestTimeout           *int
	PreCommit             bool
	Simplify              bool
	ScopePaths            []string
	Freeze                bool
	ForceSecurityAudit    bool
	ForcePerformanceAudit bool
	CacheDirOverride      string
	Now                   *time.Time
}

// SweepPrepReport is the structured result returned by PrepareSweep.
// All slice fields are guaranteed non-nil so JSON serialization emits `[]`, never `null`.
type SweepPrepReport struct {
	OK                       bool
	Mode                     string
	RepoRoot                 string
	GitToplevel              string
	Branch                   string
	BaseRef                  string
	BaseSHA                  string
	HeadSHA                  string
	MergeBase                *string
	NonExemptTreeHash        string
	DiffSHA256               string
	FreezeActive             bool
	FreezePath               string
	RequiredReviewPasses     []string
	Dirty                    bool
	DirtyFiles               []string
	Checks                   []checks.CheckResult
	ReviewableFiles          []ChangedFile
	ExemptFiles              []ChangedFile
	DiffStat                 string
	DiffText                 string
	DiffBytes                int
	ZeroChangeExit           bool
	BundleMarkdown           string
	BundlePath               *string
	PrevSHA                  *string
	IncrementalDiffStat      string
	IncrementalDiffText      string
	IncrementalDiffBytes     int
	SecurityAuditEnabled     bool
	SecurityAuditRequired    bool
	SecurityTriggers         []skills.SecurityTrigger
	PerformanceAuditEnabled  bool
	PerformanceAuditRequired bool
	PerformanceTriggers      []skills.PerformanceTrigger
	PerformanceDomains       []string
	InteractionRefs          []InteractionRef
	SpecialistRouting        *skills.DiffSkillRouting
	LiveRepoContext          *skills.RepoContextPacket
	TestResult               *TestRunResult
	PrescreenFindings        []prescreens.PrescreenFinding
	OrchestrationMode        string
	PreCommit                bool
	PriorFindings            *PreCommitPriorFindings
	SimplifyEnabled          bool
	SimplifyRequired         bool
	SimplifyTriggers         []string
	SimplifyMode             bool
	SimplifyScope            string
	SimplifyScopePaths       []string
	OwnerCheckinRequired     bool
	SimplifyReport           *simplify.SimplifyReport
}

// SweepPrepJSONPayload is the exact snake_case JSON schema emitted by `stewardkit sweep-prep --json`.
type SweepPrepJSONPayload struct {
	OK                       bool                          `json:"ok"`
	Mode                     string                        `json:"mode"`
	OrchestrationMode        string                        `json:"orchestration_mode"`
	Repo                     string                        `json:"repo"`
	GitToplevel              string                        `json:"git_toplevel"`
	Branch                   string                        `json:"branch"`
	BaseRef                  string                        `json:"base_ref"`
	BaseSHA                  string                        `json:"base_sha"`
	HeadSHA                  string                        `json:"head_sha"`
	MergeBase                *string                       `json:"merge_base"`
	NonExemptTreeHash        string                        `json:"non_exempt_tree_hash"`
	DiffSHA256               string                        `json:"diff_sha256"`
	FreezeActive             bool                          `json:"freeze_active"`
	FreezePath               string                        `json:"freeze_path,omitempty"`
	RequiredReviewPasses     []string                      `json:"required_review_passes"`
	PrevSHA                  *string                       `json:"prev_sha"`
	Dirty                    bool                          `json:"dirty"`
	DirtyFiles               []string                      `json:"dirty_files"`
	Checks                   []checks.CheckResult          `json:"checks"`
	ReviewableFiles          []ChangedFileJSON             `json:"reviewable_files"`
	ExemptFiles              []ChangedFileJSON             `json:"exempt_files"`
	DiffStat                 string                        `json:"diff_stat"`
	DiffBytes                int                           `json:"diff_bytes"`
	IncrementalDiffStat      string                        `json:"incremental_diff_stat"`
	IncrementalDiffBytes     int                           `json:"incremental_diff_bytes"`
	SecurityAuditEnabled     bool                          `json:"security_audit_enabled"`
	SecurityAuditRequired    bool                          `json:"security_audit_required"`
	SecurityTriggers         []skills.SecurityTrigger      `json:"security_triggers"`
	PerformanceAuditEnabled  bool                          `json:"performance_audit_enabled"`
	PerformanceAuditRequired bool                          `json:"performance_audit_required"`
	PerformanceDomains       []string                      `json:"performance_domains"`
	PerformanceTriggers      []skills.PerformanceTrigger   `json:"performance_triggers"`
	InteractionRefs          []InteractionRef              `json:"interaction_refs"`
	SpecialistRouting        *skills.DiffSkillRoutingJSON  `json:"specialist_routing"`
	LiveRepoContext          *skills.RepoContextPacket     `json:"live_repo_context,omitempty"`
	TestResult               *TestRunResult                `json:"test_result"`
	PrescreenFindings        []prescreens.PrescreenFinding `json:"prescreen_findings"`
	ZeroChangeExit           bool                          `json:"zero_change_exit"`
	BundlePath               *string                       `json:"bundle_path"`
	PreCommit                bool                          `json:"pre_commit,omitempty"`
	PriorFindings            *PreCommitPriorFindings       `json:"prior_findings,omitempty"`
	SimplifyEnabled          bool                          `json:"simplify_enabled"`
	SimplifyRequired         bool                          `json:"simplify_required"`
	SimplifyTriggers         []string                      `json:"simplify_triggers"`
	SimplifyMode             bool                          `json:"simplify_mode,omitempty"`
	SimplifyScope            string                        `json:"simplify_scope,omitempty"`
	SimplifyScopePaths       *[]string                     `json:"simplify_scope_paths,omitempty"`
	OwnerCheckinRequired     *bool                         `json:"owner_checkin_required,omitempty"`
	SimplifyReport           *simplify.SimplifyReport      `json:"simplify_report,omitempty"`
}

type sweepPrepJSONPayloadAlias SweepPrepJSONPayload

func (p SweepPrepJSONPayload) redactedCopy() SweepPrepJSONPayload {
	revOut := make([]ChangedFileJSON, len(p.ReviewableFiles))
	for i, cf := range p.ReviewableFiles {
		revOut[i] = ChangedFileJSON{
			Status:  prescreens.RedactSecretsInText(cf.Status),
			Path:    prescreens.RedactSecretsInText(cf.Path),
			OldPath: prescreens.RedactStringPtr(cf.OldPath),
		}
	}
	exOut := make([]ChangedFileJSON, len(p.ExemptFiles))
	for i, cf := range p.ExemptFiles {
		exOut[i] = ChangedFileJSON{
			Status:  prescreens.RedactSecretsInText(cf.Status),
			Path:    prescreens.RedactSecretsInText(cf.Path),
			OldPath: prescreens.RedactStringPtr(cf.OldPath),
		}
	}

	refsOut := make([]InteractionRef, len(p.InteractionRefs))
	for i, ref := range p.InteractionRefs {
		refsOut[i] = InteractionRef{
			Query:     prescreens.RedactSecretsInText(ref.Query),
			Source:    prescreens.RedactSecretsInText(ref.Source),
			Matches:   prescreens.RedactStringSlice(ref.Matches),
			Truncated: ref.Truncated,
			TimedOut:  ref.TimedOut,
		}
	}

	var routingOut *skills.DiffSkillRoutingJSON
	if p.SpecialistRouting != nil {
		rc := p.SpecialistRouting.RedactedCopy()
		routingOut = &rc
	}
	var liveCtxOut *skills.RepoContextPacket
	if p.LiveRepoContext != nil {
		lc := p.LiveRepoContext.RedactedCopy()
		liveCtxOut = &lc
	}
	var simplifyScopePathsOut *[]string
	if p.SimplifyScopePaths != nil {
		sp := prescreens.RedactStringSlice(*p.SimplifyScopePaths)
		simplifyScopePathsOut = &sp
	}
	var ownerCheckinOut *bool
	if p.OwnerCheckinRequired != nil {
		oc := *p.OwnerCheckinRequired
		ownerCheckinOut = &oc
	}
	var simplifyReportOut *simplify.SimplifyReport
	if p.SimplifyReport != nil {
		rc := p.SimplifyReport.RedactedCopy()
		simplifyReportOut = &rc
	}

	return SweepPrepJSONPayload{
		OK:                       p.OK,
		Mode:                     prescreens.RedactSecretsInText(p.Mode),
		OrchestrationMode:        prescreens.RedactSecretsInText(p.OrchestrationMode),
		Repo:                     prescreens.RedactSecretsInText(p.Repo),
		GitToplevel:              prescreens.RedactSecretsInText(p.GitToplevel),
		Branch:                   prescreens.RedactSecretsInText(p.Branch),
		BaseRef:                  prescreens.RedactSecretsInText(p.BaseRef),
		BaseSHA:                  prescreens.RedactSecretsInText(p.BaseSHA),
		HeadSHA:                  prescreens.RedactSecretsInText(p.HeadSHA),
		MergeBase:                prescreens.RedactStringPtr(p.MergeBase),
		NonExemptTreeHash:        prescreens.RedactSecretsInText(p.NonExemptTreeHash),
		DiffSHA256:               prescreens.RedactSecretsInText(p.DiffSHA256),
		FreezeActive:             p.FreezeActive,
		FreezePath:               prescreens.RedactSecretsInText(p.FreezePath),
		RequiredReviewPasses:     prescreens.RedactStringSlice(p.RequiredReviewPasses),
		PrevSHA:                  prescreens.RedactStringPtr(p.PrevSHA),
		Dirty:                    p.Dirty,
		DirtyFiles:               prescreens.RedactStringSlice(p.DirtyFiles),
		Checks:                   prescreens.RedactCheckResults(p.Checks),
		ReviewableFiles:          revOut,
		ExemptFiles:              exOut,
		DiffStat:                 prescreens.RedactSecretsInText(p.DiffStat),
		DiffBytes:                p.DiffBytes,
		IncrementalDiffStat:      prescreens.RedactSecretsInText(p.IncrementalDiffStat),
		IncrementalDiffBytes:     p.IncrementalDiffBytes,
		SecurityAuditEnabled:     p.SecurityAuditEnabled,
		SecurityAuditRequired:    p.SecurityAuditRequired,
		SecurityTriggers:         cloneSecurityTriggers(p.SecurityTriggers),
		PerformanceAuditEnabled:  p.PerformanceAuditEnabled,
		PerformanceAuditRequired: p.PerformanceAuditRequired,
		PerformanceDomains:       prescreens.RedactStringSlice(p.PerformanceDomains),
		PerformanceTriggers:      clonePerformanceTriggers(p.PerformanceTriggers),
		InteractionRefs:          refsOut,
		SpecialistRouting:        routingOut,
		LiveRepoContext:          liveCtxOut,
		TestResult:               redactTestRunResult(p.TestResult),
		PrescreenFindings:        prescreens.RedactPrescreenFindings(p.PrescreenFindings),
		ZeroChangeExit:           p.ZeroChangeExit,
		BundlePath:               prescreens.RedactStringPtr(p.BundlePath),
		PreCommit:                p.PreCommit,
		PriorFindings:            cloneAndRedactPriorFindings(p.PriorFindings),
		SimplifyEnabled:          p.SimplifyEnabled,
		SimplifyRequired:         p.SimplifyRequired,
		SimplifyTriggers:         prescreens.RedactStringSlice(p.SimplifyTriggers),
		SimplifyMode:             p.SimplifyMode,
		SimplifyScope:            prescreens.RedactSecretsInText(p.SimplifyScope),
		SimplifyScopePaths:       simplifyScopePathsOut,
		OwnerCheckinRequired:     ownerCheckinOut,
		SimplifyReport:           simplifyReportOut,
	}
}

// MarshalJSON serializes SweepPrepJSONPayload with SetEscapeHTML(false),
// guaranteed non-nil slices (`[]`, never `null`), and non-mutating defense-in-depth
// secret redaction.
func (p SweepPrepJSONPayload) MarshalJSON() ([]byte, error) {
	return prescreens.MarshalJSONNoEscape(sweepPrepJSONPayloadAlias(p.redactedCopy()))
}

// ToJSONPayload returns the exact JSON payload matching Python `stewardkit sweep-prep --json`,
// applying mandatory defense-in-depth secret redaction across repo/git metadata, checks,
// interaction_refs, test_result, prescreen_findings, and simplify outputs.
func (r *SweepPrepReport) ToJSONPayload() SweepPrepJSONPayload {
	if r == nil {
		return SweepPrepJSONPayload{}.redactedCopy()
	}

	revOut := make([]ChangedFileJSON, len(r.ReviewableFiles))
	for i, cf := range r.ReviewableFiles {
		revOut[i] = ChangedFileJSON{Status: cf.Status, Path: cf.Path, OldPath: cf.OldPath}
	}
	exOut := make([]ChangedFileJSON, len(r.ExemptFiles))
	for i, cf := range r.ExemptFiles {
		exOut[i] = ChangedFileJSON{Status: cf.Status, Path: cf.Path, OldPath: cf.OldPath}
	}

	var srOut *skills.DiffSkillRoutingJSON
	if r.SpecialistRouting != nil {
		j := r.SpecialistRouting.ToRoutingJSON()
		srOut = &j
	}

	var (
		simplifyScopePathsOut *[]string
		ownerCheckinOut       *bool
		simplifyReportOut     *simplify.SimplifyReport
	)
	if r.SimplifyMode {
		sp := r.SimplifyScopePaths
		simplifyScopePathsOut = &sp
		oc := r.OwnerCheckinRequired
		ownerCheckinOut = &oc
	}
	if (r.SimplifyMode || r.SimplifyRequired) && r.SimplifyReport != nil {
		simplifyReportOut = r.SimplifyReport
	}

	return SweepPrepJSONPayload{
		OK:                       r.OK,
		Mode:                     r.Mode,
		OrchestrationMode:        r.OrchestrationMode,
		Repo:                     r.RepoRoot,
		GitToplevel:              r.GitToplevel,
		Branch:                   r.Branch,
		BaseRef:                  r.BaseRef,
		BaseSHA:                  r.BaseSHA,
		HeadSHA:                  r.HeadSHA,
		MergeBase:                r.MergeBase,
		NonExemptTreeHash:        r.NonExemptTreeHash,
		DiffSHA256:               r.DiffSHA256,
		FreezeActive:             r.FreezeActive,
		FreezePath:               r.FreezePath,
		RequiredReviewPasses:     r.RequiredReviewPasses,
		PrevSHA:                  r.PrevSHA,
		Dirty:                    r.Dirty,
		DirtyFiles:               r.DirtyFiles,
		Checks:                   r.Checks,
		ReviewableFiles:          revOut,
		ExemptFiles:              exOut,
		DiffStat:                 r.DiffStat,
		DiffBytes:                r.DiffBytes,
		IncrementalDiffStat:      r.IncrementalDiffStat,
		IncrementalDiffBytes:     r.IncrementalDiffBytes,
		SecurityAuditEnabled:     r.SecurityAuditEnabled,
		SecurityAuditRequired:    r.SecurityAuditRequired,
		SecurityTriggers:         r.SecurityTriggers,
		PerformanceAuditEnabled:  r.PerformanceAuditEnabled,
		PerformanceAuditRequired: r.PerformanceAuditRequired,
		PerformanceDomains:       r.PerformanceDomains,
		PerformanceTriggers:      r.PerformanceTriggers,
		InteractionRefs:          r.InteractionRefs,
		SpecialistRouting:        srOut,
		LiveRepoContext:          r.LiveRepoContext,
		TestResult:               r.TestResult,
		PrescreenFindings:        r.PrescreenFindings,
		ZeroChangeExit:           r.ZeroChangeExit,
		BundlePath:               r.BundlePath,
		PreCommit:                r.PreCommit,
		PriorFindings:            r.PriorFindings,
		SimplifyEnabled:          r.SimplifyEnabled,
		SimplifyRequired:         r.SimplifyRequired,
		SimplifyTriggers:         r.SimplifyTriggers,
		SimplifyMode:             r.SimplifyMode,
		SimplifyScope:            r.SimplifyScope,
		SimplifyScopePaths:       simplifyScopePathsOut,
		OwnerCheckinRequired:     ownerCheckinOut,
		SimplifyReport:           simplifyReportOut,
	}.redactedCopy()
}

func redactFindingItem(item findings.FindingItem) findings.FindingItem {
	item.ID = prescreens.RedactSecretsInText(item.ID)
	item.Triage = prescreens.RedactSecretsInText(item.Triage)
	item.Bar = prescreens.RedactSecretsInText(item.Bar)
	item.Status = prescreens.RedactSecretsInText(item.Status)
	item.Summary = prescreens.RedactSecretsInText(item.Summary)
	item.Category = prescreens.RedactSecretsInText(item.Category)
	return item
}

func cloneAndRedactPriorFindings(src *PreCommitPriorFindings) *PreCommitPriorFindings {
	if src == nil {
		return nil
	}
	items := make([]findings.FindingItem, len(src.Items))
	for i, item := range src.Items {
		items[i] = redactFindingItem(item)
	}
	return &PreCommitPriorFindings{
		Exists:                  src.Exists,
		StorageMode:             prescreens.RedactSecretsInText(src.StorageMode),
		File:                    prescreens.RedactSecretsInText(src.File),
		OpenCount:               src.OpenCount,
		ClosedCount:             src.ClosedCount,
		OpenFollowupCount:       src.OpenFollowupCount,
		DroppedCount:            src.DroppedCount,
		FollowupCheckinRequired: src.FollowupCheckinRequired,
		MissingDropReasons:      prescreens.RedactStringSlice(src.MissingDropReasons),
		Items:                   items,
	}
}

func redactTestRunResult(tr *TestRunResult) *TestRunResult {
	if tr == nil {
		return nil
	}
	cp := tr.redactedCopy()
	return &cp
}

func nonNilStrings(s []string) []string {
	out := make([]string, len(s))
	copy(out, s)
	return out
}

func cloneSecurityTriggers(src []skills.SecurityTrigger) []skills.SecurityTrigger {
	out := make([]skills.SecurityTrigger, len(src))
	for i, t := range src {
		out[i] = skills.SecurityTrigger{
			Category: prescreens.RedactSecretsInText(t.Category),
			Path:     prescreens.RedactSecretsInText(t.Path),
			Reasons:  prescreens.RedactStringSlice(t.Reasons),
		}
	}
	return out
}

func clonePerformanceTriggers(src []skills.PerformanceTrigger) []skills.PerformanceTrigger {
	out := make([]skills.PerformanceTrigger, len(src))
	for i, t := range src {
		out[i] = skills.PerformanceTrigger{
			Category: prescreens.RedactSecretsInText(t.Category),
			Path:     prescreens.RedactSecretsInText(t.Path),
			Reasons:  prescreens.RedactStringSlice(t.Reasons),
		}
	}
	return out
}

func validateBaseRef(ref, label string) (string, error) {
	validRef, err := checkbar.ValidateLabeledGitRef(ref, label)
	if err != nil {
		return "", &SweepPrepError{Msg: err.Error(), Err: err}
	}
	return validRef, nil
}

func runSweepPorcelainStatusZ(ctx context.Context, gitToplevel, scope, untrackedMode string) (string, error) {
	out, err := checkbar.RunPorcelainStatusZ(ctx, gitToplevel, scope, untrackedMode)
	if err != nil {
		return "", &SweepPrepError{Msg: err.Error(), Err: err}
	}
	return out, nil
}

func resolveSweepRepoRoot(repoRoot string) (string, error) {
	root, err := checkbar.ResolveRepoRoot(repoRoot)
	if err != nil {
		return "", wrapCheckBarError(err)
	}
	return root, nil
}

func loadSweepConfig(ctx context.Context, rootPre, resolvedHome string) (*config.Config, error) {
	resolvedCfg, err := config.ResolveWithSources(ctx, rootPre, config.LoadOptions{
		HomeDir: resolvedHome,
	})
	if err != nil {
		return nil, err
	}
	cfg := resolvedCfg.Config
	if cfg.Mode == config.ModeExcluded {
		return nil, &SweepPrepError{
			Msg: "directory is excluded by user config (projectless.exclude_paths)",
		}
	}
	return cfg, nil
}

func resolveRepoAndGitRoot(ctx context.Context, repoRoot string) (root, gitToplevel, repoSubpath, scope string, err error) {
	root, err = resolveSweepRepoRoot(repoRoot)
	if err != nil {
		return "", "", "", "", err
	}

	topRes, topErr := gitutil.RunGit(ctx, root, "rev-parse", "--show-toplevel")
	if topErr != nil || strings.TrimSpace(topRes.Stdout) == "" {
		return "", "", "", "", &SweepPrepError{Msg: "not a git repository", Err: topErr}
	}
	toplevelStr := strings.TrimSpace(topRes.Stdout)
	gitToplevel, err = fsutil.ResolvePathStrictCycles(toplevelStr)
	if err != nil {
		return "", "", "", "", &SweepPrepError{
			Msg: fmt.Sprintf("unable to resolve git toplevel %s: %v", toplevelStr, err),
			Err: err,
		}
	}

	relSub, err := filepath.Rel(gitToplevel, root)
	if err != nil || relSub == ".." || strings.HasPrefix(relSub, ".."+string(os.PathSeparator)) || filepath.IsAbs(relSub) {
		return "", "", "", "", &SweepPrepError{
			Msg: fmt.Sprintf("repository path %s is outside git worktree %s", root, gitToplevel),
			Err: err,
		}
	}
	if relSub == "." {
		repoSubpath = ""
		scope = "."
	} else {
		repoSubpath = filepath.ToSlash(relSub)
		scope = ":(literal)" + repoSubpath
	}
	return root, gitToplevel, repoSubpath, scope, nil
}

func resolveOptionalHomeDir(homeDir string) (string, error) {
	resolved, err := config.ResolveOptionalHomeDir(homeDir)
	if err != nil {
		return "", &SweepPrepError{Msg: err.Error(), Err: err}
	}
	return resolved, nil
}

func resolveSweepHomeDirs(homeDir, skillsHome string) (string, string, error) {
	resolvedHome, err := resolveOptionalHomeDir(homeDir)
	if err != nil {
		return "", "", err
	}
	resolvedSkillsHome := resolvedHome
	if skillsHome != "" {
		resolvedSkillsHome, err = resolveOptionalHomeDir(skillsHome)
		if err != nil {
			return "", "", err
		}
	}
	return resolvedHome, resolvedSkillsHome, nil
}

type porcelainEntry struct {
	xy             string
	gitPath        string
	oldGitPath     string
	isRenameOrCopy bool
}

func parsePorcelainEntries(raw string) []porcelainEntry {
	if raw == "" {
		return nil
	}
	var entries []porcelainEntry
	rest := raw
	nextToken := func() (string, bool) {
		if len(rest) == 0 {
			return "", false
		}
		if nul := strings.IndexByte(rest, 0); nul >= 0 {
			tok := rest[:nul]
			rest = rest[nul+1:]
			return tok, true
		}
		tok := rest
		rest = ""
		return tok, true
	}
	for {
		entry, ok := nextToken()
		if !ok {
			break
		}
		if len(entry) < 4 {
			continue
		}
		xy := entry[:2]
		gitPath := entry[3:]
		isRC := strings.ContainsAny(xy, "RC")
		var oldGitPath string
		if isRC {
			if oldTok, hasOld := nextToken(); hasOld {
				oldGitPath = oldTok
			}
		}
		entries = append(entries, porcelainEntry{
			xy:             xy,
			gitPath:        gitPath,
			oldGitPath:     oldGitPath,
			isRenameOrCopy: isRC,
		})
	}
	return entries
}

func dirtyFilesFromPorcelain(entries []porcelainEntry, repoSubpath string, caseInsensitive bool) []string {
	dirty := make([]string, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		rel, _ := prescreens.ToRepoRel(e.gitPath, repoSubpath, caseInsensitive)
		if rel != "" && !seen[rel] {
			seen[rel] = true
			dirty = append(dirty, rel)
		}
	}
	return dirty
}

func parsePorcelainZ(raw, repoSubpath string, caseInsensitive bool) []string {
	return dirtyFilesFromPorcelain(parsePorcelainEntries(raw), repoSubpath, caseInsensitive)
}

func parseDiffNameStatusZ(
	raw string,
	repoSubpath string,
	exemptPatterns []string,
	caseInsensitive bool,
) (reviewable, exempt []ChangedFile, exemptGitPaths, committedPaths []string) {
	reviewable = make([]ChangedFile, 0)
	exempt = make([]ChangedFile, 0)
	committedPaths = make([]string, 0)
	reviewableGitPaths := make(map[string]bool)
	var exemptGitCandidates []string

	skills.ForEachDiffNameStatusZEntry(raw, func(status, pathA, pathB string, isRenameOrCopy bool) {
		if isRenameOrCopy {
			oldGit, newGit := pathA, pathB
			oldRel, oldInside := prescreens.ToRepoRel(oldGit, repoSubpath, caseInsensitive)
			newRel, newInside := prescreens.ToRepoRel(newGit, repoSubpath, caseInsensitive)
			if oldInside && oldRel != "" && oldRel != "." {
				committedPaths = append(committedPaths, oldRel)
			}
			if newInside && newRel != "" && newRel != "." {
				committedPaths = append(committedPaths, newRel)
			}
			isExempt := oldInside && newInside &&
				prescreens.IsPathExempt(oldRel, exemptPatterns) &&
				prescreens.IsPathExempt(newRel, exemptPatterns)
			oldCopy := oldRel
			cf := ChangedFile{Status: status, Path: newRel, OldPath: &oldCopy, Exempt: isExempt}
			if isExempt {
				exempt = append(exempt, cf)
				exemptGitCandidates = append(exemptGitCandidates, oldGit, newGit)
			} else {
				reviewable = append(reviewable, cf)
				reviewableGitPaths[oldGit] = true
				reviewableGitPaths[newGit] = true
			}
			return
		}
		gitPath := pathA
		rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
		if inside && rel != "" && rel != "." {
			committedPaths = append(committedPaths, rel)
		}
		isExempt := inside && prescreens.IsPathExempt(rel, exemptPatterns)
		cf := ChangedFile{Status: status, Path: rel, OldPath: nil, Exempt: isExempt}
		if isExempt {
			exempt = append(exempt, cf)
			exemptGitCandidates = append(exemptGitCandidates, gitPath)
		} else {
			reviewable = append(reviewable, cf)
			reviewableGitPaths[gitPath] = true
		}
	})

	seenExempt := make(map[string]bool)
	for _, p := range exemptGitCandidates {
		if !reviewableGitPaths[p] && !seenExempt[p] {
			seenExempt[p] = true
			exemptGitPaths = append(exemptGitPaths, p)
		}
	}
	return reviewable, exempt, exemptGitPaths, committedPaths
}

func wrapCheckBarError(err error) error {
	var cbErr *checkbar.CheckBarError
	if errors.As(err, &cbErr) {
		return &SweepPrepError{Msg: cbErr.Error(), Err: cbErr}
	}
	return &SweepPrepError{Msg: err.Error(), Err: err}
}

func runFoldedBarGateChecks(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
	allowProtected bool,
	protBaseRef *string,
) ([]checks.CheckResult, error) {
	return runFoldedBarGateChecksWithResolvedGit(ctx, repoRoot, cfg, allowProtected, protBaseRef, nil)
}

func runFoldedBarGateChecksWithResolvedGit(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
	allowProtected bool,
	protBaseRef *string,
	resolvedGitIn *checkbar.ResolvedGitInput,
) ([]checks.CheckResult, error) {
	var (
		protCheck       checks.CheckResult
		specGenCheck    checks.CheckResult
		intentPropCheck checks.CheckResult
		err             error
	)
	if resolvedGitIn != nil {
		protCheck, specGenCheck, intentPropCheck, err = checkbar.CheckFoldedGitBarGatesWithResolvedGit(
			ctx, repoRoot, cfg, allowProtected, *resolvedGitIn,
		)
	} else {
		protCheck, specGenCheck, intentPropCheck, err = checkbar.CheckFoldedGitBarGates(
			ctx, repoRoot, cfg, allowProtected, protBaseRef,
		)
	}
	if err != nil {
		return nil, wrapCheckBarError(err)
	}
	specFreshCheck, err := checkbar.CheckRepoSpecialistsFreshGate(ctx, repoRoot, cfg)
	if err != nil {
		return nil, wrapCheckBarError(err)
	}
	var figCheck checks.CheckResult
	if resolvedGitIn != nil {
		figCheck = checkbar.CheckNoTestFiguresGateWithResolvedGit(ctx, repoRoot, cfg, *resolvedGitIn)
	} else {
		figBase := ""
		if protBaseRef != nil {
			figBase = *protBaseRef
		}
		figCheck = checkbar.CheckNoTestFiguresGateForBase(ctx, repoRoot, cfg, figBase)
	}
	return []checks.CheckResult{protCheck, figCheck, specGenCheck, specFreshCheck, intentPropCheck}, nil
}

func runPreSweepChecks(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
	branch string,
	effectiveBase string,
	dirty bool,
	dirtyFiles []string,
	allowProtected bool,
	homeDir string,
	diskUsageFn doctor.DiskUsageFunc,
	baselineMode bool,
	explicitBaseRef *string,
) ([]checks.CheckResult, error) {
	return runPreSweepChecksWithResolvedGit(
		ctx,
		repoRoot,
		cfg,
		branch,
		effectiveBase,
		dirty,
		dirtyFiles,
		allowProtected,
		false,
		homeDir,
		"",
		diskUsageFn,
		baselineMode,
		explicitBaseRef,
		nil,
	)
}

func runPreSweepChecksWithResolvedGit(
	ctx context.Context,
	repoRoot string,
	cfg *config.Config,
	branch string,
	effectiveBase string,
	dirty bool,
	dirtyFiles []string,
	allowProtected bool,
	allowDirty bool,
	homeDir string,
	resolvedDiffBase string,
	diskUsageFn doctor.DiskUsageFunc,
	baselineMode bool,
	explicitBaseRef *string,
	resolvedGitIn *checkbar.ResolvedGitInput,
) ([]checks.CheckResult, error) {
	results := make([]checks.CheckResult, 0, 16)
	results = append(results, doctor.CheckDiskSpaceWithOptions(repoRoot, cfg, nil, diskUsageFn))

	syncDocChecks, err := checkbar.RunRepoSyncAndDocChecks(ctx, repoRoot, cfg, config.LoadOptions{HomeDir: homeDir})
	if err != nil {
		return nil, err
	}
	results = append(results, syncDocChecks...)

	results = append(results, doctor.CheckGitHygiene(ctx, repoRoot, cfg))

	var protBaseRef *string
	gateBaseRef := effectiveBase
	if baselineMode {
		protBaseRef = explicitBaseRef
		if explicitBaseRef != nil {
			gateBaseRef = *explicitBaseRef
		} else {
			gateBaseRef = ""
		}
	} else {
		b := effectiveBase
		protBaseRef = &b
	}
	barChecks, err := runFoldedBarGateChecksWithResolvedGit(ctx, repoRoot, cfg, allowProtected, protBaseRef, resolvedGitIn)
	if err != nil {
		return nil, err
	}
	results = append(results, barChecks...)

	if resolvedGitIn != nil {
		results = append(results, checkbar.CheckGlobalZeroFootprintWithResolvedGit(ctx, repoRoot, cfg, *resolvedGitIn))
	} else {
		results = append(results, checkbar.CheckGlobalZeroFootprint(ctx, repoRoot, cfg, gateBaseRef, false))
	}
	results = append(results, checkbar.CheckUnconfirmedIntent(repoRoot, cfg, false))
	if resolvedGitIn != nil {
		results = append(results, checkbar.CheckRealCasesOnlyWithResolvedGit(ctx, repoRoot, cfg, *resolvedGitIn))
	} else {
		results = append(results, checkbar.CheckRealCasesOnlyProvenance(ctx, repoRoot, cfg, gateBaseRef, false))
	}

	hygDiffBase := strings.TrimSpace(resolvedDiffBase)
	if hygDiffBase == "" && resolvedGitIn != nil {
		hygDiffBase = strings.TrimSpace(resolvedGitIn.DiffBase)
	}
	hygRep, hygErr := findings.CheckFindingsHygiene(ctx, repoRoot, findings.HygieneOptions{
		BaseRef:          gateBaseRef,
		DiffBase:         hygDiffBase,
		Branch:           branch,
		RequireZeroOpen:  false,
		RequireCompleted: false,
		HomeDir:          homeDir,
		Config:           cfg,
	})
	if hygErr != nil {
		results = append(results, checks.CheckResult{
			Name:   "findings_hygiene",
			Status: checks.StatusFail,
			Detail: prescreens.SanitizeSubprocessErrorText(hygErr.Error()),
		})
	} else {
		results = append(results, hygRep.Check)
		if hygRep.NonConvergenceCheck != nil {
			results = append(results, *hygRep.NonConvergenceCheck)
		}
	}

	if !dirty {
		results = append(results, checks.CheckResult{
			Name:   "working_tree",
			Status: checks.StatusPass,
			Detail: "working tree is clean",
		})
	} else if baselineMode {
		results = append(results, checks.CheckResult{
			Name:   "working_tree",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf("%d uncommitted/untracked path(s) \u2014 checkpoint-commit before freezing review", len(dirtyFiles)),
		})
	} else if allowDirty {
		results = append(results, checks.CheckResult{
			Name:   "working_tree",
			Status: checks.StatusWarn,
			Detail: fmt.Sprintf("%d uncommitted/untracked path(s) (allowed via --allow-dirty preview; commit a checkpoint before freezing review)", len(dirtyFiles)),
		})
	} else {
		results = append(results, checks.CheckResult{
			Name:   "working_tree",
			Status: checks.StatusFail,
			Detail: fmt.Sprintf("uncommitted changes present (%d path(s)); commit a checkpoint first or pass --allow-dirty for preview", len(dirtyFiles)),
		})
	}

	if baselineMode {
		label := fmt.Sprintf("branch '%s'", branch)
		if branch == "HEAD" {
			label = "detached HEAD"
		}
		results = append(results, checks.CheckResult{
			Name:   "branch_target",
			Status: checks.StatusPass,
			Detail: fmt.Sprintf("baseline sweep valid on %s", label),
		})
	} else {
		normalizedBase, normErr := gitutil.NormalizeBaseBranchName(ctx, repoRoot, effectiveBase)
		if normErr != nil || normalizedBase == "" {
			normalizedBase = effectiveBase
		}
		if branch != "HEAD" && (branch == normalizedBase || branch == cfg.Git.DefaultBranch) {
			results = append(results, checks.CheckResult{
				Name:   "branch_target",
				Status: checks.StatusFail,
				Detail: fmt.Sprintf("on default/base branch '%s'; switch to a feature branch before sweeping", branch),
			})
		} else {
			branchLabel := fmt.Sprintf("feature branch '%s'", branch)
			if branch == "HEAD" {
				branchLabel = "detached HEAD"
			}
			results = append(results, checks.CheckResult{
				Name:   "branch_target",
				Status: checks.StatusPass,
				Detail: fmt.Sprintf("%s against '%s'", branchLabel, effectiveBase),
			})
		}
	}

	return results, nil
}

func isNontrivialSymbol(name string) bool {
	if len(name) < 4 {
		return false
	}
	if strings.HasPrefix(name, "__") && strings.HasSuffix(name, "__") {
		return false
	}
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "test_") || strings.HasPrefix(name, "Test") {
		return false
	}
	stripped := strings.TrimLeft(name, "_")
	if len(stripped) < 4 {
		return false
	}
	return !trivialSymbols[strings.ToLower(stripped)]
}

func truncateRunes(s string, maxRunes int) (string, bool) {
	if maxRunes <= 0 {
		return "", len(s) > 0
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i], true
		}
		count++
	}
	return s, false
}

func hasLeadingKeywordCI(s, kw string) bool {
	if len(s) <= len(kw) || !strings.EqualFold(s[:len(kw)], kw) {
		return false
	}
	return s[len(kw)] == ' ' || s[len(kw)] == '\t'
}

func stripLeadingDeclModifiers(s string) string {
	rem := strings.TrimSpace(s)
	for step := 0; step < 6 && len(rem) > 0; step++ {
		i := 0
		for i < len(rem) && ((rem[i] >= 'A' && rem[i] <= 'Z') || (rem[i] >= 'a' && rem[i] <= 'z')) {
			i++
		}
		if i == 0 || i >= len(rem) {
			break
		}
		word := strings.ToLower(rem[:i])
		// Handle Rust `pub(crate)` / `pub(super)` visibility scope.
		if word == "pub" && rem[i] == '(' {
			closeIdx := strings.IndexByte(rem[i+1:], ')')
			if closeIdx < 0 || closeIdx > 64 {
				break
			}
			after := i + 1 + closeIdx + 1
			if after >= len(rem) || (rem[after] != ' ' && rem[after] != '\t') {
				break
			}
			rem = strings.TrimLeft(rem[after:], " \t")
			continue
		}
		if rem[i] != ' ' && rem[i] != '\t' {
			break
		}
		next := strings.TrimLeft(rem[i:], " \t")
		switch word {
		case "default":
			if hasLeadingKeywordCI(next, "function") || hasLeadingKeywordCI(next, "async") ||
				hasLeadingKeywordCI(next, "class") || hasLeadingKeywordCI(next, "abstract") {
				rem = next
				continue
			}
			return rem
		case "data":
			// Strip Kotlin/C# `data` ONLY before class/object/struct (preserve Terraform `data "type" "name" {`).
			if hasLeadingKeywordCI(next, "class") || hasLeadingKeywordCI(next, "object") || hasLeadingKeywordCI(next, "struct") {
				rem = next
				continue
			}
			return rem
		case "case":
			// Strip Scala `case` ONLY before class/object.
			if hasLeadingKeywordCI(next, "class") || hasLeadingKeywordCI(next, "object") {
				rem = next
				continue
			}
			return rem
		case "value":
			// Strip Kotlin `value` ONLY before class.
			if hasLeadingKeywordCI(next, "class") {
				rem = next
				continue
			}
			return rem
		}
		if !declModifierWords[word] {
			break
		}
		rem = next
	}
	return rem
}

func extractSymbolFromCodeLine(line string) string {
	snippet, _ := truncateRunes(line, maxSymbolLineLen)
	normalized := stripLeadingDeclModifiers(snippet)
	if normalized == "" {
		return ""
	}
	for _, pat := range symbolDeclPatterns {
		m := pat.FindStringSubmatch(normalized)
		if len(m) >= 2 && m[1] != "" {
			return m[1]
		}
	}
	if m := typedMethodDeclRE.FindStringSubmatch(normalized); len(m) >= 3 && m[2] != "" {
		if !nonReturnTypeKeywords[strings.ToLower(m[1])] {
			return m[2]
		}
	}
	return ""
}

// ExtractChangedSymbols extracts up to maxSymbols nontrivial declared symbols
// from unified diff hunks across all 27 supported languages.
func ExtractChangedSymbols(diffText string, maxSymbols int) []string {
	return extractChangedSymbols(diffText, maxSymbols)
}

func extractChangedSymbols(diffText string, maxSymbols int) []string {
	if diffText == "" || maxSymbols <= 0 {
		return nil
	}
	symbols := make([]string, 0)
	seen := make(map[string]bool)

	record := func(candidate string) bool {
		if candidate == "" || seen[candidate] || !isNontrivialSymbol(candidate) {
			return false
		}
		seen[candidate] = true
		symbols = append(symbols, candidate)
		return len(symbols) >= maxSymbols
	}

	inHunk := false
	rest := diffText
	for len(rest) > 0 {
		var rawLine string
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rawLine = rest[:nl]
			rest = rest[nl+1:]
		} else {
			rawLine = rest
			rest = ""
		}
		rawLine = strings.TrimSuffix(rawLine, "\r")
		if strings.HasPrefix(rawLine, "diff --git ") {
			inHunk = false
			continue
		}
		if strings.HasPrefix(rawLine, "@@ ") {
			inHunk = true
			snippet, _ := truncateRunes(rawLine, maxSymbolLineLen)
			if hm := hunkHeaderRE.FindStringSubmatch(snippet); len(hm) >= 2 {
				ctxLine := strings.TrimSpace(hm[1])
				if ctxLine != "" && record(extractSymbolFromCodeLine(ctxLine)) {
					return symbols
				}
			}
			continue
		}
		if !inHunk {
			continue
		}
		if strings.HasPrefix(rawLine, "+") || strings.HasPrefix(rawLine, "-") {
			if record(extractSymbolFromCodeLine(rawLine[1:])) {
				return symbols
			}
		}
	}
	return symbols
}

func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, bool, bool, error) {
	var buf []byte
	exceeded := false
	hasNUL := false
	for {
		frag, isPrefix, err := r.ReadLine()
		if err != nil {
			if len(buf) == 0 && len(frag) == 0 {
				return nil, false, false, err
			}
			if len(frag) > 0 {
				if !hasNUL && bytes.IndexByte(frag, 0) >= 0 {
					hasNUL = true
				}
				if len(buf) < maxBytes {
					take := maxBytes - len(buf)
					if len(frag) > take {
						buf = append(buf, frag[:take]...)
						exceeded = true
					} else {
						buf = append(buf, frag...)
					}
				} else {
					exceeded = true
				}
			}
			return buf, exceeded, hasNUL, nil
		}
		if !hasNUL && bytes.IndexByte(frag, 0) >= 0 {
			hasNUL = true
		}
		if len(buf) < maxBytes {
			take := maxBytes - len(buf)
			if len(frag) > take {
				buf = append(buf, frag[:take]...)
				exceeded = true
			} else {
				buf = append(buf, frag...)
			}
		} else if len(frag) > 0 {
			exceeded = true
		}
		if !isPrefix {
			return buf, exceeded, hasNUL, nil
		}
	}
}

func cleanGitEnv() []string {
	raw := os.Environ()
	env := make([]string, 0, len(raw)+1)
	for _, entry := range raw {
		if key, _, ok := strings.Cut(entry, "="); ok && strings.EqualFold(key, "GIT_TERMINAL_PROMPT") {
			continue
		}
		env = append(env, entry)
	}
	return append(env, "GIT_TERMINAL_PROMPT=0")
}

func decodeUTF8Replace(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	return strings.ToValidUTF8(string(b), "\uFFFD")
}

func collectInteractionRefs(
	ctx context.Context,
	gitToplevel string,
	headSHA string,
	scope string,
	repoSubpath string,
	exemptPatterns []string,
	caseInsensitive bool,
	diffText string,
	grepPatterns []string,
	autoRefs bool,
) ([]InteractionRef, error) {
	return collectInteractionRefsWithFilter(
		ctx,
		gitToplevel,
		headSHA,
		scope,
		repoSubpath,
		exemptPatterns,
		nil,
		caseInsensitive,
		diffText,
		grepPatterns,
		autoRefs,
	)
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseGrepOutputStream(
	r io.Reader,
	headPrefix string,
	repoSubpath string,
	caseInsensitive bool,
	blockedMatcher *gitutil.BlockedGlobMatcher,
	exemptPatterns []string,
	querySource string,
	maxLines int,
	remainingBytes int,
) ([]string, int, bool, bool) {
	matchedLines := make([]string, 0)
	truncated := false
	stoppedEarly := false
	inMultilinePath := false
	var (
		lastGitPath  string
		lastRel      string
		lastAllowed  bool
		lastHasCache bool
	)

	reader := bufio.NewReaderSize(r, maxGrepRawLineBytes)
	for {
		rawLineBytes, lineExceeded, hasNUL, rerr := readBoundedLine(reader, maxGrepRawLineBytes)
		if rerr != nil {
			break
		}
		if inMultilinePath {
			if hasNUL {
				inMultilinePath = false
			}
			continue
		}
		if !hasNUL {
			inMultilinePath = true
			continue
		}

		cleaned := decodeUTF8Replace(bytes.TrimRight(rawLineBytes, "\r\n"))
		if headPrefix != "" {
			if !strings.HasPrefix(cleaned, headPrefix) {
				continue
			}
			cleaned = cleaned[len(headPrefix):]
		}

		idx := strings.IndexByte(cleaned, 0)
		if idx <= 0 {
			continue
		}
		gitPath := cleaned[:idx]
		rest := cleaned[idx+1:]
		nulIdx := strings.IndexByte(rest, 0)
		if nulIdx < 0 || !isASCIIDigits(rest[:nulIdx]) {
			continue
		}

		if !lastHasCache || gitPath != lastGitPath {
			rel, inside := prescreens.ToRepoRel(gitPath, repoSubpath, caseInsensitive)
			relArg := ""
			if inside {
				relArg = rel
			}
			allowed := inside &&
				!isPathBlocked(relArg, gitPath, blockedMatcher) &&
				!(querySource == "auto-symbol" && prescreens.IsPathExempt(rel, exemptPatterns))
			lastGitPath = gitPath
			lastRel = rel
			lastAllowed = allowed
			lastHasCache = true
		}
		if !lastAllowed {
			continue
		}
		displayLine := lastRel + ":" + rest[:nulIdx] + ":" + rest[nulIdx+1:]

		displayLine = prescreens.RedactSecretsInText(displayLine)
		truncStr, wasOver := truncateRunes(displayLine, maxGrepLineChars)
		if lineExceeded || wasOver {
			displayLine = truncStr + "..."
		}

		if len(matchedLines) >= maxLines {
			truncated = true
			stoppedEarly = true
			break
		}

		lineBytes := len(displayLine) + 1
		if lineBytes > remainingBytes {
			remainingBytes = 0
			truncated = true
			stoppedEarly = true
			break
		}

		matchedLines = append(matchedLines, displayLine)
		remainingBytes -= lineBytes
	}

	return matchedLines, remainingBytes, truncated, stoppedEarly
}

func collectInteractionRefsWithFilter(
	ctx context.Context,
	gitToplevel string,
	treeRef string,
	scope string,
	repoSubpath string,
	exemptPatterns []string,
	blockedMatcher *gitutil.BlockedGlobMatcher,
	caseInsensitive bool,
	diffText string,
	grepPatterns []string,
	autoRefs bool,
) ([]InteractionRef, error) {
	type querySpec struct {
		pattern string
		source  string
	}
	var queries []querySpec
	seenQueries := make(map[string]bool)

	for _, rawPat := range grepPatterns {
		if strings.TrimSpace(rawPat) == "" {
			return nil, &SweepPrepError{Msg: "--grep pattern must be a non-empty string"}
		}
		if strings.ContainsRune(rawPat, 0) {
			return nil, &SweepPrepError{Msg: "--grep pattern must not contain NUL bytes"}
		}
		if strings.ContainsAny(rawPat, "\n\r") {
			return nil, &SweepPrepError{Msg: "--grep pattern must not contain newline characters"}
		}
		if !seenQueries[rawPat] {
			seenQueries[rawPat] = true
			queries = append(queries, querySpec{pattern: rawPat, source: "grep"})
		}
	}

	if autoRefs && diffText != "" {
		for _, sym := range extractChangedSymbols(diffText, maxAutoSymbols) {
			if !seenQueries[sym] {
				seenQueries[sym] = true
				queries = append(queries, querySpec{pattern: sym, source: "auto-symbol"})
			}
		}
	}

	if len(queries) == 0 {
		return []InteractionRef{}, nil
	}

	refs := make([]InteractionRef, 0)
	remainingBytes := maxInteractionRefBytes
	headPrefix := ""
	if treeRef != "" {
		headPrefix = treeRef + ":"
	}
	perFileCap := fmt.Sprintf("%d", maxGrepLinesPerQuery+1)
	gitEnv := cleanGitEnv()

	blockedDir := gitToplevel
	if blockedDir != "" {
		if fsutil.IsFilesystemRoot(blockedDir) {
			blockedDir = ""
		} else if resolved, rerr := fsutil.ResolvePathStrictCycles(blockedDir); rerr == nil && fsutil.IsFilesystemRoot(resolved) {
			blockedDir = ""
		} else if abs, aerr := filepath.Abs(blockedDir); aerr == nil && fsutil.IsFilesystemRoot(abs) {
			blockedDir = ""
		}
	}
	gitExe := fsutil.ResolveSafeExecutable("git", blockedDir, fsutil.GitExtraBlockedDirs(gitToplevel), "", nil)
	if gitExe == "" {
		return nil, &SweepPrepError{Msg: "unable to locate a safe git executable outside the repository"}
	}

	for _, q := range queries {
		safeQuery := prescreens.RedactSecretsInText(q.pattern)
		if remainingBytes <= 0 {
			if q.source == "auto-symbol" {
				break
			}
			refs = append(refs, InteractionRef{
				Query:     safeQuery,
				Source:    q.source,
				Matches:   []string{},
				Truncated: true,
				TimedOut:  false,
			})
			continue
		}

		qCtx, cancel := context.WithTimeout(ctx, grepQueryTimeout)
		grepArgs := []string{
			"-C", gitToplevel,
			"-c", "core.fsmonitor=false",
			"-c", "core.quotepath=false",
			"grep",
			"--no-textconv",
			"-n",
			"-I",
			"-F",
			"-z",
			"--no-color",
			"-m", perFileCap,
			"-e", q.pattern,
		}
		if treeRef != "" {
			grepArgs = append(grepArgs, treeRef)
		}
		grepArgs = append(grepArgs, "--", scope)
		cmd := exec.CommandContext(qCtx, gitExe, grepArgs...)
		cmd.Env = gitEnv
		cmd.WaitDelay = gitutil.DefaultWaitDelay
		cmd.Stderr = io.Discard
		fsutil.ConfigureProcessGroup(cmd)

		stdout, pipeErr := cmd.StdoutPipe()
		if pipeErr != nil {
			cancel()
			if q.source == "grep" {
				refs = append(refs, InteractionRef{Query: safeQuery, Source: q.source, Matches: []string{}})
			}
			continue
		}
		if startErr := cmd.Start(); startErr != nil {
			cancel()
			if q.source == "grep" {
				refs = append(refs, InteractionRef{Query: safeQuery, Source: q.source, Matches: []string{}})
			}
			continue
		}
		pt, _ := fsutil.AttachProcessTree(cmd)
		stopKill := context.AfterFunc(qCtx, pt.Kill)

		matchedLines, nextRemaining, truncated, stoppedEarly := parseGrepOutputStream(
			stdout,
			headPrefix,
			repoSubpath,
			caseInsensitive,
			blockedMatcher,
			exemptPatterns,
			q.source,
			maxGrepLinesPerQuery,
			remainingBytes,
		)
		remainingBytes = nextRemaining

		if stoppedEarly {
			cancel()
		}
		_ = stdout.Close()
		waitErr := cmd.Wait()
		stopKill()
		pt.Close()
		timedOut := !stoppedEarly && errors.Is(qCtx.Err(), context.DeadlineExceeded)
		cancel()

		if timedOut {
			truncated = true
		} else if !stoppedEarly && waitErr != nil {
			exitCode := -1
			var exitErr *exec.ExitError
			if errors.As(waitErr, &exitErr) {
				exitCode = exitErr.ExitCode()
			}
			if exitCode != 0 && exitCode != 1 {
				if q.source == "grep" {
					refs = append(refs, InteractionRef{
						Query:     safeQuery,
						Source:    q.source,
						Matches:   []string{},
						Truncated: false,
						TimedOut:  false,
					})
				}
				continue
			}
		}

		if q.source == "grep" || len(matchedLines) > 0 || timedOut {
			refs = append(refs, InteractionRef{
				Query:     safeQuery,
				Source:    q.source,
				Matches:   matchedLines,
				Truncated: truncated,
				TimedOut:  timedOut,
			})
		}
	}

	return refs, nil
}

func sanitizeAndTruncateTailUTF8(data []byte, maxBytes int, alreadyTruncated bool, headDropped bool) (string, bool) {
	return sanitizeAndTruncateTailUTF8WithPEM(data, maxBytes, alreadyTruncated, headDropped, false)
}

func sanitizeAndTruncateTailUTF8WithPEM(data []byte, maxBytes int, alreadyTruncated bool, headDropped bool, startsInPEM bool) (string, bool) {
	if maxBytes < 0 {
		maxBytes = 0
	}
	wasTruncated := alreadyTruncated || len(data) > maxBytes
	if headDropped && len(data) > 0 {
		skip := 0
		for skip < 3 && skip < len(data) && (data[skip]&0xC0) == 0x80 {
			skip++
		}
		if skip > 0 {
			data = data[skip:]
		}
	}
	decoded := decodeUTF8Replace(data)
	var redacted string
	if startsInPEM && decoded != "" {
		redacted = prescreens.SanitizeSubprocessErrorText(syntheticPEMHeader + decoded)
		redacted = strings.TrimPrefix(redacted, syntheticPEMRedactedPrefix)
	} else {
		redacted = prescreens.SanitizeSubprocessErrorText(decoded)
	}
	if len(redacted) > maxBytes {
		tail := redacted[len(redacted)-maxBytes:]
		skip := 0
		for skip < 3 && skip < len(tail) && !utf8.RuneStart(tail[skip]) {
			skip++
		}
		if skip > 0 {
			tail = tail[skip:]
		}
		redacted = strings.Clone(tail)
		wasTruncated = true
	}
	return redacted, wasTruncated
}

// splitTestCmd splits a `--test-cmd` string into argv without invoking a shell,
// preserving Windows backslash paths when posix is false.
func splitTestCmd(cmd string, posix bool) ([]string, error) {
	if strings.TrimSpace(cmd) == "" {
		return nil, &SweepPrepError{Msg: "--test-cmd must be a non-empty command string"}
	}
	if strings.ContainsRune(cmd, 0) {
		return nil, &SweepPrepError{Msg: "--test-cmd must not contain NUL bytes"}
	}

	var argv []string
	var cur strings.Builder
	inToken := false
	var quote byte

	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if quote != 0 {
			if posix {
				if quote == '\'' {
					if c == '\'' {
						quote = 0
					} else {
						cur.WriteByte(c)
					}
					continue
				}
				// double quote in POSIX mode
				if c == '\\' && i+1 < len(cmd) {
					next := cmd[i+1]
					if next == '"' || next == '\\' || next == '$' || next == '`' || next == '\n' {
						if next != '\n' {
							cur.WriteByte(next)
						}
						i++
						continue
					}
				}
				if c == '"' {
					quote = 0
				} else {
					cur.WriteByte(c)
				}
				continue
			}
			// non-POSIX (Windows): preserve backslashes, strip matching quotes
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}

		// Outside quotes
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v' {
			if inToken {
				argv = append(argv, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			inToken = true
			continue
		}
		if posix && c == '\\' {
			if i+1 < len(cmd) {
				i++
				if cmd[i] != '\n' {
					cur.WriteByte(cmd[i])
					inToken = true
				}
			} else {
				return nil, &SweepPrepError{Msg: "invalid --test-cmd syntax: No escaped character"}
			}
			continue
		}
		cur.WriteByte(c)
		inToken = true
	}

	if quote != 0 {
		return nil, &SweepPrepError{Msg: "invalid --test-cmd syntax: No closing quotation"}
	}
	if inToken {
		argv = append(argv, cur.String())
	}
	if len(argv) == 0 {
		return nil, &SweepPrepError{Msg: "--test-cmd must parse into non-empty arguments"}
	}
	for _, part := range argv {
		if strings.TrimSpace(part) == "" || strings.ContainsRune(part, 0) {
			return nil, &SweepPrepError{Msg: "--test-cmd must parse into non-empty arguments"}
		}
	}
	return argv, nil
}

type tailBuffer struct {
	mu              sync.Mutex
	buf             []byte
	head            int
	length          int
	seenBytes       int
	streamTruncated bool
	headDropped     bool
	minKeep         int
	maxKeep         int

	evictedInPEM  bool
	evictCarry    [maxPEMCarry]byte
	evictCarryLen int
}

func (tb *tailBuffer) effectiveCapLocked() int {
	maxKeep := tb.maxKeep
	if maxKeep < 0 {
		maxKeep = 0
	}
	minKeep := tb.minKeep
	if minKeep < 0 {
		minKeep = 0
	}
	if minKeep > maxKeep {
		minKeep = maxKeep
	}
	tb.minKeep = minKeep
	tb.maxKeep = maxKeep
	return maxKeep
}

func (tb *tailBuffer) feedEvictedPEMLocked(p []byte) {
	if len(p) == 0 {
		return
	}

	if tb.evictCarryLen > 0 {
		take := len(p)
		if take > 64 {
			take = 64
		}
		hasNL := false
		if nl := bytes.IndexByte(p[:take], '\n'); nl >= 0 {
			take = nl
			hasNL = true
		}
		var seamBuf [maxPEMCarry + 64]byte
		copy(seamBuf[:tb.evictCarryLen], tb.evictCarry[:tb.evictCarryLen])
		copy(seamBuf[tb.evictCarryLen:tb.evictCarryLen+take], p[:take])
		seam := seamBuf[:tb.evictCarryLen+take]

		seamPos := 0
		matched := false
		if bytes.Contains(seam, []byte("-----")) && bytes.Contains(seam, []byte("PRIVATE KEY")) {
			for seamPos < len(seam) {
				if !tb.evictedInPEM {
					hm := pemHeaderRE.FindIndex(seam[seamPos:])
					if hm == nil {
						break
					}
					tb.evictedInPEM = true
					seamPos += hm[1]
					matched = true
				} else {
					fm := pemFooterRE.FindIndex(seam[seamPos:])
					if fm == nil {
						break
					}
					tb.evictedInPEM = false
					seamPos += fm[1]
					matched = true
				}
			}
		}
		if matched {
			if seamPos > tb.evictCarryLen {
				p = p[seamPos-tb.evictCarryLen:]
			}
			tb.evictCarryLen = 0
		} else if !hasNL && len(p) <= 64 {
			rem := seam
			if len(rem) > maxPEMCarry {
				rem = rem[len(rem)-maxPEMCarry:]
			}
			copy(tb.evictCarry[:len(rem)], rem)
			tb.evictCarryLen = len(rem)
			return
		} else {
			tb.evictCarryLen = 0
		}
	}

	if len(p) == 0 {
		return
	}

	pos := 0
	if bytes.Contains(p, []byte("-----")) && bytes.Contains(p, []byte("PRIVATE KEY")) {
		for pos < len(p) {
			if !tb.evictedInPEM {
				hm := pemHeaderRE.FindIndex(p[pos:])
				if hm == nil {
					break
				}
				tb.evictedInPEM = true
				pos += hm[1]
			} else {
				fm := pemFooterRE.FindIndex(p[pos:])
				if fm == nil {
					break
				}
				tb.evictedInPEM = false
				pos += fm[1]
			}
		}
	}

	rem := p[pos:]
	if lastNL := bytes.LastIndexByte(rem, '\n'); lastNL >= 0 {
		rem = rem[lastNL+1:]
	}
	if len(rem) > maxPEMCarry {
		rem = rem[len(rem)-maxPEMCarry:]
	}
	copy(tb.evictCarry[:len(rem)], rem)
	tb.evictCarryLen = len(rem)
}

func (tb *tailBuffer) evictFromRingLocked(n int) {
	if n <= 0 || tb.length == 0 {
		return
	}
	if n > tb.length {
		n = tb.length
	}
	capBytes := len(tb.buf)
	first := capBytes - tb.head
	if first > n {
		first = n
	}
	tb.feedEvictedPEMLocked(tb.buf[tb.head : tb.head+first])
	if rem := n - first; rem > 0 {
		tb.feedEvictedPEMLocked(tb.buf[:rem])
	}
	tb.head = (tb.head + n) % capBytes
	tb.length -= n
	tb.headDropped = true
}

func (tb *tailBuffer) writeChunk(p []byte) {
	if len(p) == 0 {
		return
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()

	if !tb.streamTruncated {
		if len(p) > maxTestOutputBytes-tb.seenBytes {
			tb.streamTruncated = true
			tb.seenBytes = maxTestOutputBytes + 1
		} else {
			tb.seenBytes += len(p)
		}
	}

	capBytes := tb.effectiveCapLocked()
	if capBytes == 0 {
		tb.headDropped = true
		tb.feedEvictedPEMLocked(p)
		return
	}
	if len(tb.buf) != capBytes {
		tb.buf = make([]byte, capBytes)
		tb.head = 0
		tb.length = 0
	}

	if len(p) >= capBytes {
		if tb.length > 0 {
			tb.evictFromRingLocked(tb.length)
		}
		excess := len(p) - capBytes
		if excess > 0 {
			tb.headDropped = true
			tb.feedEvictedPEMLocked(p[:excess])
		}
		copy(tb.buf, p[excess:])
		tb.head = 0
		tb.length = capBytes
		return
	}

	if overflow := tb.length + len(p) - capBytes; overflow > 0 {
		tb.evictFromRingLocked(overflow)
	}
	tail := (tb.head + tb.length) % capBytes
	first := capBytes - tail
	if first > len(p) {
		first = len(p)
	}
	copy(tb.buf[tail:tail+first], p[:first])
	if rem := len(p) - first; rem > 0 {
		copy(tb.buf[:rem], p[first:])
	}
	tb.length += len(p)
}

func (tb *tailBuffer) snapshotWithPEM() ([]byte, bool, bool, bool) {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	out := make([]byte, tb.length)
	if tb.length > 0 {
		first := len(tb.buf) - tb.head
		if first > tb.length {
			first = tb.length
		}
		copy(out[:first], tb.buf[tb.head:tb.head+first])
		if rem := tb.length - first; rem > 0 {
			copy(out[first:], tb.buf[:rem])
		}
	}

	startsInPEM := tb.evictedInPEM
	if tb.evictCarryLen > 0 && len(out) > 0 {
		take := len(out)
		if take > 64 {
			take = 64
		}
		if nl := bytes.IndexByte(out[:take], '\n'); nl >= 0 {
			take = nl
		}
		var seamBuf [maxPEMCarry + 64]byte
		copy(seamBuf[:tb.evictCarryLen], tb.evictCarry[:tb.evictCarryLen])
		copy(seamBuf[tb.evictCarryLen:tb.evictCarryLen+take], out[:take])
		seam := seamBuf[:tb.evictCarryLen+take]
		if bytes.Contains(seam, []byte("-----")) && bytes.Contains(seam, []byte("PRIVATE KEY")) {
			if !startsInPEM {
				if hm := pemHeaderRE.FindIndex(seam); hm != nil && hm[0] < tb.evictCarryLen && hm[1] > tb.evictCarryLen {
					startsInPEM = true
				}
			} else {
				if fm := pemFooterRE.FindIndex(seam); fm != nil && fm[0] < tb.evictCarryLen && fm[1] > tb.evictCarryLen {
					startsInPEM = false
				}
			}
		}
	}

	return out, tb.streamTruncated, tb.headDropped, startsInPEM
}

func (tb *tailBuffer) snapshot() ([]byte, bool, bool) {
	out, streamTrunc, headDropped, _ := tb.snapshotWithPEM()
	return out, streamTrunc, headDropped
}

func runOptInTests(
	ctx context.Context,
	root string,
	cfg *config.Config,
	testCmd *string,
	testTimeoutSec int,
) (*TestRunResult, checks.CheckResult, error) {
	var argv []string
	if testCmd != nil {
		var err error
		argv, err = splitTestCmd(*testCmd, runtime.GOOS != "windows")
		if err != nil {
			return nil, checks.CheckResult{}, err
		}
	} else {
		argv = make([]string, len(cfg.Tests.Command))
		copy(argv, cfg.Tests.Command)
		if len(argv) == 0 {
			return nil, checks.CheckResult{}, &SweepPrepError{
				Msg: "no test command configured; pass --test-cmd <cmd> or set " +
					"[stewardkit.tests].command in .stewardkit.toml",
			}
		}
	}

	runCtx, cancelRun := context.WithTimeout(ctx, time.Duration(testTimeoutSec)*time.Second)
	defer cancelRun()

	t0 := time.Now()
	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	cmd.Dir = root
	cmd.WaitDelay = 2 * time.Second
	fsutil.ConfigureProcessGroup(cmd)

	pr, pw, pipeErr := os.Pipe()
	if pipeErr != nil {
		return nil, checks.CheckResult{}, &SweepPrepError{
			Msg: fmt.Sprintf("unable to execute test command %s: %s", checkbar.PythonReprString(prescreens.SanitizeSubprocessErrorText(argv[0])), prescreens.SanitizeSubprocessErrorText(pipeErr.Error())),
			Err: pipeErr,
		}
	}
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, checks.CheckResult{}, &SweepPrepError{
			Msg: fmt.Sprintf("unable to execute test command %s: %s", checkbar.PythonReprString(prescreens.SanitizeSubprocessErrorText(argv[0])), prescreens.SanitizeSubprocessErrorText(err.Error())),
			Err: err,
		}
	}
	// Close write end in parent so EOF fires when child (and its descendants) exit.
	_ = pw.Close()

	tree, _ := fsutil.AttachProcessTree(cmd)
	defer tree.Close()
	stopKill := context.AfterFunc(runCtx, tree.Kill)
	defer stopKill()

	// Keep at least 4 KiB of lookback ahead of the 16 KiB tail boundary (bounded
	// at 24 KiB) so secrets straddling the 16 KiB boundary are fully visible to
	// SanitizeSubprocessErrorText before tail-truncation.
	tb := &tailBuffer{
		minKeep: maxTestOutputBytes + 4096,
		maxKeep: maxTestOutputBytes + 8192,
	}
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		defer pr.Close()
		buf := make([]byte, 4096)
		for {
			n, rerr := pr.Read(buf)
			if n > 0 {
				tb.writeChunk(buf[:n])
			}
			if rerr != nil {
				return
			}
		}
	}()

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	var (
		timedOut bool
		passed   bool
		exitCode *int
	)

	select {
	case waitErr := <-waitDone:
		if waitErr == nil {
			zero := 0
			exitCode = &zero
			passed = true
		} else if runCtx.Err() != nil {
			timedOut = true
			passed = false
		} else {
			var ee *exec.ExitError
			if errors.As(waitErr, &ee) {
				code := ee.ExitCode()
				exitCode = &code
			} else {
				code := -1
				exitCode = &code
			}
			passed = false
		}
	case <-runCtx.Done():
		timedOut = true
		passed = false
		tree.Kill()
		select {
		case <-waitDone:
		case <-time.After(2 * time.Second):
		}
	}
	stopKill()
	tree.Close()

	select {
	case <-readerDone:
	case <-time.After(2 * time.Second):
		_ = pr.Close()
	}

	combined, wasStreamTrunc, headDropped, startsInPEM := tb.snapshotWithPEM()
	durationSec := math.Round(time.Since(t0).Seconds()*1000) / 1000
	excerpt, truncated := sanitizeAndTruncateTailUTF8WithPEM(combined, maxTestOutputBytes, wasStreamTrunc, headDropped, startsInPEM)

	sanitizedCmd := make([]string, len(argv))
	for i, arg := range argv {
		sanitizedCmd[i] = prescreens.SanitizeSubprocessErrorText(arg)
	}
	res := &TestRunResult{
		Command:       sanitizedCmd,
		ExitCode:      exitCode,
		Passed:        passed,
		TimedOut:      timedOut,
		DurationSec:   durationSec,
		OutputExcerpt: excerpt,
		Truncated:     truncated,
	}

	cmdLabel := prescreens.SanitizeSubprocessErrorText(strings.Join(sanitizedCmd, " "))
	var detail string
	switch {
	case timedOut:
		detail = fmt.Sprintf("timed out after %ds (%s)", testTimeoutSec, cmdLabel)
	case passed:
		detail = fmt.Sprintf("passed in %.2fs (%s)", durationSec, cmdLabel)
	default:
		codeLabel := "None"
		if exitCode != nil {
			codeLabel = fmt.Sprintf("%d", *exitCode)
		}
		detail = fmt.Sprintf("failed with exit code %s in %.2fs (%s)", codeLabel, durationSec, cmdLabel)
	}
	status := checks.StatusFail
	if passed {
		status = checks.StatusPass
	}
	return res, checks.CheckResult{Name: "test_suite", Status: status, Detail: detail}, nil
}

// writeBundleSafely atomically writes bundleMarkdown to outPath while rejecting
// symlinks/junctions inside repoRoot, symlink leaf targets, dangling/cyclic
// symlinks, non-regular targets, and repository containment escapes.
func writeBundleSafely(outPath, repoRoot, bundleMarkdown string) (string, error) {
	if strings.TrimSpace(outPath) == "" {
		return "", &SweepPrepError{Msg: "output path must be non-empty"}
	}
	if strings.ContainsRune(outPath, 0) {
		return "", &SweepPrepError{Msg: "output path must not contain NUL bytes"}
	}

	expandedOut, err := config.ExpandUser(outPath)
	if err != nil {
		return "", &SweepPrepError{Msg: fmt.Sprintf("unable to resolve output path %s: %v", outPath, err), Err: err}
	}
	if strings.HasSuffix(outPath, "/") || (runtime.GOOS == "windows" && strings.HasSuffix(outPath, `\`)) {
		return "", &SweepPrepError{Msg: fmt.Sprintf("output path must not end with a path separator: %s", outPath)}
	}

	written, err := fsutil.WriteFileSafelyForRepo(expandedOut, repoRoot, []byte(bundleMarkdown))
	if err != nil {
		return "", &SweepPrepError{Msg: err.Error(), Err: err}
	}
	return written, nil
}

type sweepGitState struct {
	headSHA            string
	baseSHA            string
	resolvedPrevSHA    *string
	branch             string
	mergeBase          *string
	dirtyFiles         []string
	dirty              bool
	hasWorktreeChanges bool
}

type sweepRangeDiff struct {
	reviewable     []ChangedFile
	exempt         []ChangedFile
	committedPaths []string
	diffStat       string
	diffText       string
	diffBytes      int
}

type sweepCollectedDiffs struct {
	reviewableFiles      []ChangedFile
	exemptFiles          []ChangedFile
	committedPaths       []string
	diffStat             string
	diffText             string
	diffBytes            int
	zeroChangeExit       bool
	incrementalDiffStat  string
	incrementalDiffText  string
	incrementalDiffBytes int
}

type sweepAuditResult struct {
	reviewablePaths          []string
	securityAuditEnabled     bool
	performanceAuditEnabled  bool
	securityTriggers         []skills.SecurityTrigger
	securityAuditRequired    bool
	performanceTriggers      []skills.PerformanceTrigger
	performanceAuditRequired bool
	performanceDomains       []string
	prescreenFindings        []prescreens.PrescreenFinding
	checkList                []checks.CheckResult
	ok                       bool
	fusedSimplifyReport      *simplify.SimplifyReport
	fusedSimplifyRan         bool
}

type sweepSimplifyResult struct {
	enabled      bool
	required     bool
	triggers     []string
	triggerFiles []string
	scope        string
	report       *simplify.SimplifyReport
}

func collectReviewablePaths(reviewableFiles []ChangedFile, exemptPatterns []string) []string {
	reviewablePaths := make([]string, 0, len(reviewableFiles))
	seenReviewable := make(map[string]bool)
	for _, cf := range reviewableFiles {
		if cf.Path != "" && !seenReviewable[cf.Path] {
			seenReviewable[cf.Path] = true
			reviewablePaths = append(reviewablePaths, cf.Path)
		}
		if cf.OldPath != nil && *cf.OldPath != "" &&
			!prescreens.IsPathExempt(*cf.OldPath, exemptPatterns) &&
			!seenReviewable[*cf.OldPath] {
			seenReviewable[*cf.OldPath] = true
			reviewablePaths = append(reviewablePaths, *cf.OldPath)
		}
	}
	return reviewablePaths
}

func resolvePerformanceTriggersAndDomains(
	performanceAuditEnabled bool,
	hasReviewableFiles bool,
	surfacePerfTriggers []skills.PerformanceTrigger,
	perfPrescreenFindings []prescreens.PrescreenFinding,
) ([]skills.PerformanceTrigger, bool, []string) {
	performanceTriggers := []skills.PerformanceTrigger{}
	if performanceAuditEnabled {
		var prescreenPerfTriggers []skills.PerformanceTrigger
		if hasReviewableFiles && len(perfPrescreenFindings) > 0 {
			perfByPath := make(map[string][]string)
			for _, pf := range perfPrescreenFindings {
				loc := pf.Path
				if pf.Line != nil {
					loc = fmt.Sprintf("%s:%d", pf.Path, *pf.Line)
				}
				reason := fmt.Sprintf("perf_prescreen [%s] at %s: %s", pf.RuleID, loc, pf.Summary)
				bucket := perfByPath[pf.Path]
				if !containsString(bucket, reason) {
					perfByPath[pf.Path] = append(bucket, reason)
				}
			}
			paths := make([]string, 0, len(perfByPath))
			for p := range perfByPath {
				paths = append(paths, p)
			}
			sort.Strings(paths)
			for _, p := range paths {
				prescreenPerfTriggers = append(prescreenPerfTriggers, skills.PerformanceTrigger{
					Category: "perf_prescreen",
					Path:     p,
					Reasons:  perfByPath[p],
				})
			}
		}
		if hasReviewableFiles || len(surfacePerfTriggers) > 0 {
			performanceTriggers = mergePerformanceTriggers(surfacePerfTriggers, prescreenPerfTriggers)
		}
	}
	performanceAuditRequired := len(performanceTriggers) > 0

	performanceDomains := []string{}
	if performanceAuditRequired {
		for _, fd := range perfspecs.ResolvePerfFocusDomains(toPerfTriggerInputs(performanceTriggers)) {
			performanceDomains = append(performanceDomains, fd[0])
		}
	}
	return performanceTriggers, performanceAuditRequired, performanceDomains
}

func resolveSweepGitState(
	ctx context.Context,
	gitToplevel string,
	scope string,
	repoSubpath string,
	caseInsensitive bool,
	effectiveBase string,
	prevSHA *string,
) (sweepGitState, error) {
	headRes, headErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	headSHA := strings.TrimSpace(headRes.Stdout)
	if headErr != nil || headSHA == "" {
		return sweepGitState{}, &SweepPrepError{Msg: "HEAD has no commits yet", Err: headErr}
	}
	if !oidHexRE.MatchString(headSHA) {
		return sweepGitState{}, &SweepPrepError{Msg: fmt.Sprintf("unexpected HEAD commit OID: %s", checkbar.PythonReprString(headSHA))}
	}

	baseRes, baseErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", effectiveBase+"^{commit}")
	baseSHA := strings.TrimSpace(baseRes.Stdout)
	if baseErr != nil || baseSHA == "" {
		return sweepGitState{}, &SweepPrepError{
			Msg: fmt.Sprintf("base ref %s could not be resolved; pass --base <ref>", checkbar.PythonReprString(effectiveBase)),
			Err: baseErr,
		}
	}
	if !oidHexRE.MatchString(baseSHA) {
		return sweepGitState{}, &SweepPrepError{
			Msg: fmt.Sprintf("unexpected base commit OID for %s: %s", checkbar.PythonReprString(effectiveBase), checkbar.PythonReprString(baseSHA)),
		}
	}

	var resolvedPrevSHA *string
	if prevSHA != nil {
		validatedPrev, perr := validateBaseRef(*prevSHA, "prev sha")
		if perr != nil {
			return sweepGitState{}, perr
		}
		prevRes, prevErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--verify", "--quiet", validatedPrev+"^{commit}")
		prevOID := strings.TrimSpace(prevRes.Stdout)
		if prevErr != nil || prevOID == "" {
			return sweepGitState{}, &SweepPrepError{
				Msg: fmt.Sprintf("prev ref %s could not be resolved to a commit", checkbar.PythonReprString(validatedPrev)),
				Err: prevErr,
			}
		}
		if !oidHexRE.MatchString(prevOID) {
			return sweepGitState{}, &SweepPrepError{
				Msg: fmt.Sprintf("unexpected prev commit OID for %s: %s", checkbar.PythonReprString(validatedPrev), checkbar.PythonReprString(prevOID)),
			}
		}
		resolvedPrevSHA = &prevOID
	}

	branchRes, branchErr := gitutil.RunGit(ctx, gitToplevel, "rev-parse", "--abbrev-ref", "HEAD")
	branch := "HEAD"
	if branchErr == nil {
		if b := strings.TrimSpace(branchRes.Stdout); b != "" {
			branch = b
		}
	}

	var mergeBase *string
	mbRes, mbErr := gitutil.RunGit(ctx, gitToplevel, "merge-base", baseSHA, headSHA)
	if mbErr == nil {
		mbText := strings.TrimSpace(mbRes.Stdout)
		if oidHexRE.MatchString(mbText) {
			mergeBase = &mbText
		}
	}

	statusOut, statusErr := runSweepPorcelainStatusZ(ctx, gitToplevel, scope, "normal")
	if statusErr != nil {
		return sweepGitState{}, statusErr
	}
	dirtyFiles := parsePorcelainZ(statusOut, repoSubpath, caseInsensitive)

	return sweepGitState{
		headSHA:            headSHA,
		baseSHA:            baseSHA,
		resolvedPrevSHA:    resolvedPrevSHA,
		branch:             branch,
		mergeBase:          mergeBase,
		dirtyFiles:         dirtyFiles,
		dirty:              len(dirtyFiles) > 0,
		hasWorktreeChanges: len(dirtyFiles) > 0 || statusOut != "",
	}, nil
}

func runSweepPreChecksAndTests(
	ctx context.Context,
	root string,
	cfg *config.Config,
	gitState sweepGitState,
	effectiveBase string,
	resolvedHome string,
	opts SweepOptions,
	testTimeout int,
	resolvedGitIn *checkbar.ResolvedGitInput,
) ([]checks.CheckResult, *TestRunResult, bool, error) {
	var (
		checkList []checks.CheckResult
		err       error
	)
	if opts.SkipChecks {
		checkList = []checks.CheckResult{}
	} else {
		checkList, err = runPreSweepChecksWithResolvedGit(
			ctx,
			root,
			cfg,
			gitState.branch,
			effectiveBase,
			gitState.dirty,
			gitState.dirtyFiles,
			opts.AllowProtected,
			opts.AllowDirty,
			resolvedHome,
			resolveSweepDiffBase(gitState),
			opts.DiskUsageFn,
			false,
			nil,
			resolvedGitIn,
		)
		if err != nil {
			return nil, nil, false, err
		}
	}

	var testResult *TestRunResult
	if opts.RunTests {
		var testCheck checks.CheckResult
		testResult, testCheck, err = runOptInTests(ctx, root, cfg, opts.TestCmd, testTimeout)
		if err != nil {
			return nil, nil, false, err
		}
		checkList = append(checkList, testCheck)
	}

	return checkList, testResult, !checks.HasFailures(checkList), nil
}

func collectRangeDiff(
	ctx context.Context,
	gitToplevel string,
	diffRange string,
	scope string,
	repoSubpath string,
	exemptPatterns []string,
	caseInsensitive bool,
	listLabel string,
	statLabel string,
	diffLabel string,
) (sweepRangeDiff, error) {
	nsRes, nsErr := gitutil.RunGit(
		ctx,
		gitToplevel,
		"-c", "core.quotepath=false",
		"diff",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--name-status",
		"-z",
		diffRange,
		"--",
		scope,
	)
	if nsErr != nil {
		return sweepRangeDiff{}, &SweepPrepError{
			Msg: fmt.Sprintf("unable to list %s: %s", listLabel, prescreens.FormatGitErrDetail(nsErr, nsRes.Stderr)),
			Err: nsErr,
		}
	}

	reviewable, exempt, exemptGitPaths, committedPaths := parseDiffNameStatusZ(
		nsRes.Stdout,
		repoSubpath,
		exemptPatterns,
		caseInsensitive,
	)
	out := sweepRangeDiff{
		reviewable:     reviewable,
		exempt:         exempt,
		committedPaths: committedPaths,
	}
	if len(reviewable) == 0 {
		return out, nil
	}

	pathspecs := make([]string, 0, 2+len(exemptGitPaths))
	pathspecs = append(pathspecs, "--", scope)
	for _, p := range exemptGitPaths {
		pathspecs = append(pathspecs, ":(exclude,literal)"+p)
	}

	statArgs := append([]string{
		"-c", "core.quotepath=false",
		"diff",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--stat",
		diffRange,
	}, pathspecs...)
	statRes, statErr := gitutil.RunGit(ctx, gitToplevel, statArgs...)
	if statErr != nil {
		return sweepRangeDiff{}, &SweepPrepError{
			Msg: fmt.Sprintf("unable to generate %s: %s", statLabel, prescreens.FormatGitErrDetail(statErr, statRes.Stderr)),
			Err: statErr,
		}
	}
	out.diffStat = strings.TrimRight(statRes.Stdout, "\r\n")

	diffArgs := append([]string{
		"-c", "core.quotepath=false",
		"diff",
		"--no-ext-diff",
		"--no-textconv",
		"--no-color",
		"--src-prefix=a/",
		"--dst-prefix=b/",
		diffRange,
	}, pathspecs...)
	diffRes, diffErr := gitutil.RunGit(ctx, gitToplevel, diffArgs...)
	if diffErr != nil {
		return sweepRangeDiff{}, &SweepPrepError{
			Msg: fmt.Sprintf("unable to generate %s: %s", diffLabel, prescreens.FormatGitErrDetail(diffErr, diffRes.Stderr)),
			Err: diffErr,
		}
	}
	out.diffText = diffRes.Stdout
	out.diffBytes = len(out.diffText)
	return out, nil
}

func resolveSweepDiffBase(gitState sweepGitState) string {
	if gitState.mergeBase != nil && *gitState.mergeBase != "" {
		return *gitState.mergeBase
	}
	return gitState.baseSHA
}

func collectSweepDiffs(
	ctx context.Context,
	gitToplevel string,
	scope string,
	repoSubpath string,
	exemptPatterns []string,
	caseInsensitive bool,
	gitState sweepGitState,
) (sweepCollectedDiffs, error) {
	diffBase := resolveSweepDiffBase(gitState)
	mainDiff, err := collectRangeDiff(
		ctx,
		gitToplevel,
		diffBase+".."+gitState.headSHA,
		scope,
		repoSubpath,
		exemptPatterns,
		caseInsensitive,
		"changed files",
		"diff stat",
		"frozen diff",
	)
	if err != nil {
		return sweepCollectedDiffs{}, err
	}

	collected := sweepCollectedDiffs{
		reviewableFiles: mainDiff.reviewable,
		exemptFiles:     mainDiff.exempt,
		committedPaths:  mainDiff.committedPaths,
		diffStat:        mainDiff.diffStat,
		diffText:        mainDiff.diffText,
		diffBytes:       mainDiff.diffBytes,
		zeroChangeExit:  len(mainDiff.reviewable) == 0,
	}

	if gitState.resolvedPrevSHA != nil {
		incDiff, incErr := collectRangeDiff(
			ctx,
			gitToplevel,
			*gitState.resolvedPrevSHA+".."+gitState.headSHA,
			scope,
			repoSubpath,
			exemptPatterns,
			caseInsensitive,
			"incremental changed files",
			"incremental diff stat",
			"incremental diff",
		)
		if incErr != nil {
			return sweepCollectedDiffs{}, incErr
		}
		collected.incrementalDiffStat = incDiff.diffStat
		collected.incrementalDiffText = incDiff.diffText
		collected.incrementalDiffBytes = incDiff.diffBytes
	}

	return collected, nil
}

func runSweepPrescreensAndAudits(
	root string,
	cfg *config.Config,
	repoSubpath string,
	caseInsensitive bool,
	exemptPatterns []string,
	diffs sweepCollectedDiffs,
	checkList []checks.CheckResult,
	ok bool,
	opts SweepOptions,
	includePrescreens bool,
) (sweepAuditResult, error) {
	reviewablePaths := collectReviewablePaths(diffs.reviewableFiles, exemptPatterns)

	auditPaths := reviewablePaths
	auditDiff := diffs.diffText
	if len(diffs.reviewableFiles) == 0 {
		auditPaths = nil
		auditDiff = ""
	}
	auditEval := skills.EvaluateAuditSurfaces(
		auditPaths,
		auditDiff,
		skills.AuditSurfaceOptions{
			RepoSubpath:           repoSubpath,
			IncludeSecurity:       cfg.Bar.EffectiveSecurityAuditEnabled(),
			IncludePerformance:    cfg.Bar.EffectivePerformanceAuditEnabled(),
			CaseInsensitivePaths:  caseInsensitive,
			SecurityAuditMode:     cfg.Bar.EffectiveSecurityAuditMode(),
			PerformanceAuditMode:  cfg.Bar.EffectivePerformanceAuditMode(),
			SecurityAuditPaths:    cfg.Bar.SecurityAuditPaths,
			PerformanceAuditPaths: cfg.Bar.PerformanceAuditPaths,
			ForceSecurityAudit:    opts.ForceSecurityAudit,
			ForcePerformanceAudit: opts.ForcePerformanceAudit,
		},
	)
	securityAuditEnabled := auditEval.SecurityAuditEnabled
	performanceAuditEnabled := auditEval.PerformanceAuditEnabled
	securityTriggers := auditEval.SecurityTriggers
	surfacePerfTriggers := auditEval.PerformanceTriggers
	securityAuditRequired := auditEval.SecurityAuditRequired

	prescreenFindings := []prescreens.PrescreenFinding{}
	perfPrescreenFindings := []prescreens.PrescreenFinding{}
	runPrescreens := !opts.SkipChecks && includePrescreens && !diffs.zeroChangeExit
	wantDiffSimplify := opts.Simplify || (!diffs.zeroChangeExit && cfg.Simplify.AutoSweep && len(reviewablePaths) > 0)
	fuseDedupAndSimplify := runPrescreens && cfg.Simplify.DedupPrescreen && wantDiffSimplify

	var (
		fusedSimplifyReport *simplify.SimplifyReport
		fusedSimplifyRan    bool
	)
	if fuseDedupAndSimplify {
		var (
			fusedDedupFindings []prescreens.PrescreenFinding
			err                error
		)
		fusedSimplifyReport, fusedDedupFindings, err = runSimplifyAnalysisWithDiffPrescreen(
			root,
			simplify.ScopeDiff,
			reviewablePaths,
			cfg,
			caseInsensitive,
			&prescreens.DiffDedupFusionOptions{
				DiffText:               diffs.diffText,
				RepoSubpath:            repoSubpath,
				CaseInsensitiveSubpath: caseInsensitive,
			},
		)
		if err != nil {
			return sweepAuditResult{}, err
		}
		fusedSimplifyRan = true

		psReport := runSweepPrescreensWithDedup(root, diffs.diffText, diffs.reviewableFiles, repoSubpath, caseInsensitive, exemptPatterns, cfg, performanceAuditEnabled, false)
		dedupCheck := prescreens.AdvisoryDedupPrescreenCheck(fusedDedupFindings)
		replaced := false
		for i := range psReport.Checks {
			if psReport.Checks[i].Name == "dedup_prescreen" {
				psReport.Checks[i] = dedupCheck
				replaced = true
				break
			}
		}
		if !replaced {
			psReport.Checks = append(psReport.Checks, dedupCheck)
		}
		prescreenFindings = append(psReport.Findings, fusedDedupFindings...)
		perfPrescreenFindings = psReport.PerfFindings
		checkList = append(checkList, psReport.Checks...)
		ok = !checks.HasFailures(checkList)
	} else if runPrescreens {
		psReport := runSweepPrescreens(root, diffs.diffText, diffs.reviewableFiles, repoSubpath, caseInsensitive, exemptPatterns, cfg, performanceAuditEnabled)
		prescreenFindings = psReport.Findings
		perfPrescreenFindings = psReport.PerfFindings
		checkList = append(checkList, psReport.Checks...)
		ok = !checks.HasFailures(checkList)
	}

	performanceTriggers, performanceAuditRequired, performanceDomains := resolvePerformanceTriggersAndDomains(
		performanceAuditEnabled,
		len(diffs.reviewableFiles) > 0,
		surfacePerfTriggers,
		perfPrescreenFindings,
	)

	return sweepAuditResult{
		reviewablePaths:          reviewablePaths,
		securityAuditEnabled:     securityAuditEnabled,
		performanceAuditEnabled:  performanceAuditEnabled,
		securityTriggers:         securityTriggers,
		securityAuditRequired:    securityAuditRequired,
		performanceTriggers:      performanceTriggers,
		performanceAuditRequired: performanceAuditRequired,
		performanceDomains:       performanceDomains,
		prescreenFindings:        prescreenFindings,
		checkList:                checkList,
		ok:                       ok,
		fusedSimplifyReport:      fusedSimplifyReport,
		fusedSimplifyRan:         fusedSimplifyRan,
	}, nil
}

func runSweepSimplifyPhase(
	root string,
	cfg *config.Config,
	caseInsensitive bool,
	zeroChangeExit bool,
	audit sweepAuditResult,
	opts SweepOptions,
) (sweepSimplifyResult, error) {
	res := sweepSimplifyResult{
		enabled:  cfg.Simplify.AutoSweep || opts.Simplify,
		triggers: []string{},
	}
	if !opts.Simplify && (zeroChangeExit || !cfg.Simplify.AutoSweep || len(audit.reviewablePaths) == 0) {
		return res, nil
	}

	var (
		report *simplify.SimplifyReport
		err    error
	)
	if audit.fusedSimplifyRan {
		report = audit.fusedSimplifyReport
	} else {
		report, err = runSimplifyAnalysis(root, simplify.ScopeDiff, audit.reviewablePaths, cfg, caseInsensitive)
		if err != nil {
			return sweepSimplifyResult{}, err
		}
	}

	triggers, triggerFiles := collectSimplifyTriggers(report, audit.prescreenFindings)
	if opts.Simplify {
		if len(triggers) == 0 {
			triggers = []string{"explicit --simplify flag"}
		}
		res.required = true
		res.triggers = triggers
		res.triggerFiles = triggerFiles
		res.scope = simplify.ScopeDiff
		res.report = report
		return res, nil
	}

	res.triggers = triggers
	res.triggerFiles = triggerFiles
	if len(triggers) > 0 {
		res.required = true
		res.scope = simplify.ScopeDiff
		res.report = report
	}
	return res, nil
}

func routeSweepSpecialistsPhase(
	ctx context.Context,
	root string,
	cfg *config.Config,
	skillsHome string,
	effectiveBase string,
	audit sweepAuditResult,
	simp sweepSimplifyResult,
	opts SweepOptions,
) (*skills.DiffSkillRouting, *skills.RepoContextPacket, error) {
	liveCtx, ctxErr := skills.InspectRepoContext(ctx, root, cfg, skills.TailorContextOptions{})
	if ctxErr != nil {
		return nil, nil, ctxErr
	}
	inventory, serr := skills.DiscoverSkills(ctx, skills.DiscoverOptions{
		RepoRoot:       root,
		HomeDir:        skillsHome,
		IncludeManaged: false,
	})
	if serr != nil {
		return nil, nil, serr
	}
	if opts.Simplify {
		routing, err := routeSimplifySpecialists(
			audit.reviewablePaths,
			inventory,
			root,
			cfg,
			liveCtx,
			skills.String(effectiveBase),
			skillsHome,
			opts.CacheDirOverride,
			opts.Now,
			nil,
		)
		if err != nil {
			return nil, nil, err
		}
		return routing, liveCtx, nil
	}

	secFiles := uniqueSecurityTriggerPaths(audit.securityTriggers)
	perfFiles := sortedUniquePerfTriggerPaths(audit.performanceTriggers)
	var simpFiles []string
	if simp.required {
		simpFiles = prescreens.RedactStringSlice(simp.triggerFiles)
	}
	routing, merr := skills.MatchSkillsFromPaths(audit.reviewablePaths, inventory, skills.MatchFromPathsOptions{
		SecuritySensitive:    audit.securityAuditRequired,
		SecurityFiles:        secFiles,
		PerformanceSensitive: audit.performanceAuditRequired,
		PerformanceFiles:     perfFiles,
		SimplifySensitive:    simp.required,
		SimplifyFiles:        simpFiles,
		IncludeCodeReview:    skills.Bool(true),
		IncludeGitWorkflow:   cfg.OrchestrationMode != "single-agent",
		IncludeTriage:        cfg.OrchestrationMode != "single-agent" && cfg.Profile != "light",
		Limit:                3,
		BaseRef:              skills.String(effectiveBase),
		RepoRoot:             root,
		Config:               cfg,
		ContextPacket:        liveCtx,
		CacheDirOverride:     opts.CacheDirOverride,
		Now:                  opts.Now,
		HomeDir:              skillsHome,
	})
	if merr != nil {
		return nil, nil, merr
	}
	return &routing, liveCtx, nil
}

func sha256HexString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// PrepareSweep runs folded pre-sweep checks, diff-scoped static pre-screens,
// security/performance audit surface detection, bounded interaction-surface grep,
// specialist skill routing, optional test execution, and renders (and optionally
// writes) the Frozen Review Handoff Bundle.
func PrepareSweep(ctx context.Context, repoRoot string, opts SweepOptions) (*SweepPrepReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(opts.ScopePaths) > 0 && !opts.Simplify {
		return nil, &SweepPrepError{Msg: "--scope requires --simplify"}
	}
	if opts.Simplify && opts.PreCommit {
		return nil, &SweepPrepError{Msg: "cannot combine --simplify with --pre-commit"}
	}
	if opts.Freeze && opts.PreCommit {
		return nil, &SweepPrepError{Msg: "cannot combine --freeze with --pre-commit"}
	}
	if opts.Freeze && len(opts.ScopePaths) > 0 {
		return nil, &SweepPrepError{Msg: "cannot combine --freeze with --scope"}
	}
	if len(opts.ScopePaths) > 0 && opts.PrevSHA != nil {
		return nil, &SweepPrepError{Msg: "cannot combine --scope with --prev-sha"}
	}
	if opts.PreCommit {
		return preparePreCommitSweep(ctx, repoRoot, opts)
	}
	if opts.Simplify && len(opts.ScopePaths) > 0 {
		return prepareSimplifyScopeSweep(ctx, repoRoot, opts)
	}
	if opts.TestCmd != nil && !opts.RunTests {
		return nil, &SweepPrepError{Msg: "--test-cmd requires --run-tests"}
	}
	testTimeout := defaultTestTimeoutSec
	if opts.TestTimeout != nil {
		testTimeout = *opts.TestTimeout
	}
	if testTimeout <= 0 {
		return nil, &SweepPrepError{Msg: "test_timeout must be a positive integer"}
	}

	autoRefs := opts.AutoRefs == nil || *opts.AutoRefs
	includeSkills := opts.IncludeSkills == nil || *opts.IncludeSkills
	includePrescreens := opts.IncludePrescreens == nil || *opts.IncludePrescreens

	resolvedHome, skillsHome, err := resolveSweepHomeDirs(opts.HomeDir, opts.SkillsHome)
	if err != nil {
		return nil, err
	}

	// Validate repo dir and resolve config before git inspection so Excluded Mode
	// fails cleanly even on non-git folders (matching Python prepare_sweep order).
	rootPre, err := resolveSweepRepoRoot(repoRoot)
	if err != nil {
		return nil, err
	}

	cfg, err := loadSweepConfig(ctx, rootPre, resolvedHome)
	if err != nil {
		return nil, err
	}

	root, gitToplevel, repoSubpath, scope, err := resolveRepoAndGitRoot(ctx, rootPre)
	if err != nil {
		return nil, err
	}
	if cfg.Mode == config.ModeGlobal && repoSubpath != "" {
		root = gitToplevel
		repoSubpath = ""
		scope = "."
	}
	caseInsensitive := checkbar.IsGitIgnorecase(ctx, gitToplevel)

	rawBase := cfg.Git.DefaultBranch
	if opts.BaseRef != nil {
		rawBase = *opts.BaseRef
	}
	effectiveBase, err := validateBaseRef(rawBase, "base ref")
	if err != nil {
		return nil, err
	}

	gitState, err := resolveSweepGitState(ctx, gitToplevel, scope, repoSubpath, caseInsensitive, effectiveBase, opts.PrevSHA)
	if err != nil {
		return nil, err
	}
	if opts.Freeze && gitState.dirty {
		return nil, &SweepPrepError{Msg: "--freeze requires a clean working tree"}
	}

	exemptPatterns := prescreens.NormalizeExemptPatterns(cfg.Bar.ExemptReviewFiles)
	diffs, err := collectSweepDiffs(ctx, gitToplevel, scope, repoSubpath, exemptPatterns, caseInsensitive, gitState)
	if err != nil {
		return nil, err
	}

	var resolvedGitIn *checkbar.ResolvedGitInput
	if !opts.SkipChecks {
		diffBase := resolveSweepDiffBase(gitState)
		// Reuse already-resolved git metadata + committed diff paths whenever
		// collectSweepDiffs inspected the exact same diffBase..headSHA range
		// and scope as checkbar.CheckFoldedGitBarGates (0 extra git spawns on
		// clean trees; at most 1 porcelain -z --untracked-files=all on dirty trees).
		if !(caseInsensitive && repoSubpath != "") {
			// Pass pre-computed DiffText only when the working tree is clean and
			// zero exempt files were excluded from diffs.diffText, ensuring
			// checkbar sees an unfiltered diff identical to diffBase..headSHA.
			unfilteredDiff := ""
			if !gitState.hasWorktreeChanges && len(diffs.exemptFiles) == 0 {
				unfilteredDiff = diffs.diffText
			}
			resolvedGitIn = &checkbar.ResolvedGitInput{
				GitToplevel:           gitToplevel,
				RepoSubpath:           repoSubpath,
				EffectiveBase:         effectiveBase,
				DiffBase:              diffBase,
				HeadSHA:               gitState.headSHA,
				CaseInsensitive:       caseInsensitive,
				CommittedChangedPaths: diffs.committedPaths,
				HasWorktreeChanges:    gitState.hasWorktreeChanges,
				WorktreeChangedPaths:  nil,
				DiffText:              unfilteredDiff,
			}
		}
	}

	checkList, testResult, ok, err := runSweepPreChecksAndTests(ctx, root, cfg, gitState, effectiveBase, resolvedHome, opts, testTimeout, resolvedGitIn)
	if err != nil {
		return nil, err
	}

	audit, err := runSweepPrescreensAndAudits(root, cfg, repoSubpath, caseInsensitive, exemptPatterns, diffs, checkList, ok, opts, includePrescreens)
	if err != nil {
		return nil, err
	}

	// Unconditionally redact matched secrets ONCE after static pre-screens complete,
	// releasing raw unredacted diff buffers so GC can reclaim them.
	redactedDiffStat := prescreens.RedactSecretsInText(diffs.diffStat)
	redactedDiffText := prescreens.RedactSecretsInText(diffs.diffText)
	diffSHA256 := sha256HexString(redactedDiffText)
	redactedIncStat := prescreens.RedactSecretsInText(diffs.incrementalDiffStat)
	redactedIncText := prescreens.RedactSecretsInText(diffs.incrementalDiffText)
	diffs.diffStat = ""
	diffs.diffText = ""
	diffs.incrementalDiffStat = ""
	diffs.incrementalDiffText = ""
	diffBytes := len(redactedDiffText)
	incrementalDiffBytes := len(redactedIncText)

	diffForAutoRefs := ""
	if autoRefs && redactedDiffText != "" {
		diffForAutoRefs = redactedDiffText
	}
	interactionRefs, err := collectInteractionRefs(
		ctx,
		gitToplevel,
		gitState.headSHA,
		scope,
		repoSubpath,
		exemptPatterns,
		caseInsensitive,
		diffForAutoRefs,
		opts.GrepPatterns,
		autoRefs,
	)
	if err != nil {
		return nil, err
	}

	simp, err := runSweepSimplifyPhase(root, cfg, caseInsensitive, diffs.zeroChangeExit, audit, opts)
	if err != nil {
		return nil, err
	}

	effectiveZeroChange := diffs.zeroChangeExit
	nonExemptTreeHash := ""
	pendingReceiptRecorded := false
	pendingReceiptError := ""
	hasTreeHash := false
	if gitState.headSHA != "" && cfg.Mode != config.ModeExcluded {
		treeHash, hashZeroChange, hashErr := sweepreceipt.ComputeNonExemptTreeHashWithGit(ctx, root, &sweepreceipt.PreResolvedGit{
			GitToplevel:     gitToplevel,
			RepoSubpath:     repoSubpath,
			BaseRef:         effectiveBase,
			DiffBase:        resolveSweepDiffBase(gitState),
			HeadSHA:         gitState.headSHA,
			CaseInsensitive: caseInsensitive,
		}, cfg)
		if hashErr != nil {
			pendingReceiptError = fmt.Sprintf("unable to compute non-exempt tree hash: %s", prescreens.SanitizeSubprocessErrorText(hashErr.Error()))
			audit.checkList = append(audit.checkList, checks.CheckResult{
				Name:   "sweep_receipt",
				Status: checks.StatusWarn,
				Detail: pendingReceiptError,
			})
		} else {
			hasTreeHash = true
			nonExemptTreeHash = treeHash
			// Keep zeroChangeExit aligned between diffs and the live receipt hash
			// so required_review_passes and receipt zeroChangeExit can never diverge.
			effectiveZeroChange = diffs.zeroChangeExit && hashZeroChange
		}
	}

	requiredReviewPasses := sweepreceipt.ComputeRequiredReviewPasses(
		effectiveZeroChange,
		audit.securityAuditRequired,
		audit.performanceAuditRequired,
		simp.required,
		cfg.Profile,
	)
	if effectiveZeroChange {
		if audit.securityAuditRequired && !containsString(requiredReviewPasses, sweepreceipt.PassSecurityAudit) {
			requiredReviewPasses = append(requiredReviewPasses, sweepreceipt.PassSecurityAudit)
		}
		if audit.performanceAuditRequired && !containsString(requiredReviewPasses, sweepreceipt.PassPerformanceAudit) {
			requiredReviewPasses = append(requiredReviewPasses, sweepreceipt.PassPerformanceAudit)
		}
	}

	if hasTreeHash && !gitState.dirty {
		resolveOpts := config.ResolveOptions{HomeDir: resolvedHome}
		if _, recErr := sweepreceipt.RecordPendingReceipt(
			root,
			effectiveBase,
			gitState.headSHA,
			nonExemptTreeHash,
			effectiveZeroChange,
			requiredReviewPasses,
			cfg,
			resolveOpts,
		); recErr != nil {
			pendingReceiptError = fmt.Sprintf("unable to record pending sweep receipt: %s", prescreens.SanitizeSubprocessErrorText(recErr.Error()))
			audit.checkList = append(audit.checkList, checks.CheckResult{
				Name:   "sweep_receipt",
				Status: checks.StatusWarn,
				Detail: pendingReceiptError,
			})
		} else {
			pendingReceiptRecorded = true
		}
	}

	var (
		specialistRouting *skills.DiffSkillRouting
		liveCtx           *skills.RepoContextPacket
	)
	if includeSkills && (!effectiveZeroChange || audit.securityAuditRequired || audit.performanceAuditRequired) {
		specialistRouting, liveCtx, err = routeSweepSpecialistsPhase(ctx, root, cfg, skillsHome, effectiveBase, audit, simp, opts)
		if err != nil {
			return nil, err
		}
	}

	effectiveOrch := strings.ToLower(strings.TrimSpace(cfg.OrchestrationMode))
	if effectiveOrch == "" && specialistRouting != nil {
		effectiveOrch = strings.ToLower(strings.TrimSpace(specialistRouting.OrchestrationMode))
	}
	pauseRequired := specialistRouting != nil &&
		specialistRouting.PauseRequired &&
		effectiveOrch != "single-agent"

	freezeActive := false
	freezePath := ""
	var freezeOpts sweepreceipt.FreezeOptions
	if opts.Freeze && audit.ok && !pauseRequired {
		freezeOpts = sweepreceipt.FreezeOptions{
			BaseRef: effectiveBase,
			Reason:  "sweep-prep --freeze",
			HomeDir: resolvedHome,
			Config:  cfg,
		}
		if hasTreeHash {
			freezeOpts.Branch = gitState.branch
			freezeOpts.HeadSHA = gitState.headSHA
			freezeOpts.NonExemptTreeHash = nonExemptTreeHash
		}
		if opts.Now != nil {
			nowVal := *opts.Now
			freezeOpts.Now = func() time.Time { return nowVal }
		}
		freezeRes, freezeErr := sweepreceipt.AcquireFreeze(ctx, root, freezeOpts)
		if freezeErr != nil {
			return nil, &SweepPrepError{
				Msg: fmt.Sprintf("unable to acquire sweep freeze lockfile: %s", prescreens.SanitizeSubprocessErrorText(freezeErr.Error())),
				Err: freezeErr,
			}
		}
		freezeActive = freezeRes.Active
		freezePath = freezeRes.FreezePath
	}

	bundleMarkdown := renderHandoffBundle(HandoffRenderInput{
		Mode:                     cfg.Mode,
		Profile:                  cfg.Profile,
		Branch:                   gitState.branch,
		BaseRef:                  effectiveBase,
		BaseSHA:                  gitState.baseSHA,
		HeadSHA:                  gitState.headSHA,
		MergeBase:                gitState.mergeBase,
		NonExemptTreeHash:        nonExemptTreeHash,
		DiffSHA256:               diffSHA256,
		FreezeActive:             freezeActive,
		FreezePath:               freezePath,
		RequiredReviewPasses:     requiredReviewPasses,
		PendingReceiptRecorded:   pendingReceiptRecorded,
		PendingReceiptError:      pendingReceiptError,
		Dirty:                    gitState.dirty,
		DirtyFiles:               gitState.dirtyFiles,
		Checks:                   audit.checkList,
		SkipChecks:               opts.SkipChecks,
		ReviewableFiles:          diffs.reviewableFiles,
		ExemptFiles:              diffs.exemptFiles,
		DiffStat:                 redactedDiffStat,
		DiffText:                 redactedDiffText,
		ZeroChangeExit:           effectiveZeroChange,
		PrevSHA:                  gitState.resolvedPrevSHA,
		IncrementalDiffStat:      redactedIncStat,
		IncrementalDiffText:      redactedIncText,
		SecurityAuditEnabled:     audit.securityAuditEnabled,
		SecurityAuditRequired:    audit.securityAuditRequired,
		SecurityTriggers:         audit.securityTriggers,
		PerformanceAuditEnabled:  audit.performanceAuditEnabled,
		PerformanceAuditRequired: audit.performanceAuditRequired,
		PerformanceTriggers:      audit.performanceTriggers,
		InteractionRefs:          interactionRefs,
		SpecialistRouting:        specialistRouting,
		LiveRepoContext:          liveCtx,
		TestResult:               testResult,
		PrescreenFindings:        audit.prescreenFindings,
		OrchestrationMode:        cfg.OrchestrationMode,
		SimplifyEnabled:          simp.enabled,
		SimplifyRequired:         simp.required,
		SimplifyTriggers:         simp.triggers,
		SimplifyMode:             opts.Simplify,
		SimplifyScope:            simp.scope,
		OwnerCheckinRequired:     false,
		SimplifyReport:           simp.report,
	}, true)

	var bundlePath *string
	if opts.OutPath != nil {
		written, werr := writeBundleSafely(*opts.OutPath, root, bundleMarkdown)
		if werr != nil {
			if freezeActive {
				_, _ = sweepreceipt.ReleaseFreeze(ctx, root, freezeOpts)
			}
			return nil, werr
		}
		bundlePath = &written
	}

	return &SweepPrepReport{
		OK:                       audit.ok,
		Mode:                     cfg.Mode,
		RepoRoot:                 root,
		GitToplevel:              gitToplevel,
		Branch:                   gitState.branch,
		BaseRef:                  effectiveBase,
		BaseSHA:                  gitState.baseSHA,
		HeadSHA:                  gitState.headSHA,
		MergeBase:                gitState.mergeBase,
		NonExemptTreeHash:        nonExemptTreeHash,
		DiffSHA256:               diffSHA256,
		FreezeActive:             freezeActive,
		FreezePath:               freezePath,
		RequiredReviewPasses:     requiredReviewPasses,
		Dirty:                    gitState.dirty,
		DirtyFiles:               gitState.dirtyFiles,
		Checks:                   audit.checkList,
		ReviewableFiles:          diffs.reviewableFiles,
		ExemptFiles:              diffs.exemptFiles,
		DiffStat:                 redactedDiffStat,
		DiffText:                 redactedDiffText,
		DiffBytes:                diffBytes,
		ZeroChangeExit:           effectiveZeroChange,
		BundleMarkdown:           bundleMarkdown,
		BundlePath:               bundlePath,
		PrevSHA:                  gitState.resolvedPrevSHA,
		IncrementalDiffStat:      redactedIncStat,
		IncrementalDiffText:      redactedIncText,
		IncrementalDiffBytes:     incrementalDiffBytes,
		SecurityAuditEnabled:     audit.securityAuditEnabled,
		SecurityAuditRequired:    audit.securityAuditRequired,
		SecurityTriggers:         audit.securityTriggers,
		PerformanceAuditEnabled:  audit.performanceAuditEnabled,
		PerformanceAuditRequired: audit.performanceAuditRequired,
		PerformanceTriggers:      audit.performanceTriggers,
		PerformanceDomains:       audit.performanceDomains,
		InteractionRefs:          interactionRefs,
		SpecialistRouting:        specialistRouting,
		LiveRepoContext:          liveCtx,
		TestResult:               testResult,
		PrescreenFindings:        audit.prescreenFindings,
		OrchestrationMode:        cfg.OrchestrationMode,
		SimplifyEnabled:          simp.enabled,
		SimplifyRequired:         simp.required,
		SimplifyTriggers:         simp.triggers,
		SimplifyMode:             opts.Simplify,
		SimplifyScope:            simp.scope,
		SimplifyScopePaths:       []string{},
		OwnerCheckinRequired:     false,
		SimplifyReport:           simp.report,
	}, nil
}

func runSweepPrescreens(
	root string,
	diffText string,
	reviewableFiles []ChangedFile,
	repoSubpath string,
	caseInsensitive bool,
	exemptPatterns []string,
	cfg *config.Config,
	enablePerfPrescreen bool,
) prescreens.PrescreenReport {
	return runSweepPrescreensWithDedup(root, diffText, reviewableFiles, repoSubpath, caseInsensitive, exemptPatterns, cfg, enablePerfPrescreen, cfg.Simplify.DedupPrescreen)
}

func runSweepPrescreensWithDedup(
	root string,
	diffText string,
	reviewableFiles []ChangedFile,
	repoSubpath string,
	caseInsensitive bool,
	exemptPatterns []string,
	cfg *config.Config,
	enablePerfPrescreen bool,
	enableDedupPrescreen bool,
) prescreens.PrescreenReport {
	changedPaths := make([]string, 0, len(reviewableFiles))
	for _, cf := range reviewableFiles {
		if cf.Path != "" {
			changedPaths = append(changedPaths, cf.Path)
		}
	}
	return prescreens.RunStaticPrescreens(root, prescreens.Options{
		DiffText:               diffText,
		ChangedPaths:           changedPaths,
		RepoSubpath:            repoSubpath,
		CaseInsensitiveSubpath: caseInsensitive,
		ExemptPatterns:         exemptPatterns,
		EnablePerfPrescreen:    prescreens.Bool(enablePerfPrescreen),
		EnableDedupPrescreen:   prescreens.Bool(enableDedupPrescreen),
		DedupMinLines:          cfg.Simplify.MinLines,
		DedupTestMinLines:      cfg.Simplify.TestMinLines,
		DedupMinTokens:         cfg.Simplify.MinTokens,
		DedupIgnoreGlobs:       cfg.Simplify.IgnoreGlobs,
	})
}

func containsString(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func uniqueSecurityTriggerPaths(triggers []skills.SecurityTrigger) []string {
	out := make([]string, 0, len(triggers))
	seen := make(map[string]bool)
	for _, t := range triggers {
		if !seen[t.Path] {
			seen[t.Path] = true
			out = append(out, t.Path)
		}
	}
	return out
}

func sortedUniquePerfTriggerPaths(triggers []skills.PerformanceTrigger) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(triggers))
	for _, t := range triggers {
		if !seen[t.Path] {
			seen[t.Path] = true
			out = append(out, t.Path)
		}
	}
	sort.Strings(out)
	return out
}
